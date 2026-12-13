//! Sandboxed CKKS worker process pool (design doc §6, spec §12.4).
//!
//! - The worker executable is opened once per spawn (`O_NOFOLLOW`), must be a regular,
//!   executable file that is not group/world-writable and is owned by root or the service user,
//!   is hashed through that same descriptor and compared (constant time) with the pinned
//!   SHA-256, and is then executed as `/proc/self/fd/N` — the bytes that run are the bytes that
//!   were hashed. A digest mismatch refuses the spawn.
//! - Fixed arguments, empty environment, cwd `/`, stdin/stdout pipes, stderr drained by a
//!   bounded reader that only counts bytes (content is never stored or logged; only the
//!   test-only [`stderr_tap`] of the `testing` feature copies it, for leakage scans).
//! - `pre_exec` (see `sandbox`): no_new_privs, own session, CLOEXEC on every inherited fd,
//!   RLIMIT_CORE=0, RLIMIT_FSIZE=0, RLIMIT_NOFILE, RLIMIT_AS, RLIMIT_CPU, umask 077.
//! - One request in flight per worker; a bounded queue in front of the workers. A full queue
//!   fails immediately with `BUDGET_EXCEEDED` (no polling).
//! - Per-request timeout: the worker is killed and replaced, and its verified context is
//!   discarded; a replacement must pass the Hello/ContextInfo handshake and present the pinned
//!   context digest before it serves anything.
//! - Cancellation: if the caller drops the request future, the worker computing it is killed
//!   (never left with an unread response), so no later request can read a stale frame.

use std::fmt;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sec_protocol::{Digest32, ErrorCode, SecError, sha256};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::protocol::{
    self, DEFAULT_MAX_FRAME_BYTES, FrameError, HelloInfo, MAX_FRAME_BYTES_LIMIT, MsgType,
    PROTOCOL_VERSION, Request, Response, WorkerContextInfo, WorkerErrorCode,
};

/// Largest worker executable the pool will hash.
pub const MAX_PROGRAM_BYTES: u64 = 256 * 1024 * 1024;

/// Per-process resource limits applied in `pre_exec`. `RLIMIT_FSIZE` and `RLIMIT_CORE` are
/// always 0 (a worker never writes files and never dumps key material to a core file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// `RLIMIT_AS` (virtual address space) in bytes.
    pub address_space_bytes: Option<u64>,
    /// `RLIMIT_CPU` in seconds over the *lifetime* of a worker process. When it is reached the
    /// kernel kills the worker and the pool starts a fresh one on the next request.
    pub cpu_seconds: Option<u64>,
    /// `RLIMIT_NOFILE`.
    pub open_files: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        ResourceLimits {
            address_space_bytes: Some(4 * 1024 * 1024 * 1024),
            cpu_seconds: Some(3600),
            open_files: 64,
        }
    }
}

#[derive(Clone)]
pub struct WorkerPoolConfig {
    /// Absolute path of the worker executable.
    pub program: PathBuf,
    /// Pinned SHA-256 of the executable.
    pub program_sha256: Digest32,
    /// Absolute path of the worker key directory (`--key-dir`).
    pub key_dir: PathBuf,
    /// Start workers with `--public-only` (no secret key; ScoreBatch refused).
    pub public_only: bool,
    /// Number of worker processes (each serves one request at a time).
    pub workers: usize,
    /// Requests that may wait for a worker; beyond this `BUDGET_EXCEEDED`.
    pub queue_capacity: usize,
    /// Deadline for one request/response round trip.
    pub request_timeout: Duration,
    /// Deadline for spawning a worker and completing its handshake (key loading included).
    pub startup_timeout: Duration,
    /// Frame limit in both directions (`--max-frame-bytes`).
    pub max_frame_bytes: u32,
    /// stderr bytes a worker may emit before it is replaced.
    pub stderr_limit_bytes: u64,
    pub limits: ResourceLimits,
    /// Context digest every worker must report (e.g. from the collection manifest). When
    /// `None`, the first verified worker pins the digest for the pool's lifetime.
    pub expected_context_digest: Option<Digest32>,
}

impl fmt::Debug for WorkerPoolConfig {
    // Paths and the pin are deployment details; keep them out of logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerPoolConfig")
            .field("program", &"<redacted>")
            .field("key_dir", &"<redacted>")
            .field("public_only", &self.public_only)
            .field("workers", &self.workers)
            .field("queue_capacity", &self.queue_capacity)
            .field("request_timeout", &self.request_timeout)
            .field("startup_timeout", &self.startup_timeout)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("stderr_limit_bytes", &self.stderr_limit_bytes)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl WorkerPoolConfig {
    pub fn new(
        program: impl Into<PathBuf>,
        program_sha256: Digest32,
        key_dir: impl Into<PathBuf>,
    ) -> Self {
        WorkerPoolConfig {
            program: program.into(),
            program_sha256,
            key_dir: key_dir.into(),
            public_only: false,
            workers: 2,
            queue_capacity: 64,
            request_timeout: Duration::from_secs(60),
            startup_timeout: Duration::from_secs(60),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            stderr_limit_bytes: 64 * 1024,
            limits: ResourceLimits::default(),
            expected_context_digest: None,
        }
    }

    fn validate(&self) -> Result<(), SecError> {
        let bad = |m: &'static str| Err(SecError::invalid(m));
        if !self.program.is_absolute() {
            return bad("ckks worker program path must be absolute");
        }
        if !self.key_dir.is_absolute() {
            return bad("ckks worker key directory must be absolute");
        }
        if self.workers == 0 || self.workers > 256 {
            return bad("ckks worker count must be in 1..=256");
        }
        if self.queue_capacity == 0 {
            return bad("ckks queue capacity must be positive");
        }
        if self.request_timeout.is_zero() || self.startup_timeout.is_zero() {
            return bad("ckks worker timeouts must be positive");
        }
        if !(1024..=MAX_FRAME_BYTES_LIMIT).contains(&self.max_frame_bytes) {
            return bad("ckks max frame bytes out of range");
        }
        if self.limits.open_files < 8 {
            return bad("ckks worker open file limit too small");
        }
        Ok(())
    }
}

/// Counters for health checks and tests. Never contains request content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub spawned: u64,
    pub killed: u64,
    pub timeouts: u64,
    pub cancellations: u64,
    pub queue_rejections: u64,
    pub completed: u64,
    pub failed: u64,
    pub in_flight: u64,
    pub stderr_bytes: u64,
    pub stderr_overflows: u64,
}

#[derive(Default)]
struct Counters {
    spawned: AtomicU64,
    killed: AtomicU64,
    timeouts: AtomicU64,
    cancellations: AtomicU64,
    queue_rejections: AtomicU64,
    completed: AtomicU64,
    failed: AtomicU64,
    in_flight: AtomicU64,
    stderr_bytes: AtomicU64,
    stderr_overflows: AtomicU64,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

struct Job {
    payload: Zeroizing<Vec<u8>>,
    msg_type: MsgType,
    reply: oneshot::Sender<Result<Response, SecError>>,
}

struct Shared {
    config: WorkerPoolConfig,
    rx: tokio::sync::Mutex<mpsc::Receiver<Job>>,
    pinned_digest: Mutex<Option<Digest32>>,
    hello: Mutex<Option<HelloInfo>>,
    counters: Arc<Counters>,
}

/// Pool of sandboxed CKKS worker processes. Dropping it (or calling [`WorkerPool::shutdown`])
/// stops every worker.
pub struct WorkerPool {
    tx: Mutex<Option<mpsc::Sender<Job>>>,
    shared: Arc<Shared>,
}

impl fmt::Debug for WorkerPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerPool")
            .field("config", &self.shared.config)
            .field("stats", &self.stats())
            .finish()
    }
}

fn unavailable(msg: &'static str) -> SecError {
    SecError::new(ErrorCode::Unavailable, msg)
}

impl WorkerPool {
    /// Validates the configuration and the executable pin, then starts the worker tasks.
    /// Worker processes are spawned lazily on the first request.
    pub async fn start(config: WorkerPoolConfig) -> Result<WorkerPool, SecError> {
        config.validate()?;
        // Fail fast on a wrong pin (the check is repeated at every spawn).
        let program = config.program.clone();
        let pin = config.program_sha256;
        tokio::task::spawn_blocking(move || open_pinned(&program, &pin).map(drop))
            .await
            .map_err(|_| SecError::internal())??;
        let (tx, rx) = mpsc::channel(config.queue_capacity);
        let workers = config.workers;
        let shared = Arc::new(Shared {
            pinned_digest: Mutex::new(config.expected_context_digest),
            config,
            rx: tokio::sync::Mutex::new(rx),
            hello: Mutex::new(None),
            counters: Arc::new(Counters::default()),
        });
        for _ in 0..workers {
            tokio::spawn(worker_loop(shared.clone()));
        }
        Ok(WorkerPool {
            tx: Mutex::new(Some(tx)),
            shared,
        })
    }

    /// Sends one request to a free worker and waits for its response. Worker-level errors are
    /// mapped to public [`SecError`]s with static messages.
    pub async fn call(&self, req: &Request<'_>) -> Result<Response, SecError> {
        let payload = Zeroizing::new(
            req.encode()
                .map_err(|_| SecError::invalid("cannot encode ckks request"))?,
        );
        self.call_payload(payload, req.msg_type()).await
    }

    /// Sends an arbitrary payload (tests only: garbage-frame robustness).
    #[cfg(any(test, feature = "testing"))]
    pub async fn call_raw(
        &self,
        payload: Vec<u8>,
        expected: MsgType,
    ) -> Result<Response, SecError> {
        self.call_payload(Zeroizing::new(payload), expected).await
    }

    async fn call_payload(
        &self,
        payload: Zeroizing<Vec<u8>>,
        msg_type: MsgType,
    ) -> Result<Response, SecError> {
        if payload.len() > self.shared.config.max_frame_bytes as usize {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "ckks request exceeds the frame limit",
            ));
        }
        let (reply, rx) = oneshot::channel();
        let job = Job {
            payload,
            msg_type,
            reply,
        };
        {
            let guard = self.tx.lock().map_err(|_| SecError::internal())?;
            let Some(tx) = guard.as_ref() else {
                return Err(unavailable("ckks worker pool is shut down"));
            };
            match tx.try_send(job) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    inc(&self.shared.counters.queue_rejections);
                    return Err(SecError::new(
                        ErrorCode::BudgetExceeded,
                        "ckks worker queue is full",
                    ));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(unavailable("ckks worker pool is shut down"));
                }
            }
        }
        rx.await
            .unwrap_or_else(|_| Err(unavailable("ckks worker pool is shut down")))
    }

    /// Context digest every worker of this pool must present (pinned by configuration or by
    /// the first verified worker).
    pub fn pinned_context_digest(&self) -> Option<Digest32> {
        self.shared.pinned_digest.lock().ok().and_then(|g| *g)
    }

    /// Hello information of the most recently verified worker.
    pub fn worker_hello(&self) -> Option<HelloInfo> {
        self.shared.hello.lock().ok().and_then(|g| g.clone())
    }

    pub fn stats(&self) -> PoolStats {
        let c = &self.shared.counters;
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        PoolStats {
            spawned: l(&c.spawned),
            killed: l(&c.killed),
            timeouts: l(&c.timeouts),
            cancellations: l(&c.cancellations),
            queue_rejections: l(&c.queue_rejections),
            completed: l(&c.completed),
            failed: l(&c.failed),
            in_flight: l(&c.in_flight),
            stderr_bytes: l(&c.stderr_bytes),
            stderr_overflows: l(&c.stderr_overflows),
        }
    }

    pub fn config(&self) -> &WorkerPoolConfig {
        &self.shared.config
    }

    /// Stops accepting requests. Queued requests still run; idle workers receive `Shutdown`
    /// and are killed if they do not exit promptly.
    pub fn shutdown(&self) {
        if let Ok(mut g) = self.tx.lock() {
            g.take();
        }
    }
}

/// Opens, checks and hashes the executable. The returned descriptor is what gets executed.
fn open_pinned(program: &std::path::Path, pin: &Digest32) -> Result<std::fs::File, SecError> {
    let refuse = |m: &'static str| SecError::new(ErrorCode::Unavailable, m);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(program)
        .map_err(|_| refuse("ckks worker executable cannot be opened"))?;
    let meta = file
        .metadata()
        .map_err(|_| refuse("ckks worker executable cannot be inspected"))?;
    if !meta.is_file() {
        return Err(refuse("ckks worker executable is not a regular file"));
    }
    if meta.mode() & 0o111 == 0 {
        return Err(refuse("ckks worker executable is not executable"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(refuse(
            "ckks worker executable must not be group/world writable",
        ));
    }
    // The effective uid owns /proc/self.
    let euid = std::fs::metadata("/proc/self")
        .map_err(|_| refuse("cannot determine the service uid"))?
        .uid();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(refuse(
            "ckks worker executable must be owned by root or the service user",
        ));
    }
    if meta.len() > MAX_PROGRAM_BYTES {
        return Err(refuse("ckks worker executable is too large"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    (&file)
        .take(MAX_PROGRAM_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refuse("ckks worker executable cannot be read"))?;
    if bytes.len() as u64 > MAX_PROGRAM_BYTES {
        return Err(refuse("ckks worker executable is too large"));
    }
    if !ct_eq(&sha256(&bytes).0, &pin.0) {
        return Err(refuse(
            "ckks worker executable does not match the pinned digest",
        ));
    }
    Ok(file)
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

struct WorkerProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    stderr_exceeded: Arc<AtomicBool>,
}

impl WorkerProcess {
    async fn spawn(shared: &Shared) -> Result<WorkerProcess, SecError> {
        let cfg = &shared.config;
        // Hashing a large executable is blocking work; keep it off the async workers.
        let (program, pin) = (cfg.program.clone(), cfg.program_sha256);
        let file = tokio::task::spawn_blocking(move || open_pinned(&program, &pin))
            .await
            .map_err(|_| SecError::internal())??;
        let exe = format!("/proc/self/fd/{}", file.as_raw_fd());
        let mut cmd = tokio::process::Command::new(&exe);
        cmd.arg0("openfhe-ckks-worker")
            .arg("serve")
            .arg("--key-dir")
            .arg(&cfg.key_dir)
            .arg("--max-frame-bytes")
            .arg(cfg.max_frame_bytes.to_string());
        if cfg.public_only {
            cmd.arg("--public-only");
        }
        cmd.env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        crate::sandbox::install(&mut cmd, &cfg.limits)?;
        let mut child = cmd
            .spawn()
            .map_err(|_| unavailable("ckks worker cannot be started"))?;
        // `spawn` returns after exec succeeded, so the descriptor is no longer needed.
        drop(file);
        inc(&shared.counters.spawned);

        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(unavailable("ckks worker pipes unavailable"));
        };
        let exceeded = Arc::new(AtomicBool::new(false));
        tokio::spawn(drain_stderr(
            stderr,
            cfg.stderr_limit_bytes,
            exceeded.clone(),
            shared.counters.clone(),
        ));
        Ok(WorkerProcess {
            child,
            stdin,
            stdout,
            stderr_exceeded: exceeded,
        })
    }

    async fn roundtrip(
        &mut self,
        payload: &[u8],
        expected: MsgType,
        max: u32,
    ) -> Result<Result<Response, WorkerErrorCode>, FrameError> {
        protocol::write_frame(&mut self.stdin, payload).await?;
        let resp = Zeroizing::new(protocol::read_frame(&mut self.stdout, max).await?);
        Response::decode(&resp, expected).map_err(|_| {
            FrameError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "desync",
            ))
        })
    }

    fn is_unhealthy(&mut self) -> bool {
        self.stderr_exceeded.load(Ordering::Relaxed) || !matches!(self.child.try_wait(), Ok(None))
    }

    fn kill(mut self, counters: &Counters) {
        inc(&counters.killed);
        let _ = self.child.start_kill();
        // Reap promptly so no zombie is left behind.
        tokio::spawn(async move {
            let _ = self.child.wait().await;
        });
    }

    async fn shutdown(mut self, counters: &Counters) {
        let payload = Request::Shutdown.encode().unwrap_or_default();
        let graceful = tokio::time::timeout(Duration::from_secs(2), async {
            let _ack = self
                .roundtrip(&payload, MsgType::Shutdown, 1024)
                .await
                .ok()?;
            self.child.wait().await.ok()
        })
        .await;
        if !matches!(graceful, Ok(Some(_))) {
            self.kill(counters);
        }
    }
}

/// Test-only copy of every worker's stderr (`testing` feature), so leakage tests can scan
/// what a worker printed. Off until [`stderr_tap::start`]; process-wide; capped at
/// [`stderr_tap::CAP_BYTES`] (bytes beyond it are counted, not kept).
#[cfg(feature = "testing")]
pub mod stderr_tap {
    use std::sync::Mutex;

    pub const CAP_BYTES: usize = 16 << 20;

    struct Tap {
        bytes: Vec<u8>,
        dropped: u64,
    }

    static TAP: Mutex<Option<Tap>> = Mutex::new(None);

    /// Start (or restart, discarding what was kept) capturing.
    pub fn start() {
        if let Ok(mut t) = TAP.lock() {
            *t = Some(Tap {
                bytes: Vec::new(),
                dropped: 0,
            });
        }
    }

    /// Stop capturing; returns the kept bytes and the number of bytes beyond the cap.
    pub fn take() -> Option<(Vec<u8>, u64)> {
        TAP.lock().ok()?.take().map(|t| (t.bytes, t.dropped))
    }

    pub(super) fn record(b: &[u8]) {
        if let Ok(mut g) = TAP.lock()
            && let Some(t) = g.as_mut()
        {
            let room = CAP_BYTES.saturating_sub(t.bytes.len()).min(b.len());
            t.bytes.extend_from_slice(&b[..room]);
            t.dropped += (b.len() - room) as u64;
        }
    }
}

async fn drain_stderr(
    mut stderr: tokio::process::ChildStderr,
    limit: u64,
    exceeded: Arc<AtomicBool>,
    counters: Arc<Counters>,
) {
    let mut buf = [0u8; 4096];
    let mut total: u64 = 0;
    loop {
        match stderr.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                #[cfg(feature = "testing")]
                stderr_tap::record(&buf[..n]);
                total = total.saturating_add(n as u64);
                counters.stderr_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if total > limit && !exceeded.swap(true, Ordering::Relaxed) {
                    inc(&counters.stderr_overflows);
                    // Only the byte count is ever reported, never the content.
                    tracing::warn!(
                        stderr_bytes = total,
                        "ckks worker exceeded its stderr budget; replacing it"
                    );
                }
            }
        }
    }
    buf.fill(0);
}

/// Spawns a worker and runs the Hello/ContextInfo handshake.
async fn start_worker(shared: &Shared) -> Result<WorkerProcess, SecError> {
    let cfg = &shared.config;
    let mut proc = WorkerProcess::spawn(shared).await?;
    let handshake = async {
        let hello = Request::Hello {
            protocol_version: PROTOCOL_VERSION,
        }
        .encode()
        .map_err(|_| SecError::internal())?;
        let hello = match proc
            .roundtrip(&hello, MsgType::Hello, cfg.max_frame_bytes)
            .await
        {
            Ok(Ok(Response::Hello(h))) => h,
            Ok(Err(code)) => return Err(code.to_sec_error()),
            _ => return Err(unavailable("ckks worker failed its handshake")),
        };
        if hello.protocol_version != PROTOCOL_VERSION {
            return Err(unavailable("ckks worker protocol version mismatch"));
        }
        let ci = Request::ContextInfo
            .encode()
            .map_err(|_| SecError::internal())?;
        let ci: WorkerContextInfo = match proc
            .roundtrip(&ci, MsgType::ContextInfo, cfg.max_frame_bytes)
            .await
        {
            Ok(Ok(Response::ContextInfo(c))) => c,
            Ok(Err(code)) => return Err(code.to_sec_error()),
            _ => return Err(unavailable("ckks worker failed its handshake")),
        };
        if ci.has_secret_key == cfg.public_only {
            return Err(SecError::new(
                ErrorCode::ContextMismatch,
                "ckks worker key role does not match the pool configuration",
            ));
        }
        {
            let mut pinned = shared
                .pinned_digest
                .lock()
                .map_err(|_| SecError::internal())?;
            match *pinned {
                Some(d) if d != ci.context_digest => {
                    return Err(SecError::new(
                        ErrorCode::ContextMismatch,
                        "ckks worker context changed",
                    ));
                }
                Some(_) => {}
                None => *pinned = Some(ci.context_digest),
            }
        }
        if let Ok(mut h) = shared.hello.lock() {
            *h = Some(hello);
        }
        Ok(())
    };
    match tokio::time::timeout(cfg.startup_timeout, handshake).await {
        Ok(Ok(())) => Ok(proc),
        Ok(Err(e)) => {
            proc.kill(&shared.counters);
            Err(e)
        }
        Err(_) => {
            proc.kill(&shared.counters);
            inc(&shared.counters.timeouts);
            Err(unavailable("ckks worker did not start in time"))
        }
    }
}

enum Outcome {
    Done(Result<Response, WorkerErrorCode>),
    Broken,
    TimedOut,
    Cancelled,
}

struct InFlight<'a>(&'a Counters);

impl<'a> InFlight<'a> {
    fn new(c: &'a Counters) -> Self {
        inc(&c.in_flight);
        InFlight(c)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn worker_loop(shared: Arc<Shared>) {
    let mut proc: Option<WorkerProcess> = None;
    loop {
        let job = {
            let mut rx = shared.rx.lock().await;
            rx.recv().await
        };
        let Some(mut job) = job else { break };
        if job.reply.is_closed() {
            inc(&shared.counters.cancellations);
            continue;
        }
        let _in_flight = InFlight::new(&shared.counters);

        if let Some(p) = proc.as_mut()
            && p.is_unhealthy()
            && let Some(p) = proc.take()
        {
            p.kill(&shared.counters);
        }
        if proc.is_none() {
            let started = tokio::select! {
                r = start_worker(&shared) => Some(r),
                _ = job.reply.closed() => None,
            };
            match started {
                Some(Ok(p)) => proc = Some(p),
                Some(Err(e)) => {
                    inc(&shared.counters.failed);
                    let _ = job.reply.send(Err(e));
                    continue;
                }
                None => {
                    inc(&shared.counters.cancellations);
                    continue;
                }
            }
        }
        let Some(p) = proc.as_mut() else { continue };

        let max = shared.config.max_frame_bytes;
        let outcome = tokio::select! {
            biased;
            _ = job.reply.closed() => Outcome::Cancelled,
            r = tokio::time::timeout(shared.config.request_timeout, p.roundtrip(&job.payload, job.msg_type, max)) => match r {
                Err(_) => Outcome::TimedOut,
                Ok(Err(_)) => Outcome::Broken,
                Ok(Ok(resp)) => Outcome::Done(resp),
            },
        };
        let (result, poisoned) = match outcome {
            Outcome::Cancelled => {
                // The worker may still be computing or holding an unread response: kill it so no
                // later request can ever read this frame.
                inc(&shared.counters.cancellations);
                (None, true)
            }
            Outcome::TimedOut => {
                inc(&shared.counters.timeouts);
                (Some(Err(unavailable("ckks worker timed out"))), true)
            }
            Outcome::Broken => (Some(Err(unavailable("ckks worker failed"))), true),
            Outcome::Done(Ok(resp)) => (Some(Ok(resp)), false),
            Outcome::Done(Err(code)) => (Some(Err(code.to_sec_error())), code.poisons_worker()),
        };
        if (poisoned || proc.as_mut().is_some_and(|p| p.is_unhealthy()))
            && let Some(p) = proc.take()
        {
            p.kill(&shared.counters);
        }
        if let Some(result) = result {
            if result.is_ok() {
                inc(&shared.counters.completed);
            } else {
                inc(&shared.counters.failed);
            }
            let _ = job.reply.send(result);
        }
    }
    if let Some(p) = proc.take() {
        p.shutdown(&shared.counters).await;
    }
}
