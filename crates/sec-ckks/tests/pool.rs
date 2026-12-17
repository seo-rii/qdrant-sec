//! WorkerPool behaviour against the scripted plaintext test worker (`sec-ckks-test-worker`).
//! These tests need no OpenFHE and always run.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sec_ckks::fake::{encode_fake_ciphertext, fake_context_digest};
use sec_ckks::pool::{ResourceLimits, WorkerPool, WorkerPoolConfig};
use sec_ckks::profile::query_digest;
use sec_ckks::protocol::{EvalPlan, MsgType, PROTOCOL_VERSION, Request, Response};
use sec_ckks::{OpenFheWorkerBackend, PoolStats};
use sec_protocol::profile::Distance;
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};

fn worker_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sec-ckks-test-worker"))
}

fn worker_sha() -> Digest32 {
    sha256(&std::fs::read(worker_bin()).unwrap())
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new(scenario: &str) -> Env {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("scenario.txt"), scenario).unwrap();
        Env { dir }
    }

    fn config(&self) -> WorkerPoolConfig {
        let mut c = WorkerPoolConfig::new(worker_bin(), worker_sha(), self.dir.path());
        c.workers = 1;
        c.queue_capacity = 4;
        c.request_timeout = Duration::from_secs(10);
        c.startup_timeout = Duration::from_secs(10);
        c.max_frame_bytes = 1 << 20;
        c.limits = ResourceLimits {
            address_space_bytes: Some(1 << 30),
            cpu_seconds: Some(60),
            open_files: 32,
        };
        c
    }
}

async fn hello(pool: &WorkerPool) -> Result<String, SecError> {
    match pool
        .call(&Request::Hello {
            protocol_version: PROTOCOL_VERSION,
        })
        .await?
    {
        Response::Hello(h) => Ok(h.build_id),
        other => panic!("unexpected {other:?}"),
    }
}

fn score_request<'a>(q: &'a [u8], recs: Vec<&'a [u8]>, seed: &[u8]) -> Request<'a> {
    Request::ScoreBatch {
        plan: EvalPlan {
            operation_id: "op".into(),
            query_digest: query_digest(q),
            context_digest: fake_context_digest(seed),
            revision: 1,
            metric: Distance::Dot,
            expected_count: recs.len() as u32,
            result_mask: true,
        },
        query_ct: q,
        record_cts: recs,
    }
}

async fn wait_for(pool: &WorkerPool, what: &str, f: impl Fn(&PoolStats) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f(&pool.stats()) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {:?}",
            pool.stats()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn probe_field<'a>(probe: &'a str, key: &str) -> &'a str {
    probe
        .split(';')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("missing {key} in {probe}"))
}

#[tokio::test]
async fn roundtrip_and_sandbox_as_seen_by_the_worker() {
    let env = Env::new("alloc_mb=2048\n");
    let pool = WorkerPool::start(env.config()).await.unwrap();
    let probe = hello(&pool).await.unwrap();
    assert_eq!(probe_field(&probe, "env"), "0", "{probe}");
    assert_eq!(probe_field(&probe, "cwd"), "/");
    // stdin, stdout, stderr and the directory handle used to count them.
    assert!(
        probe_field(&probe, "fds").parse::<u32>().unwrap() <= 4,
        "{probe}"
    );
    assert_eq!(probe_field(&probe, "fsize"), "0");
    assert_eq!(probe_field(&probe, "core"), "0");
    assert_eq!(probe_field(&probe, "nofile"), "32");
    assert_eq!(probe_field(&probe, "cpu"), "60");
    assert_eq!(probe_field(&probe, "as"), (1u64 << 30).to_string());
    assert_eq!(
        probe_field(&probe, "alloc"),
        "denied",
        "RLIMIT_AS must stop a 2 GiB reservation"
    );
    assert_eq!(
        pool.pinned_context_digest(),
        Some(fake_context_digest(b"test"))
    );

    let q = encode_fake_ciphertext(&[1.0, 0.5]);
    let a = encode_fake_ciphertext(&[0.5, 0.5]);
    let b = encode_fake_ciphertext(&[-1.0, 0.0]);
    match pool
        .call(&score_request(&q, vec![&a, &b], b"test"))
        .await
        .unwrap()
    {
        Response::ScoreBatch(s) => assert_eq!(s, vec![0.75, -1.0]),
        other => panic!("{other:?}"),
    }
    let s = pool.stats();
    assert_eq!(s.spawned, 1);
    assert_eq!(s.completed, 2);
    assert_eq!(s.in_flight, 0);
}

#[tokio::test]
async fn unlimited_address_space_allows_the_same_allocation() {
    let env = Env::new("alloc_mb=2048\n");
    let mut cfg = env.config();
    cfg.limits.address_space_bytes = None;
    let pool = WorkerPool::start(cfg).await.unwrap();
    let probe = hello(&pool).await.unwrap();
    assert_eq!(probe_field(&probe, "alloc"), "ok", "{probe}");
}

#[tokio::test]
async fn executable_pin_is_enforced() {
    let env = Env::new("");
    let mut cfg = env.config();
    cfg.program_sha256 = sha256(b"some other binary");
    let e = WorkerPool::start(cfg).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(e.message.contains("pinned digest"));

    // Symlinks are refused (O_NOFOLLOW) even when the target matches the pin.
    let link = env.dir.path().join("worker-link");
    std::os::unix::fs::symlink(worker_bin(), &link).unwrap();
    let mut cfg = env.config();
    cfg.program = link;
    assert!(WorkerPool::start(cfg).await.is_err());

    // Relative paths are refused.
    let mut cfg = env.config();
    cfg.program = PathBuf::from("sec-ckks-test-worker");
    assert_eq!(
        WorkerPool::start(cfg).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // A group/world-writable copy is refused.
    let copy = env.dir.path().join("worker-copy");
    std::fs::copy(worker_bin(), &copy).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut cfg = env.config();
    cfg.program = copy;
    assert!(WorkerPool::start(cfg).await.is_err());
}

#[tokio::test]
async fn timeout_kills_and_replaces_the_worker() {
    let env = Env::new("score_sleep_ms=3000\n");
    let mut cfg = env.config();
    cfg.request_timeout = Duration::from_millis(300);
    let pool = WorkerPool::start(cfg).await.unwrap();
    let q = encode_fake_ciphertext(&[1.0]);
    let started = Instant::now();
    let e = pool
        .call(&score_request(&q, vec![&q], b"test"))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(started.elapsed() < Duration::from_secs(2));
    let s = pool.stats();
    assert_eq!(s.timeouts, 1);
    assert_eq!(s.killed, 1);
    // The replacement passes the handshake and serves normally.
    hello(&pool).await.unwrap();
    assert_eq!(pool.stats().spawned, 2);
}

#[tokio::test]
async fn dropped_request_kills_the_worker_without_desync() {
    let env = Env::new("score_sleep_ms=1500\n");
    let pool = Arc::new(WorkerPool::start(env.config()).await.unwrap());
    hello(&pool).await.unwrap();
    let q = encode_fake_ciphertext(&[1.0]);
    let r = tokio::time::timeout(
        Duration::from_millis(200),
        pool.call(&score_request(&q, vec![&q], b"test")),
    )
    .await;
    assert!(r.is_err(), "request should still be running");
    wait_for(&pool, "cancellation", |s| {
        s.cancellations == 1 && s.killed == 1
    })
    .await;
    // The next request must get its own response, never the abandoned ScoreBatch result.
    let probe = hello(&pool).await.unwrap();
    assert!(probe.starts_with("probe;"));
    assert_eq!(pool.stats().spawned, 2);
}

#[tokio::test]
async fn full_queue_fails_fast_with_budget_exceeded() {
    let env = Env::new("score_sleep_ms=800\n");
    let mut cfg = env.config();
    cfg.queue_capacity = 1;
    let pool = Arc::new(WorkerPool::start(cfg).await.unwrap());
    hello(&pool).await.unwrap();
    let run = |pool: Arc<WorkerPool>| async move {
        let q = encode_fake_ciphertext(&[1.0]);
        pool.call(&score_request(&q, vec![&q], b"test"))
            .await
            .map(|_| ())
    };
    let first = tokio::spawn(run(pool.clone()));
    wait_for(&pool, "first request in flight", |s| s.in_flight == 1).await;
    let second = tokio::spawn(run(pool.clone()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    let e = run(pool.clone()).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::BudgetExceeded);
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "must not wait for a worker"
    );
    assert_eq!(pool.stats().queue_rejections, 1);
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
}

#[tokio::test]
async fn garbage_or_crashing_workers_are_replaced() {
    for scenario in ["score_garbage=1\n", "score_crash=1\n"] {
        let env = Env::new(scenario);
        let pool = WorkerPool::start(env.config()).await.unwrap();
        let q = encode_fake_ciphertext(&[1.0]);
        let e = pool
            .call(&score_request(&q, vec![&q], b"test"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable, "{scenario}");
        assert!(
            !e.message.contains("dead"),
            "no raw worker output in errors"
        );
        hello(&pool).await.unwrap();
        assert_eq!(pool.stats().spawned, 2, "{scenario}");
    }
}

#[tokio::test]
async fn malformed_frames_poison_the_worker() {
    let env = Env::new("");
    let pool = WorkerPool::start(env.config()).await.unwrap();
    hello(&pool).await.unwrap();
    let e = pool
        .call_raw(b"\x00garbage".to_vec(), MsgType::Hello)
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal);
    hello(&pool).await.unwrap();
    assert_eq!(pool.stats().spawned, 2);
}

#[tokio::test]
async fn stderr_flood_is_counted_not_logged_and_replaces_the_worker() {
    let env = Env::new("stderr_bytes=100000\n");
    let mut cfg = env.config();
    cfg.stderr_limit_bytes = 16 * 1024;
    let pool = WorkerPool::start(cfg).await.unwrap();
    hello(&pool).await.unwrap();
    wait_for(&pool, "stderr overflow", |s| s.stderr_overflows >= 1).await;
    hello(&pool).await.unwrap();
    let s = pool.stats();
    assert!(s.stderr_bytes >= 100_000);
    assert!(s.spawned >= 2, "{s:?}");
}

/// The test-only stderr tap (`testing` feature) sees exactly what the worker printed; the
/// leakage test in sec-service relies on it to scan OpenFHE worker stderr.
#[tokio::test]
async fn stderr_tap_captures_worker_stderr() {
    sec_ckks::pool::stderr_tap::start();
    let env = Env::new("stderr_bytes=3000\n");
    let pool = WorkerPool::start(env.config()).await.unwrap();
    hello(&pool).await.unwrap();
    wait_for(&pool, "stderr drained", |s| s.stderr_bytes >= 3000).await;
    let (bytes, dropped) = sec_ckks::pool::stderr_tap::take().expect("tap started");
    assert_eq!(dropped, 0);
    // Other tests of this binary may run workers at the same time; ours wrote 3000 'x'.
    assert!(
        bytes.windows(3000).any(|w| w.iter().all(|b| *b == b'x')),
        "{} bytes captured",
        bytes.len()
    );
    assert!(
        sec_ckks::pool::stderr_tap::take().is_none(),
        "take stops it"
    );
}

#[tokio::test]
async fn worker_cannot_write_files() {
    let out = tempfile::tempdir().unwrap();
    let target = out.path().join("leak.txt");
    let env = Env::new(&format!("score_write_file={}\n", target.display()));
    let pool = WorkerPool::start(env.config()).await.unwrap();
    let q = encode_fake_ciphertext(&[1.0]);
    let e = pool
        .call(&score_request(&q, vec![&q], b"test"))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    // RLIMIT_FSIZE=0: the file may be created but never receives a byte.
    let len = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
    assert_eq!(len, 0);
}

#[tokio::test]
async fn cpu_limit_kills_a_spinning_worker() {
    let env = Env::new("score_spin=1\n");
    let mut cfg = env.config();
    cfg.limits.cpu_seconds = Some(1);
    cfg.request_timeout = Duration::from_secs(30);
    let pool = WorkerPool::start(cfg).await.unwrap();
    let q = encode_fake_ciphertext(&[1.0]);
    let started = Instant::now();
    let e = pool
        .call(&score_request(&q, vec![&q], b"test"))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        pool.stats().timeouts,
        0,
        "killed by RLIMIT_CPU, not by the pool timeout"
    );
}

#[tokio::test]
async fn context_digest_is_pinned_across_restarts() {
    // Each process reports a different context: the replacement must be refused.
    let env = Env::new("digest_per_process=1\n");
    let pool = WorkerPool::start(env.config()).await.unwrap();
    hello(&pool).await.unwrap();
    let pinned = pool.pinned_context_digest().unwrap();
    let _ = pool.call_raw(b"garbage".to_vec(), MsgType::Hello).await;
    let e = hello(&pool).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::ContextMismatch);
    assert_eq!(pool.pinned_context_digest(), Some(pinned));

    // A configured expected digest is enforced from the first worker on.
    let env = Env::new("");
    let mut cfg = env.config();
    cfg.expected_context_digest = Some(sha256(b"manifest digest"));
    let pool = WorkerPool::start(cfg).await.unwrap();
    assert_eq!(
        hello(&pool).await.unwrap_err().code,
        ErrorCode::ContextMismatch
    );
}

#[tokio::test]
async fn public_only_workers_refuse_scoring() {
    let env = Env::new("");
    let mut cfg = env.config();
    cfg.public_only = true;
    let pool = WorkerPool::start(cfg).await.unwrap();
    let q = encode_fake_ciphertext(&[1.0]);
    let e = pool
        .call(&score_request(&q, vec![&q], b"test"))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    match pool
        .call(&Request::Encrypt {
            vectors: vec![vec![0.5]],
        })
        .await
        .unwrap()
    {
        Response::Encrypt(c) => assert_eq!(c.len(), 1),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn oversized_requests_never_reach_a_worker() {
    let env = Env::new("");
    let mut cfg = env.config();
    cfg.max_frame_bytes = 4096;
    let pool = WorkerPool::start(cfg).await.unwrap();
    let big = vec![0u8; 8192];
    let e = pool
        .call(&score_request(&big, vec![&big], b"test"))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::LimitExceeded);
    assert_eq!(pool.stats().spawned, 0);
}

#[tokio::test]
async fn shutdown_stops_accepting_requests() {
    let env = Env::new("");
    let pool = WorkerPool::start(env.config()).await.unwrap();
    hello(&pool).await.unwrap();
    pool.shutdown();
    assert_eq!(hello(&pool).await.unwrap_err().code, ErrorCode::Unavailable);
}

#[tokio::test]
async fn real_backend_refuses_a_fake_worker() {
    let env = Env::new("");
    let pool = Arc::new(WorkerPool::start(env.config()).await.unwrap());
    let e = OpenFheWorkerBackend::connect(pool, None).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::ContextMismatch);
}

#[tokio::test]
async fn several_workers_serve_concurrently() {
    let env = Env::new("score_sleep_ms=1000\n");
    let mut cfg = env.config();
    cfg.workers = 4;
    cfg.queue_capacity = 16;
    let pool = Arc::new(WorkerPool::start(cfg).await.unwrap());
    let started = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let q = encode_fake_ciphertext(&[i as f64 / 8.0]);
            let one = encode_fake_ciphertext(&[1.0]);
            match pool
                .call(&score_request(&q, vec![&one], b"test"))
                .await
                .unwrap()
            {
                Response::ScoreBatch(s) => assert_eq!(s, vec![i as f64 / 8.0]),
                other => panic!("{other:?}"),
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let s = pool.stats();
    assert_eq!(s.spawned, 4);
    assert_eq!(s.completed, 8);
    // 8 requests x 1 s on 4 workers: about 2 s in 2 rounds, against 8 s serial.
    // The bound leaves room for a loaded CI runner and still fails if the
    // workers serve one request at a time.
    assert!(
        started.elapsed() < Duration::from_millis(6000),
        "{:?}",
        started.elapsed()
    );
}
