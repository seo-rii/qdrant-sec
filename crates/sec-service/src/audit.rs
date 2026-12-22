//! Audit events (spec §17): principal subject, tenant, operation name, result code and a coarse
//! duration bucket only. Never ids, paths, roots, ciphertext hashes, plaintext or keys.
//!
//! File writes never run on the async runtime: [`AuditLog::record`] serializes the event and
//! hands the line to a dedicated writer thread through a bounded queue
//! ([`AUDIT_QUEUE_CAPACITY`]). The writer appends each batch and `fdatasync`s it. Every event
//! is also mirrored to `tracing` synchronously.
//!
//! Failure policy (`audit.on_failure`): a write or sync error, or a full queue, loses the
//! event for the file. With `fail_open` (default) the service logs the loss and keeps serving.
//! With `fail_closed` the log turns unhealthy for good: every later API request is refused with
//! `UNAVAILABLE` (checked right after authentication) and readiness is false until the service
//! restarts with a working audit file. The request whose event was lost has already completed;
//! fail-closed bounds the unaudited window to the requests in flight at the failure.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sec_protocol::{ErrorCode, SecError};
use serde::Serialize;

use crate::config::{AuditFailurePolicy, ConfigResult, cfg_err};
use crate::metrics::Metrics;

/// Lines that may wait for the writer thread before events are counted as lost.
pub const AUDIT_QUEUE_CAPACITY: usize = 8192;

/// Coarse latency bucket; exact timings are not recorded.
pub fn duration_bucket(d: Duration) -> &'static str {
    match d.as_millis() {
        0..10 => "lt_10ms",
        10..100 => "lt_100ms",
        100..1000 => "lt_1s",
        1000..10000 => "lt_10s",
        _ => "ge_10s",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent<'a> {
    pub at_unix_ms: u64,
    pub operation: &'a str,
    pub subject: &'a str,
    pub tenant: &'a str,
    /// `OK` or the stable error code.
    pub result: &'a str,
    pub duration: &'static str,
    /// Extra static marker, e.g. `managed_decrypt` when protected fields were decrypted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    /// Pseudonymous target of a compat request: the first 16 hex digits of SHA-256 over the
    /// Qdrant collection name it addressed ([`target_digest`]). An operator who knows a
    /// collection name can find its entries; the log itself names no collection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<&'a str>,
}

/// `target` value of a Qdrant collection name: hex of the first 8 bytes of its SHA-256
/// (`printf '%s' NAME | sha256sum | cut -c1-16`).
pub fn target_digest(qdrant_collection_name: &str) -> String {
    hex::encode(&sec_protocol::sha256(qdrant_collection_name.as_bytes()).0[..8])
}

struct Shared {
    failed: AtomicBool,
    lost: AtomicU64,
}

struct Writer {
    tx: SyncSender<Vec<u8>>,
    thread: std::thread::JoinHandle<()>,
}

/// Append-only JSON-lines audit log (optional file) mirrored to `tracing`.
pub struct AuditLog {
    metrics: Arc<Metrics>,
    writer: Mutex<Option<Writer>>,
    shared: Arc<Shared>,
    policy: AuditFailurePolicy,
    has_file: bool,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("file", &self.has_file)
            .field("policy", &self.policy)
            .finish()
    }
}

fn write_batch(f: &mut std::fs::File, first: Vec<u8>, rx: &Receiver<Vec<u8>>) -> bool {
    let mut ok = f.write_all(&first).is_ok();
    // Drain what is already queued, then sync once for the whole batch.
    for _ in 0..1024 {
        match rx.try_recv() {
            Ok(line) => ok &= f.write_all(&line).is_ok(),
            Err(_) => break,
        }
    }
    ok && f.sync_data().is_ok()
}

impl AuditLog {
    pub fn disabled() -> AuditLog {
        AuditLog {
            metrics: Arc::default(),
            writer: Mutex::new(None),
            shared: Arc::new(Shared {
                failed: AtomicBool::new(false),
                lost: AtomicU64::new(0),
            }),
            policy: AuditFailurePolicy::FailOpen,
            has_file: false,
        }
    }

    pub fn open(path: Option<&Path>, policy: AuditFailurePolicy) -> ConfigResult<AuditLog> {
        let Some(path) = path else {
            return Ok(AuditLog::disabled());
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .map_err(|_| cfg_err(format!("cannot open audit log {}", path.display())))?;
        let shared = Arc::new(Shared {
            failed: AtomicBool::new(false),
            lost: AtomicU64::new(0),
        });
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(AUDIT_QUEUE_CAPACITY);
        let s = shared.clone();
        let thread = std::thread::Builder::new()
            .name("qdrant-sec-audit".into())
            .spawn(move || {
                while let Ok(line) = rx.recv() {
                    if !write_batch(&mut f, line, &rx) {
                        s.lost.fetch_add(1, Ordering::Relaxed);
                        if !s.failed.swap(true, Ordering::SeqCst) {
                            tracing::error!("audit log write failed");
                        }
                    }
                }
            })
            .map_err(|_| cfg_err("cannot start the audit writer"))?;
        Ok(AuditLog {
            metrics: Arc::default(),
            writer: Mutex::new(Some(Writer { tx, thread })),
            shared,
            policy,
            has_file: true,
        })
    }

    /// Whether an audit file is configured.
    pub fn has_file(&self) -> bool {
        self.has_file
    }

    /// `false` once a write failed under `fail_closed`.
    pub fn healthy(&self) -> bool {
        self.policy == AuditFailurePolicy::FailOpen || !self.shared.failed.load(Ordering::SeqCst)
    }

    /// `UNAVAILABLE` when the log is unhealthy (fail-closed after a write failure).
    pub fn check(&self) -> Result<(), SecError> {
        if self.healthy() {
            Ok(())
        } else {
            Err(SecError::new(
                ErrorCode::Unavailable,
                "audit log is unavailable",
            ))
        }
    }

    /// Events (or batches) that could not be written to the file.
    pub fn lost(&self) -> u64 {
        self.shared.lost.load(Ordering::Relaxed)
    }

    /// The counters every recorded event is added to ([`crate::metrics`]).
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn record(&self, event: &AuditEvent<'_>) {
        self.metrics
            .observe(event.operation, event.result, event.duration);
        tracing::info!(
            target: "qdrant_sec::audit",
            operation = event.operation,
            subject = event.subject,
            tenant = event.tenant,
            result = event.result,
            duration = event.duration,
            detail = event.detail.unwrap_or(""),
            target = event.target.unwrap_or(""),
            "audit"
        );
        if !self.has_file {
            return;
        }
        let Ok(mut line) = serde_json::to_vec(event) else {
            return;
        };
        line.push(b'\n');
        let Ok(w) = self.writer.lock() else {
            tracing::error!("audit log lock poisoned");
            return;
        };
        let Some(w) = w.as_ref() else {
            // Closed at shutdown: tracing still has the event, the file does not. Counted as
            // lost, and under `fail_closed` the log turns unhealthy.
            self.shared.lost.fetch_add(1, Ordering::Relaxed);
            if !self.shared.failed.swap(true, Ordering::SeqCst) {
                tracing::error!("audit event recorded after the audit log was closed; event lost");
            }
            return;
        };
        match w.tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.shared.lost.fetch_add(1, Ordering::Relaxed);
                if !self.shared.failed.swap(true, Ordering::SeqCst) {
                    tracing::error!("audit log writer is behind; event lost");
                }
            }
        }
    }

    /// Flush the queue and stop the writer thread (shutdown). Later events go to `tracing`
    /// only and count as lost.
    pub fn close(&self) {
        let w = match self.writer.lock() {
            Ok(mut w) => w.take(),
            Err(_) => None,
        };
        if let Some(Writer { tx, thread }) = w {
            drop(tx);
            let _ = thread.join();
        }
    }
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        self.close();
    }
}

/// `detail` of the event a [`PendingAudit`] records when its request ends without a result.
pub const DETAIL_CUT_OFF: &str = "cut_off";

/// Audit record of one request that is written however the request ends. [`Self::finish`]
/// records the result; if the guard is dropped first (the request future was dropped: cut off
/// by `limits.request_timeout_ms`, the client went away, shutdown), `Drop` records
/// `OUTCOME_PENDING` with `detail = "cut_off"`, because the request may already have changed
/// state.
pub struct PendingAudit<'a> {
    log: &'a AuditLog,
    at_unix_ms: u64,
    subject: &'a str,
    tenant: &'a str,
    started: std::time::Instant,
    /// Operation name; the request may refine it while it runs (compat classification).
    pub operation: &'static str,
    /// Pseudonymous target ([`target_digest`]), set while the request runs.
    pub target: Option<String>,
    done: bool,
}

impl<'a> PendingAudit<'a> {
    pub fn new(
        log: &'a AuditLog,
        at_unix_ms: u64,
        operation: &'static str,
        subject: &'a str,
        tenant: &'a str,
        started: std::time::Instant,
    ) -> Self {
        PendingAudit {
            log,
            at_unix_ms,
            subject,
            tenant,
            started,
            operation,
            target: None,
            done: false,
        }
    }

    /// Record the request's result (`OK` or the stable error code).
    pub fn finish(mut self, result: &str, detail: Option<&'static str>) {
        self.done = true;
        self.write(result, detail);
    }

    fn write(&self, result: &str, detail: Option<&'static str>) {
        self.log.record(&AuditEvent {
            at_unix_ms: self.at_unix_ms,
            operation: self.operation,
            subject: self.subject,
            tenant: self.tenant,
            result,
            duration: duration_bucket(self.started.elapsed()),
            detail,
            target: self.target.as_deref(),
        });
    }
}

impl Drop for PendingAudit<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.write(ErrorCode::OutcomePending.as_str(), Some(DETAIL_CUT_OFF));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> AuditEvent<'static> {
        AuditEvent {
            at_unix_ms: 1,
            operation: "search",
            subject: "s",
            tenant: "t",
            result: "OK",
            duration: "lt_10ms",
            detail: None,
            target: None,
        }
    }

    #[test]
    fn writes_lines_off_thread_and_flushes_on_close() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(Some(&p), AuditFailurePolicy::FailClosed).unwrap();
        for _ in 0..100 {
            log.record(&ev());
        }
        log.close();
        let text = std::fs::read_to_string(&p).unwrap();
        assert_eq!(text.lines().count(), 100);
        assert!(log.healthy());
        assert_eq!(log.lost(), 0);
    }

    /// A guard dropped before `finish` (its request future was dropped) still records the
    /// request, as `OUTCOME_PENDING`; a finished guard records exactly one line.
    #[test]
    fn dropped_request_is_still_audited() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(Some(&p), AuditFailurePolicy::FailClosed).unwrap();
        let started = std::time::Instant::now();
        drop(PendingAudit::new(
            &log,
            1,
            "write_records",
            "s",
            "t",
            started,
        ));
        PendingAudit::new(&log, 2, "search", "s", "t", started).finish("OK", None);
        log.close();
        let lines: Vec<serde_json::Value> = std::fs::read_to_string(&p)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["operation"], "write_records");
        assert_eq!(lines[0]["result"], "OUTCOME_PENDING");
        assert_eq!(lines[0]["detail"], DETAIL_CUT_OFF);
        assert_eq!(lines[1]["result"], "OK");
    }

    /// An event recorded after `close` cannot reach the file: it is counted as lost and a
    /// fail-closed log turns unhealthy (it used to go to `tracing` only, silently).
    #[test]
    fn record_after_close_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(Some(&p), AuditFailurePolicy::FailClosed).unwrap();
        log.record(&ev());
        log.close();
        assert!(log.healthy());
        log.record(&ev());
        assert_eq!(log.lost(), 1);
        assert!(!log.healthy());
        assert_eq!(std::fs::read_to_string(&p).unwrap().lines().count(), 1);
    }

    /// A failing file (`/dev/full`: every write is ENOSPC) makes a fail-closed log unhealthy;
    /// a fail-open log stays healthy and only counts the loss.
    #[cfg(target_os = "linux")]
    #[test]
    fn write_failure_policy() {
        let full = Path::new("/dev/full");
        let closed = AuditLog::open(Some(full), AuditFailurePolicy::FailClosed).unwrap();
        closed.record(&ev());
        closed.close();
        assert!(!closed.healthy());
        assert_eq!(closed.check().unwrap_err().code, ErrorCode::Unavailable);
        let open = AuditLog::open(Some(full), AuditFailurePolicy::FailOpen).unwrap();
        open.record(&ev());
        open.close();
        assert!(open.healthy());
        assert!(open.lost() >= 1);
    }
}
