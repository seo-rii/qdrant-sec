//! Audit events (spec §17): principal subject, tenant, operation name, result code and a coarse
//! duration bucket only. Never ids, paths, roots, ciphertext hashes, plaintext or keys.

use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;

use crate::config::{ConfigResult, cfg_err};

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
}

/// Append-only JSON-lines audit log (optional file) mirrored to `tracing`.
pub struct AuditLog {
    file: Option<Mutex<std::fs::File>>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("file", &self.file.is_some())
            .finish()
    }
}

impl AuditLog {
    pub fn disabled() -> AuditLog {
        AuditLog { file: None }
    }

    pub fn open(path: Option<&Path>) -> ConfigResult<AuditLog> {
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
        let f = opts
            .open(path)
            .map_err(|_| cfg_err(format!("cannot open audit log {}", path.display())))?;
        Ok(AuditLog {
            file: Some(Mutex::new(f)),
        })
    }

    pub fn record(&self, event: &AuditEvent<'_>) {
        tracing::info!(
            target: "qdrant_sec::audit",
            operation = event.operation,
            subject = event.subject,
            tenant = event.tenant,
            result = event.result,
            duration = event.duration,
            detail = event.detail.unwrap_or(""),
            "audit"
        );
        if let Some(f) = &self.file {
            let Ok(mut line) = serde_json::to_vec(event) else {
                return;
            };
            line.push(b'\n');
            match f.lock() {
                Ok(mut f) => {
                    if f.write_all(&line).is_err() {
                        tracing::error!("audit log write failed");
                    }
                }
                Err(_) => tracing::error!("audit log lock poisoned"),
            }
        }
    }
}
