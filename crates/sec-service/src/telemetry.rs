//! Logging setup with a redacting policy (spec §17).
//!
//! The service's own events carry only operation names, principal subjects, tenants, result
//! codes and coarse durations. Request data never reaches a `tracing` field: request types are
//! not logged, `SecError` messages are static, and key/plaintext types redact their `Debug`
//! output. Panics print only their source location, never the payload (which could quote
//! request data).

use std::path::Path;
use std::sync::Arc;

use tracing_subscriber::EnvFilter;

/// Install a panic hook that never prints the panic payload.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let (file, line) = info
            .location()
            .map(|l| (l.file(), l.line()))
            .unwrap_or(("<unknown>", 0));
        tracing::error!(file, line, "panic (payload redacted)");
        eprintln!("qdrant-sec: panic at {file}:{line} (payload redacted)");
    }));
}

/// Default: compact text logs to stderr, `info` unless `RUST_LOG` says otherwise.
pub fn init_stderr() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // A second initialization (tests) is not an error.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(true)
        .try_init();
}

/// JSON logs at `trace` level appended to `path` (tests capture everything the service and its
/// libraries log and scan it for leaked plaintext). Returns `false` if a global subscriber was
/// already installed.
pub fn init_file(path: &Path) -> bool {
    let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    else {
        return false;
    };
    let file = Arc::new(file);
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::new("trace"))
        .with_writer(file)
        .try_init()
        .is_ok()
}
