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

/// Environment variable selecting the stderr log format: `text` (default) or `json` (one JSON
/// object per line, for log shippers).
pub const LOG_FORMAT_ENV: &str = "QDRANT_SEC_LOG_FORMAT";

/// How stderr logs are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogStyle {
    pub json: bool,
    /// ANSI colour codes: only for text logs to a terminal, and never with `NO_COLOR` set.
    pub ansi: bool,
}

/// Decide the stderr log style from `QDRANT_SEC_LOG_FORMAT`, whether stderr is a terminal and
/// whether `NO_COLOR` is set. An unknown format is an error (the caller falls back to text).
pub fn log_style(
    format: Option<&str>,
    stderr_is_tty: bool,
    no_color: bool,
) -> Result<LogStyle, String> {
    let json = match format.map(str::trim) {
        None | Some("") | Some("text") => false,
        Some("json") => true,
        Some(other) => return Err(format!("{LOG_FORMAT_ENV}={other:?}: expected text or json")),
    };
    Ok(LogStyle {
        json,
        ansi: !json && stderr_is_tty && !no_color,
    })
}

/// Default: logs to stderr, `info` unless `RUST_LOG` says otherwise. Text (ANSI colours only on
/// a terminal) or JSON lines with `QDRANT_SEC_LOG_FORMAT=json`.
pub fn init_stderr() {
    use std::io::IsTerminal as _;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let format = std::env::var(LOG_FORMAT_ENV).ok();
    let (style, bad) = match log_style(
        format.as_deref(),
        std::io::stderr().is_terminal(),
        std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
    ) {
        Ok(s) => (s, None),
        Err(e) => (
            LogStyle {
                json: false,
                ansi: false,
            },
            Some(e),
        ),
    };
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(true)
        .with_ansi(style.ansi);
    // A second initialization (tests) is not an error.
    let _ = if style.json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
    if let Some(e) = bad {
        tracing::warn!(error = %e, "unknown log format; using text");
    }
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

#[cfg(test)]
mod tests {
    use super::{LogStyle, log_style};

    #[test]
    fn colours_only_for_text_on_a_terminal() {
        // Regression: redirected logs used to contain ANSI escape sequences.
        let text = |ansi| LogStyle { json: false, ansi };
        assert_eq!(log_style(None, false, false), Ok(text(false)));
        assert_eq!(log_style(None, true, false), Ok(text(true)));
        assert_eq!(log_style(Some("text"), true, true), Ok(text(false)));
        assert_eq!(
            log_style(Some("json"), true, false),
            Ok(LogStyle {
                json: true,
                ansi: false
            })
        );
        assert!(log_style(Some("yaml"), false, false).is_err());
    }
}
