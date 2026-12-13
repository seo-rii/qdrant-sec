//! Error helpers. Every library error is a [`SecError`] with a stable [`ErrorCode`].
//!
//! Messages may name a legacy point id or field path (this is an owner-side tool and the
//! operator needs to find the offending record) but never contain plaintext, ciphertext, key
//! material or the text of a lower-level library error (spec §11, §17).

use sec_protocol::{ErrorCode, SecError};

pub type Result<T, E = SecError> = std::result::Result<T, E>;

pub(crate) fn fail<T>(code: ErrorCode, message: impl Into<String>) -> Result<T> {
    Err(SecError::new(code, message))
}

pub(crate) fn err(code: ErrorCode, message: impl Into<String>) -> SecError {
    SecError::new(code, message)
}

pub(crate) fn invalid(message: impl Into<String>) -> SecError {
    SecError::new(ErrorCode::InvalidArgument, message)
}

/// Prefix a lower-level error with the record it concerns, keeping its code.
pub(crate) fn at(point: &str, e: impl Into<SecError>) -> SecError {
    let e: SecError = e.into();
    SecError::new(e.code, format!("point {point}: {}", e.message))
}

/// Local file I/O. The OS error text (which may contain paths) is dropped; the error kind is
/// kept as a fixed label (so a missing file, a permission problem and a full disk can be told
/// apart) and logged at debug level.
pub(crate) fn io(e: std::io::Error) -> SecError {
    let label = io_kind_label(e.kind());
    tracing::debug!(kind = label, "local file access failed");
    SecError::new(
        ErrorCode::Internal,
        format!("local file access failed ({label})"),
    )
}

/// Fixed label of an I/O error kind (never the OS text).
fn io_kind_label(kind: std::io::ErrorKind) -> &'static str {
    use std::io::ErrorKind as K;
    match kind {
        K::NotFound => "not found",
        K::PermissionDenied => "permission denied",
        K::AlreadyExists => "already exists",
        K::StorageFull => "storage full",
        K::ReadOnlyFilesystem => "read-only file system",
        K::QuotaExceeded => "quota exceeded",
        K::InvalidInput | K::InvalidData => "invalid data",
        K::IsADirectory => "is a directory",
        K::NotADirectory => "not a directory",
        K::UnexpectedEof => "unexpected end of file",
        K::Interrupted => "interrupted",
        K::TimedOut => "timed out",
        _ => "other I/O error",
    }
}

/// serde messages can quote input, so they are dropped.
pub(crate) fn json(what: &str) -> impl Fn(serde_json::Error) -> SecError + '_ {
    move |_| SecError::new(ErrorCode::InvalidArgument, format!("malformed {what}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_errors_keep_their_kind_but_not_the_os_text() {
        let e = io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "/secret/path/descriptor.json",
        ));
        assert_eq!(e.code, ErrorCode::Internal);
        assert_eq!(e.message, "local file access failed (not found)");
        let e = io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(e.message.contains("permission denied"));
        let e = io(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert!(e.message.contains("storage full"));
    }
}
