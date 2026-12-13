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

/// Local file I/O. The OS error text (which may contain paths) is dropped.
pub(crate) fn io(_e: std::io::Error) -> SecError {
    SecError::new(ErrorCode::Internal, "local file access failed")
}

/// serde messages can quote input, so they are dropped.
pub(crate) fn json(what: &str) -> impl Fn(serde_json::Error) -> SecError + '_ {
    move |_| SecError::new(ErrorCode::InvalidArgument, format!("malformed {what}"))
}
