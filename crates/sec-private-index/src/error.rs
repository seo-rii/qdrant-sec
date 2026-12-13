//! Error helpers. Every public error is a [`SecError`] with a stable code and a static,
//! generic message: never plaintext, ciphertext, keys, bucket ids, leaves, roots or the text
//! of a lower-level error (spec §11, §17).

use sec_protocol::{ErrorCode, SecError};

pub type Result<T> = std::result::Result<T, SecError>;

pub(crate) fn integrity(message: &'static str) -> SecError {
    SecError::new(ErrorCode::IntegrityViolation, message)
}

pub(crate) fn invalid(message: &'static str) -> SecError {
    SecError::new(ErrorCode::InvalidArgument, message)
}

pub(crate) fn internal(message: &'static str) -> SecError {
    SecError::new(ErrorCode::Internal, message)
}

pub(crate) fn code(code: ErrorCode, message: &'static str) -> SecError {
    SecError::new(code, message)
}

/// Local file I/O failure. The OS error text (which may contain paths) is dropped.
pub(crate) fn io(_e: std::io::Error) -> SecError {
    SecError::new(ErrorCode::Internal, "local state storage failed")
}
