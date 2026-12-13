//! Error helpers. Every public error of the SDK is a [`SecError`] with a stable
//! [`ErrorCode`] (spec §11). Messages are static and never contain key material, plaintext,
//! ciphertext, paths of local files or the text of a lower-level library error (spec §17).

use sec_protocol::{ErrorCode, SecError};

/// Result alias used throughout the SDK.
pub type Result<T, E = SecError> = std::result::Result<T, E>;

pub(crate) fn err(code: ErrorCode, message: &'static str) -> SecError {
    SecError::new(code, message)
}

pub(crate) fn invalid(message: &'static str) -> SecError {
    SecError::new(ErrorCode::InvalidArgument, message)
}

pub(crate) fn integrity(message: &'static str) -> SecError {
    SecError::new(ErrorCode::IntegrityViolation, message)
}

pub(crate) fn internal(message: &'static str) -> SecError {
    SecError::new(ErrorCode::Internal, message)
}

/// Local file I/O failure. The OS error text (which may contain paths) is dropped.
pub(crate) fn io(_e: std::io::Error) -> SecError {
    SecError::new(ErrorCode::Internal, "local key or state storage failed")
}

/// JSON (de)serialization of local files or responses. serde messages can quote input, so
/// they are dropped.
pub(crate) fn json(_e: serde_json::Error) -> SecError {
    SecError::new(ErrorCode::Internal, "malformed JSON document")
}

/// True for outcomes that must never be read as "the server did not apply the request"
/// (spec §13.3 (7), §15): the request may or may not have been applied.
pub fn outcome_unknown(e: &SecError) -> bool {
    matches!(e.code, ErrorCode::OutcomePending | ErrorCode::Unavailable)
}
