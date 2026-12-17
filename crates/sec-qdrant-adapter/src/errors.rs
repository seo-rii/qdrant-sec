//! Mapping of adapter failures to public [`SecError`]s.
//!
//! Public messages are static and generic: Qdrant response bodies, vectors, payloads, URLs and
//! the API key never appear in them (spec §11, §17). Status codes are logged via `tracing`.

use sec_protocol::{ErrorCode, SecError};

pub(crate) fn unavailable() -> SecError {
    SecError::new(ErrorCode::Unavailable, "qdrant is unavailable")
}

pub(crate) fn qdrant_internal() -> SecError {
    SecError::new(ErrorCode::Internal, "qdrant request failed")
}

pub(crate) fn bad_response() -> SecError {
    SecError::new(ErrorCode::Internal, "unexpected qdrant response")
}

pub(crate) fn invalid(message: &'static str) -> SecError {
    SecError::new(ErrorCode::InvalidArgument, message)
}

pub(crate) fn unsupported(message: &'static str) -> SecError {
    SecError::new(ErrorCode::UnsupportedCapability, message)
}

pub(crate) fn policy(message: &'static str) -> SecError {
    SecError::new(ErrorCode::PolicyMismatch, message)
}

pub(crate) fn integrity(message: &'static str) -> SecError {
    SecError::new(ErrorCode::IntegrityViolation, message)
}

/// Classify a transport-level failure. Every transport failure is `UNAVAILABLE`; the
/// underlying error text (which may contain the URL) is never logged or returned, only its
/// kind.
pub(crate) fn from_transport(op: &'static str, e: &reqwest::Error) -> SecError {
    tracing::warn!(
        op,
        timeout = e.is_timeout(),
        connect = e.is_connect(),
        "qdrant transport failure"
    );
    unavailable()
}

/// Classify a non-success HTTP status from Qdrant.
pub(crate) fn from_status(op: &'static str, status: reqwest::StatusCode) -> SecError {
    tracing::warn!(
        op,
        status = status.as_u16(),
        "qdrant returned an error status"
    );
    if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        unavailable()
    } else {
        qdrant_internal()
    }
}
