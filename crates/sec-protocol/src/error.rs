//! Stable public error codes (spec §11).
//!
//! Public messages must never contain ciphertext, plaintext, keys, bucket paths, checkpoint
//! contents or raw errors of lower-level libraries. Use static, generic messages.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidArgument,
    Unauthenticated,
    PermissionDenied,
    NotFound,
    AlreadyExists,
    UnsupportedCapability,
    PolicyMismatch,
    ContextMismatch,
    StaleRevision,
    LeaseFenced,
    ReplayConflict,
    BudgetExceeded,
    OutcomePending,
    SignatureInvalid,
    IntegrityViolation,
    RecoveryRequired,
    LimitExceeded,
    Unavailable,
    Internal,
}

impl ErrorCode {
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::InvalidArgument,
        ErrorCode::Unauthenticated,
        ErrorCode::PermissionDenied,
        ErrorCode::NotFound,
        ErrorCode::AlreadyExists,
        ErrorCode::UnsupportedCapability,
        ErrorCode::PolicyMismatch,
        ErrorCode::ContextMismatch,
        ErrorCode::StaleRevision,
        ErrorCode::LeaseFenced,
        ErrorCode::ReplayConflict,
        ErrorCode::BudgetExceeded,
        ErrorCode::OutcomePending,
        ErrorCode::SignatureInvalid,
        ErrorCode::IntegrityViolation,
        ErrorCode::RecoveryRequired,
        ErrorCode::LimitExceeded,
        ErrorCode::Unavailable,
        ErrorCode::Internal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidArgument => "INVALID_ARGUMENT",
            ErrorCode::Unauthenticated => "UNAUTHENTICATED",
            ErrorCode::PermissionDenied => "PERMISSION_DENIED",
            ErrorCode::NotFound => "NOT_FOUND",
            ErrorCode::AlreadyExists => "ALREADY_EXISTS",
            ErrorCode::UnsupportedCapability => "UNSUPPORTED_CAPABILITY",
            ErrorCode::PolicyMismatch => "POLICY_MISMATCH",
            ErrorCode::ContextMismatch => "CONTEXT_MISMATCH",
            ErrorCode::StaleRevision => "STALE_REVISION",
            ErrorCode::LeaseFenced => "LEASE_FENCED",
            ErrorCode::ReplayConflict => "REPLAY_CONFLICT",
            ErrorCode::BudgetExceeded => "BUDGET_EXCEEDED",
            ErrorCode::OutcomePending => "OUTCOME_PENDING",
            ErrorCode::SignatureInvalid => "SIGNATURE_INVALID",
            ErrorCode::IntegrityViolation => "INTEGRITY_VIOLATION",
            ErrorCode::RecoveryRequired => "RECOVERY_REQUIRED",
            ErrorCode::LimitExceeded => "LIMIT_EXCEEDED",
            ErrorCode::Unavailable => "UNAVAILABLE",
            ErrorCode::Internal => "INTERNAL",
        }
    }

    pub fn parse(text: &str) -> Option<ErrorCode> {
        Self::ALL.iter().copied().find(|c| c.as_str() == text)
    }

    /// HTTP status used by the REST surface. The gRPC mapping lives in `sec-service` and is
    /// tested against this table for parity.
    pub fn http_status(self) -> u16 {
        match self {
            ErrorCode::InvalidArgument => 400,
            ErrorCode::Unauthenticated => 401,
            ErrorCode::PermissionDenied => 403,
            ErrorCode::NotFound => 404,
            ErrorCode::AlreadyExists => 409,
            ErrorCode::UnsupportedCapability => 422,
            ErrorCode::PolicyMismatch => 422,
            ErrorCode::ContextMismatch => 422,
            ErrorCode::StaleRevision => 409,
            ErrorCode::LeaseFenced => 409,
            ErrorCode::ReplayConflict => 409,
            ErrorCode::BudgetExceeded => 429,
            ErrorCode::OutcomePending => 409,
            ErrorCode::SignatureInvalid => 401,
            ErrorCode::IntegrityViolation => 422,
            ErrorCode::RecoveryRequired => 423,
            ErrorCode::LimitExceeded => 413,
            ErrorCode::Unavailable => 503,
            ErrorCode::Internal => 500,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Public error. `message` must be safe to show to any caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct SecError {
    pub code: ErrorCode,
    pub message: String,
}

impl SecError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        SecError {
            code,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnsupportedCapability, message)
    }

    pub fn internal() -> Self {
        Self::new(ErrorCode::Internal, "internal error")
    }
}

/// REST error body: `{"error": {"code": "...", "message": "..."}}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub error: SecError,
}

/// Errors of local parsing/encoding inside this crate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("invalid base64url")]
    InvalidBase64,
    #[error("invalid length for {0}")]
    InvalidLength(&'static str),
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(&'static str),
    #[error("non-finite float")]
    NonFiniteFloat,
    #[error("canonical decode: {0}")]
    Decode(&'static str),
    #[error("invalid value: {0}")]
    InvalidValue(&'static str),
}

impl From<ProtocolError> for SecError {
    fn from(e: ProtocolError) -> Self {
        let msg = match e {
            ProtocolError::InvalidBase64 => "invalid base64url field",
            ProtocolError::InvalidLength(_) => "invalid field length",
            ProtocolError::InvalidIdentifier(_) => "invalid identifier",
            ProtocolError::NonFiniteFloat => "non-finite number",
            ProtocolError::Decode(_) => "malformed canonical encoding",
            ProtocolError::InvalidValue(_) => "invalid value",
        };
        SecError::invalid(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_roundtrip_and_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for c in ErrorCode::ALL {
            assert!(seen.insert(c.as_str()));
            assert_eq!(ErrorCode::parse(c.as_str()), Some(*c));
            let json = serde_json::to_string(c).unwrap();
            assert_eq!(json, format!("\"{}\"", c.as_str()));
        }
    }
}
