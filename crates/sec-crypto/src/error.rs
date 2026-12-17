//! Local error type of `sec-crypto`.
//!
//! Every variant carries only a static, public-safe reason: never plaintext, ciphertext, key
//! material or the text of a lower-level library error (spec §11, §17).

use sec_protocol::{ErrorCode, ProtocolError, SecError};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Malformed input: wrong length, bad encoding, invalid parameter.
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// A byte/size bound was exceeded (spec §18).
    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),
    /// AEAD authentication failed or a commitment/Merkle check did not match.
    #[error("integrity violation: {0}")]
    IntegrityViolation(&'static str),
    /// A signature did not verify, or was made by an unexpected key/algorithm.
    #[error("signature invalid")]
    SignatureInvalid,
    /// AEAD usage budget or nonce lease exhausted (spec §4.4, §17).
    #[error("budget exceeded: {0}")]
    BudgetExceeded(&'static str),
    /// The envelope is bound to a different collection/incarnation/object/key/context.
    #[error("context mismatch: {0}")]
    ContextMismatch(&'static str),
    /// OS randomness or another internal primitive failed.
    #[error("internal crypto failure")]
    Internal,
}

impl CryptoError {
    pub fn code(&self) -> ErrorCode {
        match self {
            CryptoError::InvalidInput(_) => ErrorCode::InvalidArgument,
            CryptoError::LimitExceeded(_) => ErrorCode::LimitExceeded,
            CryptoError::IntegrityViolation(_) => ErrorCode::IntegrityViolation,
            CryptoError::SignatureInvalid => ErrorCode::SignatureInvalid,
            CryptoError::BudgetExceeded(_) => ErrorCode::BudgetExceeded,
            CryptoError::ContextMismatch(_) => ErrorCode::ContextMismatch,
            CryptoError::Internal => ErrorCode::Internal,
        }
    }
}

impl From<CryptoError> for SecError {
    fn from(e: CryptoError) -> Self {
        let message = match e {
            CryptoError::InvalidInput(r) => r,
            CryptoError::LimitExceeded(r) => r,
            CryptoError::IntegrityViolation(r) => r,
            CryptoError::SignatureInvalid => "signature invalid",
            CryptoError::BudgetExceeded(r) => r,
            CryptoError::ContextMismatch(r) => r,
            CryptoError::Internal => "internal error",
        };
        SecError::new(e.code(), message)
    }
}

impl From<ProtocolError> for CryptoError {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::InvalidBase64 => CryptoError::InvalidInput("invalid base64url field"),
            ProtocolError::InvalidLength(_) => CryptoError::InvalidInput("invalid field length"),
            ProtocolError::InvalidIdentifier(_) => CryptoError::InvalidInput("invalid identifier"),
            ProtocolError::NonFiniteFloat => CryptoError::InvalidInput("non-finite number"),
            ProtocolError::Decode(_) => CryptoError::InvalidInput("malformed canonical encoding"),
            ProtocolError::InvalidValue(_) => CryptoError::InvalidInput("invalid value"),
        }
    }
}

pub type Result<T, E = CryptoError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_to_public_codes() {
        assert_eq!(
            SecError::from(CryptoError::SignatureInvalid).code,
            ErrorCode::SignatureInvalid
        );
        assert_eq!(
            SecError::from(CryptoError::BudgetExceeded("x")).code,
            ErrorCode::BudgetExceeded
        );
        assert_eq!(
            SecError::from(CryptoError::IntegrityViolation("x")).code,
            ErrorCode::IntegrityViolation
        );
        assert_eq!(
            SecError::from(CryptoError::Internal).message,
            "internal error"
        );
    }
}
