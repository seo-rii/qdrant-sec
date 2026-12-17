//! Error mapping shared by every transport (spec §11, design §2.6).
//!
//! `ErrorCode::http_status` (sec-protocol) is the REST mapping; [`grpc_code`] is the gRPC
//! mapping. Both transports also carry the stable code name: REST in the body
//! (`{"error":{"code","message"}}`), gRPC in the `x-sec-error-code` metadata. Messages are the
//! static, public `SecError` messages; nothing else from lower layers reaches a caller.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sec_protocol::error::ErrorBody;
use sec_protocol::{ErrorCode, SecError};

/// gRPC metadata key carrying the stable error code name.
pub const ERROR_CODE_METADATA: &str = "x-sec-error-code";

/// Fixed gRPC status code of every [`ErrorCode`].
pub fn grpc_code(code: ErrorCode) -> tonic::Code {
    use tonic::Code;
    match code {
        ErrorCode::InvalidArgument => Code::InvalidArgument,
        ErrorCode::Unauthenticated => Code::Unauthenticated,
        ErrorCode::PermissionDenied => Code::PermissionDenied,
        ErrorCode::NotFound => Code::NotFound,
        ErrorCode::AlreadyExists => Code::AlreadyExists,
        ErrorCode::UnsupportedCapability => Code::Unimplemented,
        ErrorCode::PolicyMismatch => Code::FailedPrecondition,
        ErrorCode::ContextMismatch => Code::FailedPrecondition,
        ErrorCode::StaleRevision => Code::Aborted,
        ErrorCode::LeaseFenced => Code::Aborted,
        ErrorCode::ReplayConflict => Code::AlreadyExists,
        ErrorCode::BudgetExceeded => Code::ResourceExhausted,
        ErrorCode::OutcomePending => Code::Aborted,
        ErrorCode::SignatureInvalid => Code::Unauthenticated,
        ErrorCode::IntegrityViolation => Code::FailedPrecondition,
        ErrorCode::RecoveryRequired => Code::FailedPrecondition,
        ErrorCode::LimitExceeded => Code::OutOfRange,
        ErrorCode::Unavailable => Code::Unavailable,
        ErrorCode::Internal => Code::Internal,
    }
}

/// gRPC status with the stable code in `x-sec-error-code`.
pub fn grpc_status(err: &SecError) -> tonic::Status {
    let mut status = tonic::Status::new(grpc_code(err.code), err.message.clone());
    if let Ok(v) = err.code.as_str().parse() {
        status.metadata_mut().insert(ERROR_CODE_METADATA, v);
    }
    status
}

/// Recover the stable code from a gRPC status produced by [`grpc_status`].
pub fn code_from_grpc(status: &tonic::Status) -> Option<ErrorCode> {
    status
        .metadata()
        .get(ERROR_CODE_METADATA)
        .and_then(|v| v.to_str().ok())
        .and_then(ErrorCode::parse)
}

/// HTTP status of an error code.
pub fn http_status(code: ErrorCode) -> StatusCode {
    StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// REST error body bytes.
pub fn error_body(err: &SecError) -> Vec<u8> {
    serde_json::to_vec(&ErrorBody { error: err.clone() })
        .unwrap_or_else(|_| br#"{"error":{"code":"INTERNAL","message":"internal error"}}"#.to_vec())
}

/// Axum response wrapper for a [`SecError`].
#[derive(Debug)]
pub struct ApiError(pub SecError);

impl From<SecError> for ApiError {
    fn from(e: SecError) -> Self {
        ApiError(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            http_status(self.0.code),
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            error_body(&self.0),
        )
            .into_response()
    }
}

/// HTTP status classes that a gRPC code may correspond to (grpc-gateway conventions, with the
/// 413/422/423 refinements the REST surface uses). Used by the parity test.
pub fn grpc_code_allows_http(code: tonic::Code, http: u16) -> bool {
    use tonic::Code;
    matches!(
        (code, http),
        (Code::InvalidArgument, 400)
            | (Code::Unauthenticated, 401)
            | (Code::PermissionDenied, 403)
            | (Code::NotFound, 404)
            | (Code::AlreadyExists, 409)
            | (Code::Aborted, 409)
            | (Code::OutOfRange, 413)
            | (Code::Unimplemented, 422)
            | (Code::FailedPrecondition, 422)
            | (Code::FailedPrecondition, 423)
            | (Code::ResourceExhausted, 429)
            | (Code::Unavailable, 503)
            | (Code::Internal, 500)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_and_grpc_mappings_agree_for_every_code() {
        for code in ErrorCode::ALL {
            let g = grpc_code(*code);
            assert!(
                grpc_code_allows_http(g, code.http_status()),
                "{code:?}: grpc {g:?} vs http {}",
                code.http_status()
            );
            let status = grpc_status(&SecError::new(*code, "m"));
            assert_eq!(status.code(), g);
            assert_eq!(code_from_grpc(&status), Some(*code));
            let body: ErrorBody =
                serde_json::from_slice(&error_body(&SecError::new(*code, "m"))).unwrap();
            assert_eq!(body.error.code, *code);
        }
    }
}
