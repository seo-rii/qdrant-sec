//! Transport-neutral request decoding: route + path/query parameters + JSON body ->
//! [`Command`]. REST and gRPC (whose messages carry the same JSON DTOs and path parameters)
//! both use [`decode`], so there is exactly one place where input becomes a command.
//!
//! Bodies are decoded with `deny_unknown_fields` DTOs from `sec-protocol`. Decode errors are
//! `INVALID_ARGUMENT` with a static message (serde messages can quote input).

use std::collections::HashMap;

use sec_protocol::ids::{CollectionId, ExportId, RequestId, SessionId};
use sec_protocol::profile::Operation;
use sec_protocol::{Digest32, SecError};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::app::AppState;
use crate::audit::{AuditEvent, duration_bucket};
use crate::commands::Command;
use crate::config::LimitsConfig;

/// Every API route (REST path / gRPC method).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    Capabilities,
    CkksPublic,
    CreateCollection,
    GetManifest,
    DeleteCollection,
    WriteRecords,
    DeleteRecords,
    GetRecords,
    Search,
    SearchBatch,
    GetOperation,
    AckOperation,
    CreateExport,
    GetExport,
    /// Next items of a paged export.
    ExportPage,
    /// End of a paged export.
    FinishExport,
    Import,
    RotateKey,
    PrivateOpenSession,
    PrivateRead,
    PrivateStage,
    PrivateCommit,
    PrivateAbort,
    /// Owner-signed abandon of the unresolved private operations.
    PrivateAbandon,
    /// Recommend / discover / group / MMR / fusion / matrix / facet / order-by /
    /// search-by-stored-point: always `UNSUPPORTED_CAPABILITY` after the scope check.
    Advanced,
}

impl Route {
    /// Routes whose bodies can carry vectors, ciphertexts or record batches.
    pub fn large_body(self) -> bool {
        matches!(
            self,
            Route::CreateCollection
                | Route::WriteRecords
                | Route::Search
                | Route::SearchBatch
                | Route::Import
                | Route::PrivateStage
                | Route::PrivateCommit
        )
    }

    /// Body limit of this route, applied before any decoding.
    pub fn body_limit(self, limits: &LimitsConfig) -> usize {
        if self.large_body() {
            limits.max_request_bytes
        } else {
            limits.small_request_bytes
        }
    }
}

/// Path and query parameters by name.
pub type Params = HashMap<String, String>;

fn invalid(m: &'static str) -> SecError {
    SecError::invalid(m)
}

fn body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, SecError> {
    serde_json::from_slice(bytes).map_err(|e| {
        if e.is_data() {
            invalid("request body does not match the schema of this route")
        } else {
            invalid("request body is not valid JSON")
        }
    })
}

fn param<'a>(p: &'a Params, name: &'static str) -> Result<&'a str, SecError> {
    p.get(name)
        .map(String::as_str)
        .ok_or_else(|| invalid("missing path parameter"))
}

fn collection(p: &Params) -> Result<CollectionId, SecError> {
    param(p, "collection_id")?
        .parse()
        .map_err(|_| invalid("invalid collection id"))
}

fn session(p: &Params) -> Result<SessionId, SecError> {
    param(p, "session_id")?
        .parse()
        .map_err(|_| invalid("invalid session id"))
}

fn export(p: &Params) -> Result<ExportId, SecError> {
    param(p, "export_id")?
        .parse()
        .map_err(|_| invalid("invalid export id"))
}

fn request_id(p: &Params) -> Result<RequestId, SecError> {
    RequestId::new(param(p, "request_id")?).map_err(|_| invalid("invalid request id"))
}

fn empty(bytes: &[u8]) -> Result<(), SecError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        Ok(())
    } else {
        Err(invalid("this route takes no request body"))
    }
}

/// Body of `POST /collections/{id}/keys:rotate`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateKeyRequest {
    pub request_id: RequestId,
}

/// Decode one request into a command.
pub fn decode(route: Route, p: &Params, bytes: &[u8]) -> Result<Command, SecError> {
    use sec_policy::Command as P;
    let cmd = match route {
        Route::Capabilities => {
            empty(bytes)?;
            return Ok(Command::Capabilities);
        }
        Route::CkksPublic => {
            empty(bytes)?;
            let d: Digest32 = serde_json::from_value(serde_json::Value::String(
                param(p, "context_digest")?.to_owned(),
            ))
            .map_err(|_| invalid("invalid context digest"))?;
            return Ok(Command::CkksPublic { context_digest: d });
        }
        Route::GetExport => {
            empty(bytes)?;
            return Ok(Command::GetExport {
                collection_id: collection(p)?,
                export_id: export(p)?,
            });
        }
        Route::ExportPage => {
            return Ok(Command::ExportPage {
                export_id: export(p)?,
                request: body(bytes)?,
            });
        }
        Route::FinishExport => {
            return Ok(Command::FinishExport {
                export_id: export(p)?,
                request: body(bytes)?,
            });
        }
        Route::CreateCollection => P::CreateCollection(body(bytes)?),
        Route::GetManifest => {
            empty(bytes)?;
            P::GetManifest {
                collection_id: collection(p)?,
            }
        }
        Route::DeleteCollection => {
            empty(bytes)?;
            let request_id = match p.get("request_id") {
                Some(r) => RequestId::new(r.as_str()).map_err(|_| invalid("invalid request id"))?,
                None => RequestId::new(format!("delete-{}", uuid::Uuid::new_v4().simple()))
                    .map_err(|_| SecError::internal())?,
            };
            P::DeleteCollection {
                collection_id: collection(p)?,
                request_id,
            }
        }
        Route::WriteRecords => P::WriteRecords {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::DeleteRecords => P::DeleteRecords {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::GetRecords => P::GetRecords {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::Search => P::Search {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::SearchBatch => P::SearchBatch {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::GetOperation => {
            empty(bytes)?;
            P::GetOperation {
                collection_id: match p.get("collection_id") {
                    Some(_) => Some(collection(p)?),
                    None => None,
                },
                request_id: request_id(p)?,
            }
        }
        Route::AckOperation => P::AckOperation {
            request_id: request_id(p)?,
            request: body(bytes)?,
        },
        Route::CreateExport => P::CreateExport {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::Import => P::Import(body(bytes)?),
        Route::RotateKey => {
            let r: RotateKeyRequest = body(bytes)?;
            P::RotateKey {
                collection_id: collection(p)?,
                request_id: r.request_id,
            }
        }
        Route::PrivateOpenSession => P::PrivateOpenSession {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::PrivateRead => P::PrivateRead {
            collection_id: collection(p)?,
            session_id: session(p)?,
            request: body(bytes)?,
        },
        Route::PrivateStage => P::PrivateStage {
            collection_id: collection(p)?,
            session_id: session(p)?,
            request: body(bytes)?,
        },
        Route::PrivateCommit => P::PrivateCommit {
            collection_id: collection(p)?,
            session_id: session(p)?,
            request: body(bytes)?,
        },
        Route::PrivateAbort => P::PrivateAbort {
            collection_id: collection(p)?,
            session_id: session(p)?,
            request: body(bytes)?,
        },
        Route::PrivateAbandon => P::PrivateAbandon {
            collection_id: collection(p)?,
            request: body(bytes)?,
        },
        Route::Advanced => {
            // The body is not interpreted: no advanced operation has an execution plan.
            let operation = Operation::parse(param(p, "operation")?)
                .filter(|op| sec_policy::ADVANCED_OPERATIONS.contains(op))
                .ok_or_else(|| invalid("unknown advanced operation"))?;
            P::Advanced {
                collection_id: collection(p)?,
                operation,
            }
        }
    };
    Ok(Command::Policy(cmd))
}

/// `LIMIT_EXCEEDED` for a body over the route limit.
pub fn limit_error() -> SecError {
    SecError::new(
        sec_protocol::ErrorCode::LimitExceeded,
        "request body exceeds the limit",
    )
}

/// Authenticate the value of an `Authorization` header / `authorization` metadata entry.
/// Failures are audited with the result code only.
pub fn authenticate(
    state: &AppState,
    authorization: Option<&str>,
    started: std::time::Instant,
) -> Result<sec_policy::Principal, SecError> {
    let principal = state.tokens.authenticate(authorization).inspect_err(|e| {
        state.audit.record(&AuditEvent {
            at_unix_ms: state.clock.now_ms(),
            operation: "authenticate",
            subject: "-",
            tenant: "-",
            result: e.code.as_str(),
            duration: duration_bucket(started.elapsed()),
            detail: None,
            target: None,
        });
    })?;
    // `audit.on_failure = "fail_closed"`: nothing is served once audit records are lost.
    state.audit.check()?;
    Ok(principal)
}

/// The transport-neutral part of every request after authentication: route body limit,
/// [`decode`], [`crate::commands::execute`], JSON encoding of the output. REST and gRPC both
/// call this, so the same bytes in produce the same bytes (or the same error) out.
pub async fn execute_bytes(
    state: &AppState,
    principal: &sec_policy::Principal,
    route: Route,
    params: &Params,
    body: &[u8],
) -> Result<Vec<u8>, SecError> {
    if body.len() > route.body_limit(&state.config.limits) {
        return Err(limit_error());
    }
    let command = decode(route, params, body)?;
    let out = crate::commands::execute(state, principal, command).await?;
    serde_json::to_vec(&out).map_err(|_| SecError::internal())
}
