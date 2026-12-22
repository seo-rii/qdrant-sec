//! REST transport (axum) under `/sec/v1`, plus `/healthz` and `/readyz`.
//!
//! Per request: global concurrency permit (immediate `UNAVAILABLE` when the service is
//! saturated), bearer authentication, tenant concurrency permit (`limits.tenant_concurrency`),
//! `Content-Length` and streamed body limits plus `limits.body_read_timeout_ms` (before any
//! decoding), [`crate::api::decode`], [`crate::commands::execute`]. The whole admitted request
//! runs under `limits.request_timeout_ms` (`OUTCOME_PENDING` when cut off). `/healthz` and
//! `/readyz` (cached, see [`AppState::readiness_cached`]) are outside the API limits. Errors
//! are `{"error":{"code","message"}}` with the status of `ErrorCode::http_status`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Query, RawPathParams, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use sec_protocol::{ErrorCode, SecError};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::api::{self, Route};
use crate::app::AppState;
use crate::error::ApiError;
use sec_protocol::routes;

type S = Arc<AppState>;

pub fn router(state: S) -> Router {
    let api = Router::new()
        .route(routes::CAPABILITIES, get(h_capabilities))
        .route(routes::CKKS_PUBLIC, get(h_ckkspublic))
        .route(routes::COLLECTIONS, post(h_createcollection))
        .route(routes::MANIFEST, get(h_getmanifest))
        .route(routes::COLLECTION, delete(h_deletecollection))
        .route(routes::RECORDS_WRITE, post(h_writerecords))
        .route(routes::RECORDS_DELETE, post(h_deleterecords))
        .route(routes::RECORDS_GET, post(h_getrecords))
        .route(routes::SEARCH, post(h_search))
        .route(routes::SEARCH_BATCH, post(h_searchbatch))
        .route(routes::EXPORTS, post(h_createexport))
        .route(routes::KEYS_ROTATE, post(h_rotatekey))
        .route(routes::PRIVATE_SESSIONS, post(h_privateopensession))
        .route(routes::PRIVATE_READ, post(h_privateread))
        .route(routes::PRIVATE_STAGE, post(h_privatestage))
        .route(routes::PRIVATE_COMMIT, post(h_privatecommit))
        .route(routes::PRIVATE_ABORT, post(h_privateabort))
        .route(routes::PRIVATE_ABANDON, post(h_privateabandon))
        .route(routes::ADVANCED_QUERY, post(h_advanced))
        .route(routes::OPERATION, get(h_getoperation))
        .route(routes::OPERATION_ACK, post(h_ackoperation))
        .route(routes::EXPORT, get(h_getexport))
        .route(routes::EXPORT_PAGE, post(h_exportpage))
        .route(routes::EXPORT_FINISH, post(h_finishexport))
        .route(routes::IMPORTS, post(h_import));
    let api = if state.config.compat.enabled {
        api.route(crate::compat::PREFIX, any(crate::compat::handle))
            .route(
                &format!("{}/", crate::compat::PREFIX),
                any(crate::compat::handle),
            )
            .route(
                &format!("{}/{{*rest}}", crate::compat::PREFIX),
                any(crate::compat::handle),
            )
    } else {
        api
    };
    let api = api
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            concurrency_limit,
        ));
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .merge(api)
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

macro_rules! handlers {
    ($($name:ident => $route:ident),* $(,)?) => {$(
        async fn $name(
            st: State<S>,
            p: RawPathParams,
            q: Query<HashMap<String, String>>,
            h: HeaderMap,
            b: Body,
        ) -> Response {
            handle(st, Route::$route, p, q, h, b).await
        }
    )*};
}

handlers! {
    h_capabilities => Capabilities,
    h_ckkspublic => CkksPublic,
    h_createcollection => CreateCollection,
    h_getmanifest => GetManifest,
    h_deletecollection => DeleteCollection,
    h_writerecords => WriteRecords,
    h_deleterecords => DeleteRecords,
    h_getrecords => GetRecords,
    h_search => Search,
    h_searchbatch => SearchBatch,
    h_createexport => CreateExport,
    h_rotatekey => RotateKey,
    h_privateopensession => PrivateOpenSession,
    h_privateread => PrivateRead,
    h_privatestage => PrivateStage,
    h_privatecommit => PrivateCommit,
    h_privateabort => PrivateAbort,
    h_privateabandon => PrivateAbandon,
    h_advanced => Advanced,
    h_getoperation => GetOperation,
    h_ackoperation => AckOperation,
    h_getexport => GetExport,
    h_exportpage => ExportPage,
    h_finishexport => FinishExport,
    h_import => Import,
}

async fn not_found() -> Response {
    ApiError(SecError::new(ErrorCode::NotFound, "no such route")).into_response()
}

/// Global concurrency bound: a request that finds no free permit is refused at once. The
/// admitted request runs under `limits.request_timeout_ms`.
async fn concurrency_limit(State(s): State<S>, req: Request, next: Next) -> Response {
    let _permit = match s.admit_global() {
        Ok(p) => p,
        Err(e) => return ApiError(e).into_response(),
    };
    let deadline = std::time::Duration::from_millis(s.config.limits.request_timeout_ms);
    match tokio::time::timeout(deadline, next.run(req)).await {
        Ok(r) => r,
        Err(_) => ApiError(crate::grpc::deadline_error()).into_response(),
    }
}

/// Read a request body of at most `limit` bytes within `limits.body_read_timeout_ms`.
/// Over the limit: `LIMIT_EXCEEDED` (the rest is not read). Too slow: `UNAVAILABLE`.
pub(crate) async fn read_body(
    s: &AppState,
    body: Body,
    limit: usize,
) -> Result<axum::body::Bytes, SecError> {
    let deadline = std::time::Duration::from_millis(s.config.limits.body_read_timeout_ms);
    match tokio::time::timeout(deadline, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(b)) => Ok(b),
        Ok(Err(_)) => Err(api::limit_error()),
        Err(_) => Err(SecError::new(
            ErrorCode::Unavailable,
            "request body was not received in time",
        )),
    }
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({"status": "ok"})),
    )
        .into_response()
}

async fn readyz(State(s): State<S>) -> Response {
    let r = s.readiness_cached().await;
    let status = if r.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, axum::Json(r)).into_response()
}

async fn handle(
    State(s): State<S>,
    route: Route,
    path: RawPathParams,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let started = std::time::Instant::now();
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let principal = match api::authenticate(&s, auth, started) {
        Ok(p) => p,
        Err(e) => return ApiError(e).into_response(),
    };
    let _tenant_permit = match s.admit_tenant(&principal.tenant_id) {
        Ok(p) => p,
        Err(e) => return ApiError(e).into_response(),
    };
    let limit = route.body_limit(&s.config.limits);
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return ApiError(api::limit_error()).into_response();
    }
    let bytes = match read_body(&s, body, limit).await {
        Ok(b) => b,
        Err(e) => return ApiError(e).into_response(),
    };
    let mut params: api::Params = query;
    for (k, v) in path.iter() {
        params.insert(k.to_owned(), v.to_owned());
    }
    match api::execute_bytes(&s, &principal, route, &params, &bytes).await {
        Ok(body) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        Err(e) => ApiError(e).into_response(),
    }
}

/// Bind the REST listener and serve until the task is aborted.
pub async fn spawn(state: S, addr: SocketAddr) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let app = router(state);
    let h = tokio::spawn(async move {
        if axum::serve(listener, app).await.is_err() {
            tracing::error!("rest listener stopped");
        }
    });
    Ok((local, h))
}

/// Serve until `shutdown` resolves (graceful).
pub async fn serve(
    state: S,
    addr: SocketAddr,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("rest listener started");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown)
        .await
}
