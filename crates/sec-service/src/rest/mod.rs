//! REST transport (axum) under `/sec/v1`, plus `/healthz` and `/readyz`.
//!
//! Per request: concurrency permit (immediate `UNAVAILABLE` when the service is saturated),
//! bearer authentication, `Content-Length` and streamed body limits (before any decoding),
//! [`crate::api::decode`], [`crate::commands::execute`]. Errors are
//! `{"error":{"code","message"}}` with the status of `ErrorCode::http_status`.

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

type S = Arc<AppState>;

pub fn router(state: S) -> Router {
    let api = Router::new()
        .route("/sec/v1/capabilities", get(h_capabilities))
        .route("/sec/v1/ckks/{context_digest}/public", get(h_ckkspublic))
        .route("/sec/v1/collections", post(h_createcollection))
        .route(
            "/sec/v1/collections/{collection_id}/manifest",
            get(h_getmanifest),
        )
        .route(
            "/sec/v1/collections/{collection_id}",
            delete(h_deletecollection),
        )
        .route(
            "/sec/v1/collections/{collection_id}/records:write",
            post(h_writerecords),
        )
        .route(
            "/sec/v1/collections/{collection_id}/records:delete",
            post(h_deleterecords),
        )
        .route(
            "/sec/v1/collections/{collection_id}/records:get",
            post(h_getrecords),
        )
        .route("/sec/v1/collections/{collection_id}/search", post(h_search))
        .route(
            "/sec/v1/collections/{collection_id}/exports",
            post(h_createexport),
        )
        .route(
            "/sec/v1/collections/{collection_id}/keys:rotate",
            post(h_rotatekey),
        )
        .route(
            "/sec/v1/collections/{collection_id}/private/sessions",
            post(h_privateopensession),
        )
        .route(
            "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/read",
            post(h_privateread),
        )
        .route(
            "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/stage",
            post(h_privatestage),
        )
        .route(
            "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/commit",
            post(h_privatecommit),
        )
        .route(
            "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/abort",
            post(h_privateabort),
        )
        .route(
            "/sec/v1/collections/{collection_id}/private/abandon",
            post(h_privateabandon),
        )
        .route(
            "/sec/v1/collections/{collection_id}/query/{operation}",
            post(h_advanced),
        )
        .route("/sec/v1/operations/{request_id}", get(h_getoperation))
        .route("/sec/v1/operations/{request_id}/ack", post(h_ackoperation))
        .route("/sec/v1/exports/{export_id}", get(h_getexport))
        .route("/sec/v1/imports", post(h_import));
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
    h_import => Import,
}

async fn not_found() -> Response {
    ApiError(SecError::new(ErrorCode::NotFound, "no such route")).into_response()
}

/// Global concurrency bound: a request that finds no free permit is refused at once.
async fn concurrency_limit(State(s): State<S>, req: Request, next: Next) -> Response {
    let Ok(_permit) = s.concurrency.clone().try_acquire_owned() else {
        return ApiError(SecError::new(
            ErrorCode::Unavailable,
            "service is at its concurrency limit",
        ))
        .into_response();
    };
    next.run(req).await
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({"status": "ok"})),
    )
        .into_response()
}

async fn readyz(State(s): State<S>) -> Response {
    let r = s.readiness().await;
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
    let limit = route.body_limit(&s.config.limits);
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return ApiError(api::limit_error()).into_response();
    }
    let bytes = match axum::body::to_bytes(body, limit).await {
        Ok(b) => b,
        Err(_) => return ApiError(api::limit_error()).into_response(),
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
