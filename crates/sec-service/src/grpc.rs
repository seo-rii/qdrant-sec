//! gRPC transport (tonic) for `qdrant_sec.v1.SecService` (proto/qdrant_sec/v1/sec.proto).
//!
//! Every RPC carries the REST route's JSON body and its path/query parameters
//! (`JsonRequest{path, body}`) and is served by the same pipeline as REST. Admission happens
//! at the HTTP level, in [`AdmissionLayer`], **before tonic reads or decodes any of the
//! message**: global concurrency permit -> bearer authentication (`authorization` header) ->
//! tenant concurrency permit -> the request body is read under the route's size limit (plus
//! [`ENVELOPE_ALLOWANCE`]) and `limits.body_read_timeout_ms`. Only then does tonic decode the
//! buffered message and the handler run [`crate::api::decode`] ->
//! [`crate::commands::execute`] under `limits.request_timeout_ms`. An unauthenticated or
//! over-limit call is answered as soon as its headers (or the first bytes beyond the limit)
//! arrive; the rest of its body is never read. A success returns the same JSON bytes as the
//! REST route; an error is a `tonic::Status` with the fixed code of
//! [`crate::error::grpc_code`], the public message, and the stable code name in the
//! `x-sec-error-code` metadata.
//!
//! The server also bounds HTTP/2 streams per connection
//! (`limits.grpc_max_concurrent_streams`) and sends keepalive pings, so dead peers are
//! dropped.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::http;
use sec_policy::Principal;
use sec_protocol::{ErrorCode, SecError};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Status};

use crate::api::{self, Params, Route};
use crate::app::AppState;
use crate::error::grpc_status;
use crate::proto::sec_service_server::{SecService, SecServiceServer};
use crate::proto::{JsonRequest, JsonResponse};

/// Allowance for the path map and protobuf framing on top of the largest JSON body.
pub const ENVELOPE_ALLOWANCE: usize = 64 << 10;

/// What [`AdmissionLayer`] established for one call: the principal and the permits held
/// until the handler returns.
#[derive(Debug)]
pub struct Admitted {
    principal: Principal,
    _global: OwnedSemaphorePermit,
    _tenant: OwnedSemaphorePermit,
}

/// Route of a gRPC path `/qdrant_sec.v1.SecService/<Method>`.
fn route_of_path(path: &str) -> Option<Route> {
    static MAP: OnceLock<HashMap<String, Route>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        RPC_ROUTES
            .iter()
            .map(|(rpc, route)| {
                let camel: String = rpc
                    .split('_')
                    .map(|w| {
                        let mut c = w.chars();
                        c.next()
                            .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                            .unwrap_or_default()
                    })
                    .collect();
                (format!("/qdrant_sec.v1.SecService/{camel}"), *route)
            })
            .collect()
    });
    map.get(path).copied()
}

fn status_response(e: &SecError) -> http::Response<tonic::body::Body> {
    grpc_status(e).into_http()
}

/// `OUTCOME_PENDING` for a call cut off by `limits.request_timeout_ms`.
pub(crate) fn deadline_error() -> SecError {
    SecError::new(
        ErrorCode::OutcomePending,
        "request deadline exceeded; the outcome is unknown",
    )
}

/// Tower layer that admits gRPC calls before their body is read (see the module docs).
#[derive(Debug, Clone)]
pub struct AdmissionLayer {
    state: Arc<AppState>,
}

impl AdmissionLayer {
    pub fn new(state: Arc<AppState>) -> AdmissionLayer {
        AdmissionLayer { state }
    }
}

impl<S> tower::Layer<S> for AdmissionLayer {
    type Service = AdmissionService<S>;

    fn layer(&self, inner: S) -> AdmissionService<S> {
        AdmissionService {
            state: self.state.clone(),
            inner,
        }
    }
}

/// See [`AdmissionLayer`].
#[derive(Debug, Clone)]
pub struct AdmissionService<S> {
    state: Arc<AppState>,
    inner: S,
}

type BoxFut<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

/// Admit one call: permits, authentication, bounded body read. `Err` is the refusal.
async fn admit(
    state: &Arc<AppState>,
    route: Route,
    req: http::Request<tonic::body::Body>,
) -> Result<http::Request<tonic::body::Body>, SecError> {
    let started = Instant::now();
    let global = state.admit_global()?;
    let auth = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let principal = api::authenticate(state, auth, started)?;
    let tenant = state.admit_tenant(&principal.tenant_id)?;
    let (mut parts, body) = req.into_parts();
    // gRPC framing: 5-byte message prefix, then the protobuf `JsonRequest`.
    let limit = route
        .body_limit(&state.config.limits)
        .saturating_add(ENVELOPE_ALLOWANCE)
        .saturating_add(5);
    let bytes = crate::rest::read_body(state, axum::body::Body::new(body), limit).await?;
    parts.extensions.insert(Arc::new(Admitted {
        principal,
        _global: global,
        _tenant: tenant,
    }));
    Ok(http::Request::from_parts(
        parts,
        tonic::body::Body::new(http_body_util::Full::new(bytes)),
    ))
}

impl<S> tower::Service<http::Request<tonic::body::Body>> for AdmissionService<S>
where
    S: tower::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = S::Error;
    type Future = BoxFut<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        // The readied service handles this call; a fresh clone takes its place.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let state = self.state.clone();
        Box::pin(async move {
            let Some(route) = route_of_path(req.uri().path()) else {
                // Unknown method: tonic answers UNIMPLEMENTED without reading the body.
                return inner.call(req).await;
            };
            let req = match admit(&state, route, req).await {
                Ok(r) => r,
                Err(e) => return Ok(status_response(&e)),
            };
            let deadline = Duration::from_millis(state.config.limits.request_timeout_ms);
            match tokio::time::timeout(deadline, inner.call(req)).await {
                Ok(r) => r,
                Err(_) => Ok(status_response(&deadline_error())),
            }
        })
    }
}

/// The gRPC service over one [`AppState`].
#[derive(Debug, Clone)]
pub struct GrpcService {
    state: Arc<AppState>,
}

impl GrpcService {
    pub fn new(state: Arc<AppState>) -> GrpcService {
        GrpcService { state }
    }

    /// The tonic server wrapper with the configured message limits.
    pub fn server(state: Arc<AppState>) -> SecServiceServer<GrpcService> {
        let max = state
            .config
            .limits
            .max_request_bytes
            .saturating_add(ENVELOPE_ALLOWANCE);
        // The gRPC length prefix is a u32, so no response frame exceeds 4 GiB; bulky
        // responses are bounded earlier by the manifest's `max_response_bytes`.
        SecServiceServer::new(GrpcService::new(state))
            .max_decoding_message_size(max)
            .max_encoding_message_size(u32::MAX as usize)
    }

    async fn call(
        &self,
        route: Route,
        req: Request<JsonRequest>,
    ) -> Result<Response<JsonResponse>, Status> {
        let s = &self.state;
        // Admission ran in `AdmissionLayer`; without it (a server assembled without the
        // layer) nothing is served.
        let Some(admitted) = req.extensions().get::<Arc<Admitted>>().cloned() else {
            return Err(grpc_status(&SecError::internal()));
        };
        let JsonRequest { path, body } = req.into_inner();
        let params: Params = path;
        let out = api::execute_bytes(s, &admitted.principal, route, &params, &body)
            .await
            .map_err(|e| grpc_status(&e))?;
        Ok(Response::new(JsonResponse { body: out }))
    }
}

macro_rules! rpcs {
    ($($method:ident => $route:ident),* $(,)?) => {
        #[tonic::async_trait]
        impl SecService for GrpcService {
            $(
                async fn $method(
                    &self,
                    request: Request<JsonRequest>,
                ) -> Result<Response<JsonResponse>, Status> {
                    self.call(Route::$route, request).await
                }
            )*
        }

        /// RPC method name of every route (the parity test drives both transports from it).
        pub const RPC_ROUTES: &[(&str, Route)] = &[$((stringify!($method), Route::$route)),*];
    };
}

rpcs! {
    get_capabilities => Capabilities,
    create_collection => CreateCollection,
    get_manifest => GetManifest,
    delete_collection => DeleteCollection,
    write_records => WriteRecords,
    delete_records => DeleteRecords,
    get_records => GetRecords,
    search => Search,
    open_private_session => PrivateOpenSession,
    read_private_window => PrivateRead,
    stage_private_buckets => PrivateStage,
    commit_private_session => PrivateCommit,
    abort_private_session => PrivateAbort,
    abandon_private_operations => PrivateAbandon,
    advanced_query => Advanced,
    get_operation => GetOperation,
    ack_operation => AckOperation,
    create_export => CreateExport,
    import => Import,
    get_export => GetExport,
    rotate_key => RotateKey,
    get_ckks_public => CkksPublic,
    search_batch => SearchBatch,
    get_export_page => ExportPage,
    finish_export => FinishExport,
}

/// Tonic's own refusal of an oversized frame (`OUT_OF_RANGE`, a trailers-only response) carries
/// no stable code; every `OUT_OF_RANGE` of this service is `LIMIT_EXCEEDED`, so the code is
/// added where it is missing.
pub fn tag_out_of_range<B>(mut r: axum::http::Response<B>) -> axum::http::Response<B> {
    let out_of_range = r
        .headers()
        .get("grpc-status")
        .is_some_and(|v| v.as_bytes() == b"11");
    if out_of_range && !r.headers().contains_key(crate::error::ERROR_CODE_METADATA) {
        r.headers_mut().insert(
            crate::error::ERROR_CODE_METADATA,
            axum::http::HeaderValue::from_static("LIMIT_EXCEEDED"),
        );
    }
    r
}

type TagFn = fn(http::Response<tonic::body::Body>) -> http::Response<tonic::body::Body>;
type ServerLayers = tower::layer::util::Stack<
    AdmissionLayer,
    tower::layer::util::Stack<tower::util::MapResponseLayer<TagFn>, tower::layer::util::Identity>,
>;

/// The configured tonic server: admission layer, stream and keepalive limits.
fn builder(state: &Arc<AppState>) -> Server<ServerLayers> {
    let tag: TagFn = tag_out_of_range;
    Server::builder()
        .max_concurrent_streams(state.config.limits.grpc_max_concurrent_streams)
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .http2_keepalive_timeout(Some(Duration::from_secs(20)))
        .tcp_keepalive(Some(Duration::from_secs(60)))
        .layer(tower::util::MapResponseLayer::new(tag))
        .layer(AdmissionLayer::new(state.clone()))
}

/// Bind the gRPC listener and serve until the task is aborted.
pub async fn spawn(
    state: Arc<AppState>,
    addr: SocketAddr,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let incoming = TcpIncoming::bind(addr)?;
    let local = incoming.local_addr()?;
    let svc = GrpcService::server(state.clone());
    let mut server = builder(&state);
    drop(state);
    let h = tokio::spawn(async move {
        if server
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await
            .is_err()
        {
            tracing::error!("grpc listener stopped");
        }
    });
    Ok((local, h))
}

/// Serve until `shutdown` resolves (graceful: in-flight calls finish).
pub async fn serve(
    state: Arc<AppState>,
    addr: SocketAddr,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), tonic::transport::Error> {
    tracing::info!("grpc listener started");
    builder(&state)
        .add_service(GrpcService::server(state))
        .serve_with_shutdown(addr, shutdown)
        .await
}
