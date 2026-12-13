//! gRPC transport (tonic) for `qdrant_sec.v1.SecService` (proto/qdrant_sec/v1/sec.proto).
//!
//! Every RPC carries the REST route's JSON body and its path/query parameters
//! (`JsonRequest{path, body}`) and is served by exactly the same pipeline as REST:
//! concurrency permit -> bearer authentication (`authorization` metadata) -> route body limit
//! -> [`crate::api::decode`] -> [`crate::commands::execute`]. A success returns the same JSON
//! bytes as the REST route; an error is a `tonic::Status` with the fixed code of
//! [`crate::error::grpc_code`], the public message, and the stable code name in the
//! `x-sec-error-code` metadata.
//!
//! Message size: tonic refuses a frame larger than `limits.max_request_bytes` plus a small
//! allowance for the path map before decoding it (status `OUT_OF_RANGE`; the server layer
//! [`tag_out_of_range`] adds `x-sec-error-code: LIMIT_EXCEEDED`, like every other refusal); the
//! per-route body limit is then applied to the JSON body before any JSON decoding.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use sec_protocol::{ErrorCode, SecError};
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
        SecServiceServer::new(GrpcService::new(state))
            .max_decoding_message_size(max)
            .max_encoding_message_size(usize::MAX)
    }

    async fn call(
        &self,
        route: Route,
        req: Request<JsonRequest>,
    ) -> Result<Response<JsonResponse>, Status> {
        let started = Instant::now();
        let s = &self.state;
        let Ok(_permit) = s.concurrency.clone().try_acquire_owned() else {
            return Err(grpc_status(&SecError::new(
                ErrorCode::Unavailable,
                "service is at its concurrency limit",
            )));
        };
        let auth = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let principal =
            api::authenticate(s, auth.as_deref(), started).map_err(|e| grpc_status(&e))?;
        let JsonRequest { path, body } = req.into_inner();
        let params: Params = path;
        let out = api::execute_bytes(s, &principal, route, &params, &body)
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

/// Bind the gRPC listener and serve until the task is aborted.
pub async fn spawn(
    state: Arc<AppState>,
    addr: SocketAddr,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let incoming = TcpIncoming::bind(addr)?;
    let local = incoming.local_addr()?;
    let svc = GrpcService::server(state);
    let h = tokio::spawn(async move {
        if Server::builder()
            .layer(tower::util::MapResponseLayer::new(tag_out_of_range))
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

/// Serve until `shutdown` resolves (graceful).
pub async fn serve(
    state: Arc<AppState>,
    addr: SocketAddr,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), tonic::transport::Error> {
    tracing::info!("grpc listener started");
    Server::builder()
        .layer(tower::util::MapResponseLayer::new(tag_out_of_range))
        .add_service(GrpcService::server(state))
        .serve_with_shutdown(addr, shutdown)
        .await
}
