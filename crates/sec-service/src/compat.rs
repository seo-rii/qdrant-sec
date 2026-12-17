//! Qdrant compatibility routes under `/compat/qdrant/*` (spec §11, §16; design §8).
//!
//! Every request is authenticated with the service's bearer token and classified with
//! [`sec_qdrant_adapter::compat::classify`]. Secure collections are resolved **by display name
//! within the caller's tenant only** (another tenant's secure collection is invisible here).
//!
//! - **Secure collections** (`managed_payload` only): `POST .../points/query` runs a `Search`
//!   and `POST .../points` / `GET .../points/{id}` run a `GetRecords` through the normal
//!   command layer ([`crate::commands::execute`]: same permissions, policy, audit), rendered in
//!   Qdrant's response shape. Every other route on a secure collection, and these routes on a
//!   secure collection of another profile, is `UNSUPPORTED_CAPABILITY`.
//! - **Plain Qdrant collections** (passthrough, `[compat] passthrough = true`, off by
//!   default): forwarded to Qdrant with the adapter's own credentials (the caller's token is
//!   never forwarded). Every plain name is moved into the caller's **tenant namespace**: the
//!   name `n` is `t<tag>_n` in Qdrant, `tag` = the first 16 hex digits of
//!   SHA-256(canonical(`qdrant-sec/v2/compat-namespace`; tenant_id)) ([`tenant_namespace`]).
//!   The rewrite covers the path, every collection reference in the body
//!   (`lookup_from.collection`, `with_lookup`, `init_from.collection`, ...), the
//!   `GET /collections` listing (only the caller's namespace, prefix stripped) and Qdrant's error
//!   bodies (prefix stripped). A tenant therefore never reaches another tenant's plain
//!   collections, and the namespace prefix can never collide with the reserved `secp_` prefix.
//!   Plain collections created in Qdrant directly (outside the proxy) are not reachable through
//!   it. Only this allowlist is forwarded:
//!
//! | method | route | permission |
//! |---|---|---|
//! | GET | `/collections` (the caller's namespace only, prefix removed) | search |
//! | GET | `/collections/{name}` | search |
//! | GET | `/collections/{name}/exists` | search |
//! | PUT | `/collections/{name}` (body references rewritten; protected names refused) | create |
//! | DELETE | `/collections/{name}` | delete |
//! | PUT | `/collections/{name}/index` | create |
//! | PUT | `/collections/{name}/points` (upsert) | write_data |
//! | POST | `/collections/{name}/points` (retrieve) | search |
//! | GET | `/collections/{name}/points/{id}` | search |
//! | POST | `/collections/{name}/points/query` (references rewritten; protected refused) | search |
//! | POST | `/collections/{name}/points/scroll` | search |
//! | POST | `/collections/{name}/points/count` | search |
//! | POST | `/collections/{name}/points/delete` | write_data |
//! | POST, PUT | `/collections/{name}/points/payload` | write_data |
//! | POST | `/collections/{name}/points/payload/delete`, `.../payload/clear` | write_data |
//!
//!   Everything else (cluster, snapshots, shards, telemetry, metrics, aliases, locks, batch
//!   and group queries, facets, vectors, ...) is refused, and names with the reserved `secp_`
//!   prefix are never addressable, directly or inside a request body.
//!
//! Errors use Qdrant's error shape (`{"status":{"error":"CODE: message"},"time":..}`) with the
//! HTTP status of the stable error code. Nothing about names, ids or vectors is logged.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sec_policy::Principal;
use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::domains;
use sec_protocol::ids::{CollectionId, RequestId};
use sec_protocol::profile::{Permission, Profile};
use sec_protocol::wire::{GetRecordsRequest, SearchQuery, SearchRequest};
use sec_protocol::{ErrorCode, SecError};
use sec_qdrant_adapter::compat::{
    self, BodyCheck, CompatRoute, ResponseFilter, render_error, render_get_point_response,
    render_query_response, render_retrieve_response,
};
use sec_qdrant_adapter::{ProjectedHit, ProjectedPoint};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::api;
use crate::app::AppState;
use crate::audit::PendingAudit;
use crate::commands::{self, Command, CommandOutput};

/// Path prefix of the compat routes.
pub const PREFIX: &str = "/compat/qdrant";

/// Largest Qdrant response relayed to a caller.
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 64 << 20;

/// At most this many distinct collection names are resolved for one request.
const MAX_NAME_LOOKUPS: usize = 64;

/// At most this many collections are relayed in a `GET /collections` listing.
const MAX_LISTED_COLLECTIONS: usize = 4096;

/// Credentials and HTTP client for passthrough requests to Qdrant.
pub struct Upstream {
    client: reqwest::Client,
    base: String,
    api_key: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream").finish_non_exhaustive()
    }
}

impl Upstream {
    pub fn new(
        base: &str,
        api_key: Option<Zeroizing<String>>,
        timeout: Duration,
        ca_pem: Option<&[u8]>,
        allow_insecure_http: bool,
    ) -> Result<Upstream, SecError> {
        sec_qdrant_adapter::check_transport(base, allow_insecure_http)?;
        let client = sec_qdrant_adapter::transport::client_builder(ca_pem)?
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .no_proxy()
            .build()
            .map_err(|_| SecError::internal())?;
        Ok(Upstream {
            client,
            base: base.trim_end_matches('/').to_owned(),
            api_key,
        })
    }
}

/// Kind of a passthrough route in the allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassKind {
    Read,
    Write,
    CreateCollection,
    DeleteCollection,
}

impl PassKind {
    fn permission(self) -> Permission {
        match self {
            PassKind::Read => Permission::Search,
            PassKind::Write => Permission::WriteData,
            PassKind::CreateCollection => Permission::Create,
            PassKind::DeleteCollection => Permission::Delete,
        }
    }
}

/// The documented passthrough allowlist (see the module docs). `segs` are the decoded path
/// segments; the adapter's classification already refused reserved names and admin routes.
pub fn passthrough_allowed(method: &str, segs: &[&str]) -> Option<PassKind> {
    use PassKind::*;
    match (method, segs) {
        ("GET", ["collections"]) => Some(Read),
        ("GET", ["collections", _]) | ("GET", ["collections", _, "exists"]) => Some(Read),
        ("PUT", ["collections", _]) => Some(CreateCollection),
        ("DELETE", ["collections", _]) => Some(DeleteCollection),
        ("PUT", ["collections", _, "index"]) => Some(CreateCollection),
        ("PUT", ["collections", _, "points"]) => Some(Write),
        ("POST", ["collections", _, "points"]) => Some(Read),
        ("GET", ["collections", _, "points", _]) => Some(Read),
        ("POST", ["collections", _, "points", "query" | "scroll" | "count"]) => Some(Read),
        ("POST", ["collections", _, "points", "delete"]) => Some(Write),
        ("POST" | "PUT", ["collections", _, "points", "payload"]) => Some(Write),
        ("POST", ["collections", _, "points", "payload", "delete" | "clear"]) => Some(Write),
        _ => None,
    }
}

/// Qdrant name prefix of a tenant's plain passthrough collections: `t<16 hex>_` (module docs).
pub fn tenant_namespace(tenant: &sec_protocol::ids::TenantId) -> String {
    let mut w = CanonicalWriter::new(domains::COMPAT_NAMESPACE);
    w.str(tenant.as_str());
    let d = w.digest_sha256();
    let mut out = String::with_capacity(18);
    out.push('t');
    for b in &d.as_bytes()[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out.push('_');
    out
}

/// Rewrite the collection segment of a raw (still percent-encoded) passthrough path into the
/// tenant namespace. `ns` is `[a-z0-9_]` only, so prefixing the raw segment keeps it exact.
fn namespaced_path(raw: &str, ns: &str) -> String {
    let mut parts: Vec<&str> = raw.split('/').collect();
    // ["", "collections", "<name>", ...]
    if parts.len() >= 3 && parts[1] == "collections" && !parts[2].is_empty() {
        let renamed = format!("{ns}{}", parts[2]);
        parts[2] = "";
        let mut out = String::with_capacity(raw.len() + ns.len());
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                out.push('/');
            }
            if i == 2 {
                out.push_str(&renamed);
            } else {
                out.push_str(p);
            }
        }
        return out;
    }
    raw.to_owned()
}

fn elapsed(started: Instant) -> f64 {
    started.elapsed().as_secs_f64()
}

fn error_response(err: &SecError, started: Instant) -> Response {
    let status = crate::error::http_status(err.code);
    let body =
        serde_json::to_vec(&render_error(err, elapsed(started))).unwrap_or_else(|_| b"{}".to_vec());
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn json_response(v: &Value) -> Response {
    match serde_json::to_vec(v) {
        Ok(b) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            b,
        )
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "{}").into_response(),
    }
}

/// Decoded path segments of a path the adapter already accepted (it refuses `/`, `%`, `\\`,
/// control characters and dot segments after decoding, so a lenient decode is exact here).
fn segments(path: &str) -> Vec<String> {
    if path == "/" {
        return Vec::new();
    }
    path.trim_start_matches('/')
        .split('/')
        .map(percent_decode)
        .collect()
}

fn percent_decode(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Secure-name resolution for one request: every name the classification or body check asks
/// about is resolved within the caller's tenant before the decision is taken.
struct Names {
    secure: BTreeMap<String, Vec<CollectionId>>,
}

impl Names {
    async fn resolve(
        state: &AppState,
        principal: &Principal,
        names: BTreeSet<String>,
        max: usize,
    ) -> Result<Names, SecError> {
        if names.len() > max {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "request names too many collections",
            ));
        }
        let mut secure = BTreeMap::new();
        for n in names {
            let ids = state
                .store
                .find_collections_by_name(&principal.tenant_id, &n)
                .await?;
            if !ids.is_empty() {
                secure.insert(n, ids);
            }
        }
        Ok(Names { secure })
    }

    fn is_secure(&self, name: &str) -> bool {
        self.secure.contains_key(name)
    }

    fn collection(&self, name: &str) -> Result<CollectionId, SecError> {
        match self.secure.get(name).map(Vec::as_slice) {
            Some([one]) => Ok(*one),
            Some(_) => Err(SecError::invalid(
                "display name matches several secure collections; use the /sec/v1 API",
            )),
            None => Err(SecError::new(ErrorCode::NotFound, "collection not found")),
        }
    }
}

/// Classify with every asked name resolved: run the pure classification once to learn which
/// names it asks about, resolve them, and classify again with the answers.
async fn classify(
    state: &AppState,
    principal: &Principal,
    method: &str,
    path: &str,
) -> Result<(CompatRoute, Names), SecError> {
    let asked = RefCell::new(BTreeSet::new());
    let _ = compat::classify(method, path, |n| {
        asked.borrow_mut().insert(n.to_owned());
        false
    });
    let names = Names::resolve(state, principal, asked.into_inner(), MAX_NAME_LOOKUPS).await?;
    let route = compat::classify(method, path, |n| names.is_secure(n));
    Ok((route, names))
}

fn require(principal: &Principal, p: Permission) -> Result<(), SecError> {
    if principal.has(p) {
        Ok(())
    } else {
        Err(SecError::new(
            ErrorCode::PermissionDenied,
            "missing permission",
        ))
    }
}

fn compat_request_id() -> Result<RequestId, SecError> {
    RequestId::new(format!("compat-{}", uuid::Uuid::new_v4().simple()))
        .map_err(|_| SecError::internal())
}

/// `ANY /compat/qdrant/*`.
pub async fn handle(State(s): State<Arc<AppState>>, req: Request) -> Response {
    let started = Instant::now();
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let principal = match api::authenticate(&s, auth.as_deref(), started) {
        Ok(p) => p,
        Err(e) => return error_response(&e, started),
    };
    let _tenant_permit = match s.admit_tenant(&principal.tenant_id) {
        Ok(p) => p,
        Err(e) => return error_response(&e, started),
    };
    // Operation class and pseudonymous target of the request, refined by `run`:
    // `compat.passthrough.{read,write,create_collection,delete_collection}`,
    // `compat.secure.{query,retrieve}` (the command layer also records the inner command),
    // `compat.rejected`, or `compat` when the request failed before classification. The
    // target is [`crate::audit::target_digest`] of the addressed Qdrant collection name (for
    // passthrough: the tenant-namespaced name). Recorded however the request ends (a request
    // cut off by `limits.request_timeout_ms` is `OUTCOME_PENDING`).
    let mut class = PendingAudit::new(
        &s.audit,
        s.clock.now_ms(),
        "compat",
        &principal.subject,
        principal.tenant_id.as_str(),
        started,
    );
    let result = run(&s, &principal, req, started, &mut class).await;
    let (code, response) = match result {
        Ok((code, r)) => (code, r),
        Err(e) => (e.code.as_str(), error_response(&e, started)),
    };
    class.finish(code, None);
    response
}

fn pass_operation(kind: Option<PassKind>) -> &'static str {
    match kind {
        Some(PassKind::Read) => "compat.passthrough.read",
        Some(PassKind::Write) => "compat.passthrough.write",
        Some(PassKind::CreateCollection) => "compat.passthrough.create_collection",
        Some(PassKind::DeleteCollection) => "compat.passthrough.delete_collection",
        None => "compat.passthrough",
    }
}

async fn run(
    s: &Arc<AppState>,
    principal: &Principal,
    req: Request,
    started: Instant,
    class: &mut PendingAudit<'_>,
) -> Result<(&'static str, Response), SecError> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri
        .path()
        .strip_prefix(PREFIX)
        .map(|p| if p.is_empty() { "/" } else { p })
        .ok_or_else(|| SecError::new(ErrorCode::NotFound, "no such route"))?
        .to_owned();
    let query = uri.query().map(str::to_owned);
    let headers = req.headers().clone();
    let limit = s.config.limits.max_request_bytes;
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n > limit as u64)
    {
        return Err(api::limit_error());
    }
    let body = crate::rest::read_body(s, req.into_body(), limit).await?;

    let (route, names) = classify(s, principal, method.as_str(), &path).await?;
    match &route {
        CompatRoute::Rejected { .. } => class.operation = "compat.rejected",
        CompatRoute::SecureQuery { collection_name } => {
            class.operation = "compat.secure.query";
            class.target = Some(crate::audit::target_digest(collection_name));
        }
        CompatRoute::SecureRetrieve {
            collection_name, ..
        } => {
            class.operation = "compat.secure.retrieve";
            class.target = Some(crate::audit::target_digest(collection_name));
        }
        CompatRoute::Passthrough {
            collection_name, ..
        } => {
            let segs = segments(&path);
            let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            class.operation = pass_operation(passthrough_allowed(method.as_str(), &seg_refs));
            class.target = collection_name.as_ref().map(|n| {
                crate::audit::target_digest(&format!(
                    "{}{n}",
                    tenant_namespace(&principal.tenant_id)
                ))
            });
        }
    }
    match route {
        CompatRoute::Rejected { code, reason } => Err(SecError::new(code, reason)),
        CompatRoute::SecureQuery { collection_name } => {
            let id = names.collection(&collection_name)?;
            secure_query(s, principal, id, &body, started).await
        }
        CompatRoute::SecureRetrieve {
            collection_name,
            point_id,
        } => {
            let id = names.collection(&collection_name)?;
            secure_retrieve(s, principal, id, point_id, &body, started).await
        }
        CompatRoute::Passthrough {
            collection_name: _,
            body_check,
            response_filter,
        } => {
            passthrough(
                s,
                principal,
                PassRequest {
                    method,
                    path,
                    query,
                    headers,
                    body: body.to_vec(),
                    body_check,
                    response_filter,
                },
            )
            .await
        }
    }
}

/// Secure collections served through the compat layer must be `managed_payload`.
async fn require_managed(
    s: &AppState,
    principal: &Principal,
    id: &CollectionId,
) -> Result<(), SecError> {
    let view = s.store.get_collection(&principal.tenant_id, id).await?;
    if view.manifest.manifest.profile != Profile::ManagedPayload {
        return Err(SecError::unsupported(
            "only managed_payload collections are served by the compat layer",
        ));
    }
    Ok(())
}

async fn secure_query(
    s: &AppState,
    principal: &Principal,
    id: CollectionId,
    body: &[u8],
    started: Instant,
) -> Result<(&'static str, Response), SecError> {
    require_managed(s, principal, &id).await?;
    let v: Value =
        serde_json::from_slice(body).map_err(|_| SecError::invalid("request body is not JSON"))?;
    let q = compat::translate_query_request(&v)?;
    let request = SearchRequest {
        tenant_id: principal.tenant_id.clone(),
        request_id: compat_request_id()?,
        query: SearchQuery::Vector(q.vector),
        filter: q.filter,
        limit: q.limit,
        with_public: q.with_payload,
        revision: None,
    };
    let out = commands::execute(
        s,
        principal,
        Command::Policy(sec_policy::Command::Search {
            collection_id: id,
            request,
        }),
    )
    .await?;
    let CommandOutput::Search(resp) = out else {
        return Err(SecError::internal());
    };
    let hits: Vec<ProjectedHit> = resp
        .hits
        .into_iter()
        .map(|h| ProjectedHit {
            logical_id: h.logical_id,
            score: h.score,
            public: h.public,
        })
        .collect();
    let v = render_query_response(&hits, q.with_payload, elapsed(started))?;
    Ok(("OK", json_response(&v)))
}

async fn secure_retrieve(
    s: &AppState,
    principal: &Principal,
    id: CollectionId,
    point_id: Option<sec_protocol::ids::LogicalId>,
    body: &[u8],
    started: Instant,
) -> Result<(&'static str, Response), SecError> {
    require_managed(s, principal, &id).await?;
    let single = point_id.is_some();
    let (ids, with_payload) = match point_id {
        Some(p) => (vec![p], true),
        None => {
            let v: Value = serde_json::from_slice(body)
                .map_err(|_| SecError::invalid("request body is not JSON"))?;
            let r = compat::translate_retrieve_request(&v)?;
            (r.ids, r.with_payload)
        }
    };
    let out = commands::execute(
        s,
        principal,
        Command::Policy(sec_policy::Command::GetRecords {
            collection_id: id,
            request: GetRecordsRequest {
                tenant_id: principal.tenant_id.clone(),
                ids,
                revision: None,
                decrypt: false,
            },
        }),
    )
    .await?;
    let CommandOutput::Records(resp) = out else {
        return Err(SecError::internal());
    };
    let points: Vec<ProjectedPoint> = resp
        .records
        .into_iter()
        .map(|r| ProjectedPoint {
            logical_id: r.logical_id,
            public: Some(r.public),
        })
        .collect();
    let v = if single {
        let p = points
            .first()
            .ok_or_else(|| SecError::new(ErrorCode::NotFound, "point not found"))?;
        render_get_point_response(p, elapsed(started))?
    } else {
        render_retrieve_response(&points, with_payload, elapsed(started))?
    };
    Ok(("OK", json_response(&v)))
}

struct PassRequest {
    method: Method,
    path: String,
    query: Option<String>,
    headers: HeaderMap,
    body: Vec<u8>,
    body_check: BodyCheck,
    response_filter: ResponseFilter,
}

async fn passthrough(
    s: &AppState,
    principal: &Principal,
    r: PassRequest,
) -> Result<(&'static str, Response), SecError> {
    let segs = segments(&r.path);
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let kind = passthrough_allowed(r.method.as_str(), &seg_refs)
        .ok_or_else(|| SecError::unsupported("route is not in the compat passthrough allowlist"))?;
    require(principal, kind.permission())?;
    // Bodies that may reference other collections are checked against reserved and secure
    // names (resolved within the caller's tenant).
    if r.body_check == BodyCheck::CollectionReferences && !r.body.is_empty() {
        let v: Value = serde_json::from_slice(&r.body)
            .map_err(|_| SecError::invalid("request body is not JSON"))?;
        let asked = RefCell::new(BTreeSet::new());
        let _ = compat::check_passthrough_body(&v, |n| {
            asked.borrow_mut().insert(n.to_owned());
            false
        });
        let names = Names::resolve(s, principal, asked.into_inner(), MAX_NAME_LOOKUPS).await?;
        compat::check_passthrough_body(&v, |n| names.is_secure(n))?;
    }
    let Some(up) = s.compat_upstream.as_ref() else {
        return Err(SecError::new(
            ErrorCode::Unavailable,
            "qdrant passthrough is not configured on this service",
        ));
    };
    let ns = tenant_namespace(&principal.tenant_id);
    let mut body = r.body;
    if r.body_check == BodyCheck::CollectionReferences && !body.is_empty() {
        let mut v: Value = serde_json::from_slice(&body)
            .map_err(|_| SecError::invalid("request body is not JSON"))?;
        compat::rewrite_passthrough_body(&mut v, |n| format!("{ns}{n}"))?;
        body = serde_json::to_vec(&v).map_err(|_| SecError::internal())?;
    }
    let mut url = format!("{}{}", up.base, namespaced_path(&r.path, &ns));
    if let Some(q) = &r.query {
        url.push('?');
        url.push_str(q);
    }
    let method = reqwest::Method::from_bytes(r.method.as_str().as_bytes())
        .map_err(|_| SecError::invalid("unsupported method"))?;
    let mut req = up.client.request(method, url);
    if let Some(k) = &up.api_key {
        req = req.header("api-key", k.as_str());
    }
    if let Some(ct) = r.headers.get(header::CONTENT_TYPE)
        && let Ok(ct) = ct.to_str()
    {
        req = req.header("content-type", ct);
    }
    if !body.is_empty() {
        req = req.body(body);
    }
    let unavailable = || SecError::new(ErrorCode::Unavailable, "qdrant is unavailable");
    let mut resp = req.send().await.map_err(|_| unavailable())?;
    let status = StatusCode::from_u16(resp.status().as_u16()).map_err(|_| unavailable())?;
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| unavailable())? {
        if bytes.len() + chunk.len() > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "qdrant response exceeds the relay limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if r.response_filter == ResponseFilter::CollectionList && status.is_success() {
        let mut v: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        // Only the caller's namespace is listed, with the prefix removed; names that would
        // collide with the caller's secure display names (or the reserved prefix) are dropped.
        if let Some(list) = v
            .pointer_mut("/result/collections")
            .and_then(Value::as_array_mut)
        {
            list.retain_mut(|c| {
                let Some(stripped) = c
                    .get("name")
                    .and_then(Value::as_str)
                    .and_then(|n| n.strip_prefix(ns.as_str()))
                    .map(str::to_owned)
                else {
                    return false;
                };
                c["name"] = Value::String(stripped);
                true
            });
            if list.len() > MAX_LISTED_COLLECTIONS {
                return Err(SecError::new(
                    ErrorCode::LimitExceeded,
                    "too many collections to list",
                ));
            }
        }
        let listed: BTreeSet<String> = v
            .pointer("/result/collections")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.get("name").and_then(Value::as_str))
                    .filter(|n| !compat::is_reserved_name(n))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let names = Names::resolve(s, principal, listed, MAX_LISTED_COLLECTIONS).await?;
        compat::filter_collections_response(&mut v, |n| names.is_secure(n));
        bytes = serde_json::to_vec(&v).map_err(|_| SecError::internal())?;
    } else if r.response_filter != ResponseFilter::None {
        // Alias listings are not in the allowlist; refuse rather than relay unfiltered.
        return Err(SecError::unsupported(
            "route is not in the compat passthrough allowlist",
        ));
    }
    let code = if status.is_success() {
        "OK"
    } else {
        // Qdrant's error messages name the namespaced collection; strip the prefix.
        if let Ok(text) = std::str::from_utf8(&bytes)
            && text.contains(ns.as_str())
        {
            bytes = text.replace(ns.as_str(), "").into_bytes();
        }
        "UPSTREAM_ERROR"
    };
    Ok((
        code,
        (
            status,
            [(header::CONTENT_TYPE, content_type)],
            Body::from(bytes),
        )
            .into_response(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces_are_per_tenant_and_never_reserved() {
        let a = tenant_namespace(&sec_protocol::ids::TenantId::new("tenant-a").expect("t"));
        let b = tenant_namespace(&sec_protocol::ids::TenantId::new("tenant-b").expect("t"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 18);
        assert!(a.starts_with('t') && a.ends_with('_'));
        assert!(!compat::is_reserved_name(&format!("{a}secp_x")));
        assert_eq!(
            namespaced_path("/collections/docs%20x/points/query", &a),
            format!("/collections/{a}docs%20x/points/query")
        );
        assert_eq!(namespaced_path("/collections", &a), "/collections");
    }
}
