//! Qdrant-compatible route layer (spec §11 "기존 Qdrant 호환 route는 지원 표가 있는 어댑터로만
//! 제공", §16; design doc §8).
//!
//! Pure functions only: `sec-service` does the HTTP proxying. The flow is
//!
//! 1. [`classify`] the method and the (prefix-stripped, query-less) path.
//! 2. [`CompatRoute::Passthrough`]: run [`check_passthrough_body`] if asked, forward the
//!    original request to Qdrant unchanged, apply the response filter if asked.
//! 3. [`CompatRoute::SecureQuery`] / [`CompatRoute::SecureRetrieve`]: translate the body with
//!    [`translate_query_request`] / [`translate_retrieve_request`], run the request through the
//!    security service (policy, active generation), and answer with [`render_query_response`]
//!    / [`render_retrieve_response`] / [`render_get_point_response`].
//! 4. [`CompatRoute::Rejected`]: answer with the error code; nothing reaches Qdrant.
//!
//! Collections whose name starts with `secp_` (case-insensitively) are internal projections and
//! are never addressable, whether directly, percent-encoded, or by reference inside a body
//! (`lookup_from`, `with_lookup`, alias actions).

use serde_json::{Map, Value, json};

use sec_protocol::ids::LogicalId;
use sec_protocol::wire::PublicFilter;
use sec_protocol::{ErrorCode, SecError};

use crate::projection::{MAX_RETRIEVE_IDS, PROJECTION_PREFIX, ProjectedHit, ProjectedPoint};
use crate::{errors, filter, payload};

/// One row of the support table for `managed_payload` secure collections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportRow {
    pub method: &'static str,
    pub route: &'static str,
    pub mapping: &'static str,
    pub accepted: &'static str,
}

/// Qdrant REST routes mapped for secure (`managed_payload`) collections. Everything else on
/// a secure collection is rejected with [`SECURE_DEFAULT_CODE`].
pub const SECURE_SUPPORT_TABLE: &[SupportRow] = &[
    SupportRow {
        method: "POST",
        route: "/collections/{collection_name}/points/query",
        mapping: "search on the active projection generation (consistency: eventual)",
        accepted: "query: dense vector or {nearest: vector}; filter: must/should/must_not with \
                   match.value (keyword/integer/bool) and range gte/lte on public fields; limit; \
                   with_payload: bool; with_vector: false",
    },
    SupportRow {
        method: "GET",
        route: "/collections/{collection_name}/points/{id}",
        mapping: "retrieve one record's public fields by logical id",
        accepted: "id = logical id",
    },
    SupportRow {
        method: "POST",
        route: "/collections/{collection_name}/points",
        mapping: "retrieve records' public fields by logical ids",
        accepted: "ids: [logical id]; with_payload: bool; with_vector: false",
    },
];

/// Error code for every unmapped route on a secure collection.
pub const SECURE_DEFAULT_CODE: ErrorCode = ErrorCode::UnsupportedCapability;

/// Maximum accepted path length.
pub const MAX_PATH_LEN: usize = 2048;
/// Maximum JSON nesting scanned by [`check_passthrough_body`].
pub const MAX_BODY_SCAN_DEPTH: usize = 64;

/// What the service must check in a passthrough request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyCheck {
    None,
    /// Run [`check_passthrough_body`]: the body may name other collections.
    CollectionReferences,
}

/// What the service must do to a passthrough response before returning it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFilter {
    None,
    /// Apply [`filter_collections_response`].
    CollectionList,
    /// Apply [`filter_aliases_response`].
    AliasList,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatRoute {
    /// A plain Qdrant route on a non-secure collection (or a global read-only route). Forward
    /// the original request unchanged after the indicated checks.
    Passthrough {
        collection_name: Option<String>,
        body_check: BodyCheck,
        response_filter: ResponseFilter,
    },
    /// `POST /collections/{name}/points/query` on a secure collection.
    SecureQuery { collection_name: String },
    /// `GET /collections/{name}/points/{id}` (`point_id = Some`) or `POST
    /// /collections/{name}/points` (ids in the body) on a secure collection.
    SecureRetrieve {
        collection_name: String,
        point_id: Option<LogicalId>,
    },
    Rejected {
        code: ErrorCode,
        reason: &'static str,
    },
}

impl CompatRoute {
    fn rejected(code: ErrorCode, reason: &'static str) -> Self {
        CompatRoute::Rejected { code, reason }
    }

    fn pass(
        collection: Option<&str>,
        body_check: BodyCheck,
        response_filter: ResponseFilter,
    ) -> Self {
        CompatRoute::Passthrough {
            collection_name: collection.map(str::to_string),
            body_check,
            response_filter,
        }
    }

    /// The error to return for a rejected route.
    pub fn as_error(&self) -> Option<SecError> {
        match self {
            CompatRoute::Rejected { code, reason } => Some(SecError::new(*code, *reason)),
            _ => None,
        }
    }
}

/// Names reserved for adapter-owned projection collections (case-insensitive, so that a
/// case-insensitive storage backend cannot alias them either).
pub fn is_reserved_name(name: &str) -> bool {
    name.len() >= PROJECTION_PREFIX.len()
        && name.as_bytes()[..PROJECTION_PREFIX.len()]
            .eq_ignore_ascii_case(PROJECTION_PREFIX.as_bytes())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode one path segment and refuse anything that could change the routing or be
/// decoded differently by Qdrant: `/`, `\`, `%` (double encoding), control characters, `.`/`..`.
fn decode_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '%'))
    {
        return None;
    }
    Some(s)
}

fn split_path(path: &str) -> Option<Vec<String>> {
    if path.len() > MAX_PATH_LEN || !path.starts_with('/') || path.contains(['?', '#']) {
        return None;
    }
    if path == "/" {
        return Some(Vec::new());
    }
    path[1..].split('/').map(decode_segment).collect()
}

const ADMIN_TOP_LEVEL: &[&str] = &[
    "snapshots",
    "cluster",
    "telemetry",
    "metrics",
    "issues",
    "quotas",
    "locks",
];
const ADMIN_COLLECTION_SUB: &[&str] = &["snapshots", "shards", "cluster"];

/// Classify a compat request. `path` is the Qdrant REST path (the service strips its own
/// `/compat/qdrant` prefix and the query string). `is_secure_name` answers whether a decoded
/// collection name is a secure collection registered in the security database.
pub fn classify(method: &str, path: &str, is_secure_name: impl Fn(&str) -> bool) -> CompatRoute {
    use CompatRoute as R;
    use ErrorCode::{InvalidArgument, PermissionDenied, UnsupportedCapability};

    let Some(segs) = split_path(path) else {
        return R::rejected(InvalidArgument, "malformed compat path");
    };
    let s: Vec<&str> = segs.iter().map(String::as_str).collect();
    let none = BodyCheck::None;
    let refs = BodyCheck::CollectionReferences;
    let nf = ResponseFilter::None;

    match (method, s.as_slice()) {
        ("GET", []) | ("GET", ["healthz" | "livez" | "readyz"]) => return R::pass(None, none, nf),
        ("GET", ["collections"]) => return R::pass(None, none, ResponseFilter::CollectionList),
        ("GET", ["aliases"]) => return R::pass(None, none, ResponseFilter::AliasList),
        ("POST", ["collections", "aliases"]) => return R::pass(None, refs, nf),
        (_, [first, ..]) if ADMIN_TOP_LEVEL.contains(first) => {
            return R::rejected(PermissionDenied, "administrative route is not exposed");
        }
        (_, ["collections", _, ..]) => {}
        _ => {
            return R::rejected(
                UnsupportedCapability,
                "route is not supported by the compat layer",
            );
        }
    }

    let name = s[1];
    let rest = &s[2..];
    if is_reserved_name(name) {
        return R::rejected(
            PermissionDenied,
            "internal projection collections are not addressable",
        );
    }

    if is_secure_name(name) {
        return match (method, rest) {
            ("POST", ["points", "query"]) => R::SecureQuery {
                collection_name: name.to_string(),
            },
            ("POST", ["points"]) => R::SecureRetrieve {
                collection_name: name.to_string(),
                point_id: None,
            },
            ("GET", ["points", id]) => match LogicalId::new(*id) {
                Ok(lid) => R::SecureRetrieve {
                    collection_name: name.to_string(),
                    point_id: Some(lid),
                },
                Err(_) => R::rejected(InvalidArgument, "invalid point id"),
            },
            _ => R::rejected(
                SECURE_DEFAULT_CODE,
                "route is not supported for secure collections",
            ),
        };
    }

    if let [first, ..] = rest
        && ADMIN_COLLECTION_SUB.contains(first)
    {
        return R::rejected(PermissionDenied, "administrative route is not exposed");
    }
    let n = Some(name);
    match (method, rest) {
        ("GET" | "DELETE", []) => R::pass(n, none, nf),
        ("PUT" | "PATCH", []) => R::pass(n, refs, nf),
        ("GET", ["exists"]) | ("GET", ["optimizations"]) => R::pass(n, none, nf),
        ("GET", ["aliases"]) => R::pass(n, none, ResponseFilter::AliasList),
        ("POST", ["facet"]) | ("PUT", ["index"]) | ("DELETE", ["index", _]) => R::pass(n, none, nf),
        ("POST" | "PUT", ["points"]) => R::pass(n, none, nf),
        ("POST", ["points", "query"]) | ("POST", ["points", "query", "batch" | "groups"]) => {
            R::pass(n, refs, nf)
        }
        ("POST", ["points", "batch" | "count" | "delete" | "scroll"]) => R::pass(n, none, nf),
        ("POST" | "PUT", ["points", "payload"]) => R::pass(n, none, nf),
        ("POST", ["points", "payload", "clear" | "delete"]) => R::pass(n, none, nf),
        ("POST", ["points", "search", "matrix", "offsets" | "pairs"]) => R::pass(n, none, nf),
        ("PUT", ["points", "vectors"]) | ("POST", ["points", "vectors", "delete"]) => {
            R::pass(n, none, nf)
        }
        ("GET", ["points", _]) => R::pass(n, none, nf),
        ("PUT" | "DELETE", ["vectors", _]) => R::pass(n, none, nf),
        _ => R::rejected(
            UnsupportedCapability,
            "route is not supported by the compat layer",
        ),
    }
}

const REFERENCE_KEYS: &[&str] = &[
    "collection",
    "collection_name",
    "alias_name",
    "old_alias_name",
    "new_alias_name",
    "lookup_from",
    "with_lookup",
    "init_from",
];

/// Refuse passthrough bodies that name a reserved (`secp_`) or secure collection in any
/// collection-reference position (`lookup_from.collection`, `with_lookup`, alias actions, ...).
pub fn check_passthrough_body(
    body: &Value,
    is_secure_name: impl Fn(&str) -> bool,
) -> Result<(), SecError> {
    fn walk(
        v: &Value,
        depth: usize,
        in_ref: bool,
        deny: &dyn Fn(&str) -> bool,
    ) -> Result<(), SecError> {
        if depth > MAX_BODY_SCAN_DEPTH {
            return Err(errors::invalid("request body is nested too deeply"));
        }
        match v {
            Value::String(s) if in_ref && deny(s) => Err(SecError::new(
                ErrorCode::PermissionDenied,
                "request references a protected collection",
            )),
            Value::Array(items) => items
                .iter()
                .try_for_each(|x| walk(x, depth + 1, in_ref, deny)),
            Value::Object(m) => m.iter().try_for_each(|(k, x)| {
                walk(x, depth + 1, REFERENCE_KEYS.contains(&k.as_str()), deny)
            }),
            _ => Ok(()),
        }
    }
    let deny = |s: &str| is_reserved_name(s) || is_secure_name(s);
    walk(body, 0, false, &deny)
}

/// Rewrite every string in a collection-reference position (the positions
/// [`check_passthrough_body`] inspects) with `rename`. The service uses it to move passthrough
/// references into the caller's tenant namespace.
pub fn rewrite_passthrough_body(
    body: &mut Value,
    rename: impl Fn(&str) -> String,
) -> Result<(), SecError> {
    fn walk(
        v: &mut Value,
        depth: usize,
        in_ref: bool,
        rename: &dyn Fn(&str) -> String,
    ) -> Result<(), SecError> {
        if depth > MAX_BODY_SCAN_DEPTH {
            return Err(errors::invalid("request body is nested too deeply"));
        }
        match v {
            Value::String(s) if in_ref => {
                *s = rename(s);
                Ok(())
            }
            Value::Array(items) => items
                .iter_mut()
                .try_for_each(|x| walk(x, depth + 1, in_ref, rename)),
            Value::Object(m) => m.iter_mut().try_for_each(|(k, x)| {
                let r = REFERENCE_KEYS.contains(&k.as_str());
                walk(x, depth + 1, r, rename)
            }),
            _ => Ok(()),
        }
    }
    walk(body, 0, false, &rename)
}

/// Remove reserved and secure names from a `GET /collections` response.
pub fn filter_collections_response(body: &mut Value, is_secure_name: impl Fn(&str) -> bool) {
    if let Some(list) = body
        .pointer_mut("/result/collections")
        .and_then(Value::as_array_mut)
    {
        list.retain(|c| {
            c.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| !is_reserved_name(n) && !is_secure_name(n))
        });
    }
}

/// Remove aliases that name or point to reserved/secure collections from an aliases response.
pub fn filter_aliases_response(body: &mut Value, is_secure_name: impl Fn(&str) -> bool) {
    if let Some(list) = body
        .pointer_mut("/result/aliases")
        .and_then(Value::as_array_mut)
    {
        list.retain(|a| {
            ["alias_name", "collection_name"].iter().all(|k| {
                a.get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(|n| !is_reserved_name(n) && !is_secure_name(n))
            })
        });
    }
}

/// The supported subset of a Qdrant `QueryRequest`.
#[derive(Debug, Clone, PartialEq)]
pub struct CompatQuery {
    pub vector: Vec<f32>,
    pub filter: Option<PublicFilter>,
    pub limit: u32,
    pub with_payload: bool,
}

/// Known `QueryRequest` keys that are not supported on secure collections. `null` is accepted
/// as "absent" for them.
const UNSUPPORTED_QUERY_KEYS: &[&str] = &[
    "shard_key",
    "prefetch",
    "using",
    "params",
    "score_threshold",
    "offset",
    "lookup_from",
    "group_by",
    "group_size",
    "with_lookup",
];

fn dense_vector(v: &Value) -> Result<Vec<f32>, SecError> {
    let items = v
        .as_array()
        .ok_or_else(|| errors::unsupported("only dense vector nearest queries are supported"))?;
    if items.is_empty() {
        return Err(errors::invalid("empty query vector"));
    }
    items
        .iter()
        .map(|x| {
            let f = x.as_f64().ok_or_else(|| {
                errors::unsupported("only dense vector nearest queries are supported")
            })? as f32;
            if f.is_finite() {
                Ok(f)
            } else {
                Err(errors::invalid("query vector value out of range"))
            }
        })
        .collect()
}

fn opt_bool(obj: &Map<String, Value>, key: &str, default: bool) -> Result<bool, SecError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(errors::unsupported(
            "payload/vector selectors are not supported",
        )),
    }
}

fn reject_with_vector(obj: &Map<String, Value>) -> Result<(), SecError> {
    if opt_bool(obj, "with_vector", false)? {
        return Err(errors::unsupported("returning vectors is not supported"));
    }
    Ok(())
}

/// Translate a Qdrant `QueryRequest` body for a secure collection.
pub fn translate_query_request(body: &Value) -> Result<CompatQuery, SecError> {
    let obj = body
        .as_object()
        .ok_or_else(|| errors::invalid("request body must be an object"))?;
    for (k, v) in obj {
        match k.as_str() {
            "query" | "filter" | "limit" | "with_payload" | "with_vector" => {}
            k if UNSUPPORTED_QUERY_KEYS.contains(&k) => {
                if !v.is_null() {
                    return Err(errors::unsupported(
                        "query option is not supported for secure collections",
                    ));
                }
            }
            _ => return Err(errors::invalid("unknown query request field")),
        }
    }
    let vector = match obj.get("query") {
        None | Some(Value::Null) => {
            return Err(errors::unsupported("a nearest vector query is required"));
        }
        Some(v @ Value::Array(_)) => dense_vector(v)?,
        Some(Value::Object(q)) => {
            if q.iter()
                .any(|(k, v)| k != "nearest" && !(k == "mmr" && v.is_null()))
            {
                return Err(errors::unsupported("only nearest queries are supported"));
            }
            dense_vector(
                q.get("nearest")
                    .ok_or_else(|| errors::unsupported("only nearest queries are supported"))?,
            )?
        }
        Some(_) => {
            return Err(errors::unsupported(
                "search by stored point id is not supported",
            ));
        }
    };
    let filter = match obj.get("filter") {
        None => None,
        Some(f) => filter::from_qdrant(f)?,
    };
    let limit = match obj.get("limit") {
        None | Some(Value::Null) => 10,
        Some(v) => v
            .as_u64()
            .and_then(|l| u32::try_from(l).ok())
            .filter(|l| *l > 0)
            .ok_or_else(|| errors::invalid("invalid limit"))?,
    };
    let with_payload = opt_bool(obj, "with_payload", false)?;
    reject_with_vector(obj)?;
    Ok(CompatQuery {
        vector,
        filter,
        limit,
        with_payload,
    })
}

/// The supported subset of a Qdrant `PointRequest` (`POST /collections/{name}/points`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatRetrieve {
    pub ids: Vec<LogicalId>,
    pub with_payload: bool,
}

/// Translate a Qdrant `PointRequest` body. Point ids are logical ids; integer ids are taken as
/// their decimal string.
pub fn translate_retrieve_request(body: &Value) -> Result<CompatRetrieve, SecError> {
    let obj = body
        .as_object()
        .ok_or_else(|| errors::invalid("request body must be an object"))?;
    for (k, v) in obj {
        match k.as_str() {
            "ids" | "with_payload" | "with_vector" => {}
            "shard_key" if v.is_null() => {}
            "shard_key" => return Err(errors::unsupported("shard keys are not supported")),
            _ => return Err(errors::invalid("unknown retrieve request field")),
        }
    }
    let ids = obj
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| errors::invalid("ids must be an array"))?;
    if ids.len() > MAX_RETRIEVE_IDS {
        return Err(SecError::new(ErrorCode::LimitExceeded, "too many ids"));
    }
    let ids = ids
        .iter()
        .map(|v| {
            let text = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) if n.is_u64() => n.to_string(),
                _ => return Err(errors::invalid("invalid point id")),
            };
            LogicalId::new(text).map_err(|_| errors::invalid("invalid point id"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let with_payload = opt_bool(obj, "with_payload", true)?;
    reject_with_vector(obj)?;
    Ok(CompatRetrieve { ids, with_payload })
}

fn render_payload(public: Option<&sec_protocol::wire::PublicFields>) -> Result<Value, SecError> {
    Ok(Value::Object(match public {
        Some(p) => payload::render_nested(p)?,
        None => Map::new(),
    }))
}

fn envelope(result: Value, time: f64) -> Value {
    json!({ "result": result, "status": "ok", "time": time })
}

/// Qdrant-shaped `points/query` response. Ids are logical ids (strings). `with_payload`
/// controls whether a `payload` object is present on each point.
pub fn render_query_response(
    hits: &[ProjectedHit],
    with_payload: bool,
    time: f64,
) -> Result<Value, SecError> {
    let points = hits
        .iter()
        .map(|h| {
            let mut p = json!({ "id": h.logical_id.as_str(), "version": 0, "score": h.score });
            if with_payload {
                p["payload"] = render_payload(h.public.as_ref())?;
            }
            Ok(p)
        })
        .collect::<Result<Vec<_>, SecError>>()?;
    Ok(envelope(json!({ "points": points }), time))
}

fn render_record(p: &ProjectedPoint, with_payload: bool) -> Result<Value, SecError> {
    let mut r = json!({ "id": p.logical_id.as_str() });
    if with_payload {
        r["payload"] = render_payload(p.public.as_ref())?;
    }
    Ok(r)
}

/// Qdrant-shaped `POST points` (retrieve) response.
pub fn render_retrieve_response(
    points: &[ProjectedPoint],
    with_payload: bool,
    time: f64,
) -> Result<Value, SecError> {
    let list = points
        .iter()
        .map(|p| render_record(p, with_payload))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(envelope(Value::Array(list), time))
}

/// Qdrant-shaped `GET points/{id}` response.
pub fn render_get_point_response(point: &ProjectedPoint, time: f64) -> Result<Value, SecError> {
    Ok(envelope(render_record(point, true)?, time))
}

/// Qdrant-shaped error body, `{"status": {"error": ...}, "time": ...}`, carrying the public
/// error code and message only.
pub fn render_error(err: &SecError, time: f64) -> Value {
    json!({ "status": { "error": format!("{}: {}", err.code, err.message) }, "time": time })
}

#[cfg(test)]
mod tests {
    use sec_protocol::ids::FieldPath;
    use sec_protocol::wire::{PublicFields, PublicValue};

    use super::*;

    fn secure(n: &str) -> bool {
        n == "secure_docs" || n == "sec/weird"
    }

    fn code(r: CompatRoute) -> Option<ErrorCode> {
        match r {
            CompatRoute::Rejected { code, .. } => Some(code),
            _ => None,
        }
    }

    #[test]
    fn passthrough_body_references_are_rewritten() {
        let mut v = json!({
            "query": {"recommend": {"positive": [1]}},
            "lookup_from": {"collection": "other", "vector": "v"},
            "with_lookup": "third",
            "prefetch": [{"lookup_from": {"collection": "fourth"}}],
            "init_from": {"collection": "src"},
            "filter": {"must": [{"key": "collection", "match": {"value": "kept"}}]}
        });
        rewrite_passthrough_body(&mut v, |n| format!("ns_{n}")).expect("rewrite");
        assert_eq!(v["lookup_from"]["collection"], "ns_other");
        assert_eq!(v["lookup_from"]["vector"], "v");
        assert_eq!(v["with_lookup"], "ns_third");
        assert_eq!(v["prefetch"][0]["lookup_from"]["collection"], "ns_fourth");
        assert_eq!(v["init_from"]["collection"], "ns_src");
        assert_eq!(v["filter"]["must"][0]["key"], "collection");
        assert_eq!(v["filter"]["must"][0]["match"]["value"], "kept");
    }

    #[test]
    fn support_table_is_consistent_with_classify() {
        for row in SECURE_SUPPORT_TABLE {
            let path = row
                .route
                .replace("{collection_name}", "secure_docs")
                .replace("{id}", "doc-1");
            let r = classify(row.method, &path, secure);
            assert!(
                matches!(
                    r,
                    CompatRoute::SecureQuery { .. } | CompatRoute::SecureRetrieve { .. }
                ),
                "{row:?} -> {r:?}"
            );
        }
    }

    #[test]
    fn secure_routes() {
        assert_eq!(
            classify("POST", "/collections/secure_docs/points/query", secure),
            CompatRoute::SecureQuery {
                collection_name: "secure_docs".into()
            }
        );
        assert_eq!(
            classify("GET", "/collections/secure_docs/points/doc%201", secure),
            CompatRoute::SecureRetrieve {
                collection_name: "secure_docs".into(),
                point_id: Some(LogicalId::new("doc 1").unwrap()),
            }
        );
        assert_eq!(
            classify("POST", "/collections/secure_docs/points", secure),
            CompatRoute::SecureRetrieve {
                collection_name: "secure_docs".into(),
                point_id: None,
            }
        );
        // Percent-encoded secure names are still recognised as secure.
        assert!(matches!(
            classify("POST", "/collections/secure%5Fdocs/points/query", secure),
            CompatRoute::SecureQuery { .. }
        ));
        let unsupported = Some(ErrorCode::UnsupportedCapability);
        for (m, p) in [
            ("PUT", "/collections/secure_docs/points"),
            ("POST", "/collections/secure_docs/points/delete"),
            ("POST", "/collections/secure_docs/points/scroll"),
            ("POST", "/collections/secure_docs/points/count"),
            ("POST", "/collections/secure_docs/points/query/batch"),
            ("POST", "/collections/secure_docs/points/query/groups"),
            ("POST", "/collections/secure_docs/points/payload"),
            ("POST", "/collections/secure_docs/facet"),
            (
                "POST",
                "/collections/secure_docs/points/search/matrix/pairs",
            ),
            ("GET", "/collections/secure_docs"),
            ("DELETE", "/collections/secure_docs"),
            ("PUT", "/collections/secure_docs"),
            ("PUT", "/collections/secure_docs/index"),
            ("GET", "/collections/secure_docs/snapshots"),
            ("GET", "/collections/secure_docs/points/query/extra"),
            ("get", "/collections/secure_docs/points/x"),
            ("HEAD", "/collections/secure_docs/points/x"),
        ] {
            assert_eq!(code(classify(m, p, secure)), unsupported, "{m} {p}");
        }
    }

    #[test]
    fn reserved_names_are_never_addressable() {
        let denied = Some(ErrorCode::PermissionDenied);
        let gname = "secp_0123abcd000040008000000000ffff_g1";
        for p in [
            format!("/collections/{gname}/points/query"),
            format!("/collections/{gname}"),
            format!("/collections/{gname}/points/abc"),
            format!("/collections/{gname}/exists"),
            "/collections/SECP_x/points/query".to_string(),
            "/collections/Secp_x".to_string(),
            "/collections/%73ecp_x/points/query".to_string(),
            "/collections/secp%5Fx/points/query".to_string(),
            "/collections/%53%45%43%50_x".to_string(),
        ] {
            for m in ["GET", "POST", "PUT", "DELETE", "PATCH"] {
                assert_eq!(code(classify(m, &p, |_| false)), denied, "{m} {p}");
                // Even if the security DB claimed the name, it stays internal.
                assert_eq!(code(classify(m, &p, |_| true)), denied, "{m} {p}");
            }
        }
        assert!(!is_reserved_name("secp"));
        assert!(!is_reserved_name("my_secp_x"));
        assert!(is_reserved_name("secp_"));
    }

    #[test]
    fn malformed_and_traversal_paths() {
        let invalid = Some(ErrorCode::InvalidArgument);
        for p in [
            "/collections/a%2Fb",
            "/collections/a%2fb/points/query",
            "/collections/secure_docs%2Fpoints%2Fquery",
            "/collections/a%5Cb",
            "/collections/..",
            "/collections/%2E%2E/points/query",
            "/collections/./points",
            "/collections//points",
            "/collections/x/",
            "/collections/x/points/query?x=1",
            "/collections/x#frag",
            "/collections/a%00b",
            "/collections/a%0Ab",
            "/collections/a%",
            "/collections/a%zz",
            "/collections/a%2573ecp_x",
            "/collections/%FF",
            "collections/x",
            "",
        ] {
            assert_eq!(code(classify("GET", p, secure)), invalid, "{p}");
            assert_eq!(code(classify("POST", p, secure)), invalid, "{p}");
        }
        let long = format!("/collections/{}", "a".repeat(MAX_PATH_LEN));
        assert_eq!(code(classify("GET", &long, secure)), invalid);
        // A registered secure name containing '/' can never be reached by encoding it.
        assert_eq!(
            code(classify(
                "POST",
                "/collections/sec%2Fweird/points/query",
                secure
            )),
            invalid
        );
    }

    #[test]
    fn passthrough_allowlist() {
        let pass = |m: &str, p: &str| classify(m, p, secure);
        assert_eq!(
            pass("POST", "/collections/plain/points/query"),
            CompatRoute::Passthrough {
                collection_name: Some("plain".into()),
                body_check: BodyCheck::CollectionReferences,
                response_filter: ResponseFilter::None,
            }
        );
        assert_eq!(
            pass("PUT", "/collections/plain/points"),
            CompatRoute::Passthrough {
                collection_name: Some("plain".into()),
                body_check: BodyCheck::None,
                response_filter: ResponseFilter::None,
            }
        );
        assert_eq!(
            pass("GET", "/collections"),
            CompatRoute::Passthrough {
                collection_name: None,
                body_check: BodyCheck::None,
                response_filter: ResponseFilter::CollectionList,
            }
        );
        assert_eq!(
            pass("POST", "/collections/aliases"),
            CompatRoute::Passthrough {
                collection_name: None,
                body_check: BodyCheck::CollectionReferences,
                response_filter: ResponseFilter::None,
            }
        );
        for (m, p) in [
            ("GET", "/"),
            ("GET", "/healthz"),
            ("GET", "/aliases"),
            ("PUT", "/collections/plain"),
            ("GET", "/collections/plain/exists"),
            ("POST", "/collections/plain/points/scroll"),
            ("POST", "/collections/plain/points/query/batch"),
            ("GET", "/collections/plain/points/42"),
            ("DELETE", "/collections/plain/index/doc.lang"),
            ("PUT", "/collections/plain/vectors/image"),
        ] {
            assert!(
                matches!(pass(m, p), CompatRoute::Passthrough { .. }),
                "{m} {p}"
            );
        }
        let denied = Some(ErrorCode::PermissionDenied);
        for (m, p) in [
            ("POST", "/snapshots"),
            ("GET", "/telemetry"),
            ("GET", "/metrics"),
            ("GET", "/cluster"),
            ("POST", "/collections/plain/snapshots"),
            ("PUT", "/collections/plain/snapshots/recover"),
            ("PUT", "/collections/plain/shards"),
            ("POST", "/collections/plain/cluster"),
        ] {
            assert_eq!(code(pass(m, p)), denied, "{m} {p}");
        }
        let unsupported = Some(ErrorCode::UnsupportedCapability);
        for (m, p) in [
            ("GET", "/unknown"),
            ("GET", "/Collections/secp_x"),
            ("POST", "/collections/plain/points/unknown/route"),
            ("PATCH", "/collections/plain/points"),
        ] {
            assert_eq!(code(pass(m, p)), unsupported, "{m} {p}");
        }
    }

    #[test]
    fn passthrough_body_references() {
        let ok = |b: Value| check_passthrough_body(&b, secure).is_ok();
        assert!(ok(
            json!({"query": [1.0, 2.0], "lookup_from": {"collection": "other_plain"}})
        ));
        assert!(ok(
            json!({"query": [1.0], "filter": {"must": [{"key": "collection", "match": {"value": "secp_x"}}]}})
        ));
        assert!(!ok(
            json!({"query": 1, "lookup_from": {"collection": "secp_abc_g1"}})
        ));
        assert!(!ok(
            json!({"query": 1, "lookup_from": {"collection": "secure_docs"}})
        ));
        assert!(!ok(
            json!({"prefetch": [{"query": 1, "lookup_from": {"collection": "SECP_abc"}}]})
        ));
        assert!(!ok(
            json!({"searches": [{"query": {"recommend": {"positive": [1]}}, "lookup_from": {"collection": "secp_x"}}]})
        ));
        assert!(!ok(json!({"group_by": "a", "with_lookup": "secp_x"})));
        assert!(!ok(
            json!({"group_by": "a", "with_lookup": {"collection": "secure_docs"}})
        ));
        assert!(!ok(
            json!({"actions": [{"create_alias": {"collection_name": "secp_x", "alias_name": "a"}}]})
        ));
        assert!(!ok(
            json!({"actions": [{"create_alias": {"collection_name": "plain", "alias_name": "secure_docs"}}]})
        ));
        assert!(!ok(
            json!({"actions": [{"rename_alias": {"old_alias_name": "x", "new_alias_name": "secp_y"}}]})
        ));
        assert!(ok(
            json!({"actions": [{"create_alias": {"collection_name": "plain", "alias_name": "p2"}}]})
        ));
        assert!(!ok(
            json!({"vectors": {"size": 4, "distance": "Dot"}, "init_from": {"collection": "secp_x"}})
        ));
        let mut deep = json!("secp_x");
        for _ in 0..100 {
            deep = json!([deep]);
        }
        assert!(!ok(json!({ "x": deep })));
    }

    #[test]
    fn response_filters() {
        let mut b = json!({"result": {"collections": [
            {"name": "plain"}, {"name": "secp_0123_g1"}, {"name": "secure_docs"}, {"name": "Secp_x"}
        ]}, "status": "ok", "time": 0.1});
        filter_collections_response(&mut b, secure);
        assert_eq!(b["result"]["collections"], json!([{"name": "plain"}]));
        let mut a = json!({"result": {"aliases": [
            {"alias_name": "a", "collection_name": "plain"},
            {"alias_name": "b", "collection_name": "secp_x"},
            {"alias_name": "secure_docs", "collection_name": "plain"}
        ]}, "status": "ok", "time": 0.1});
        filter_aliases_response(&mut a, secure);
        assert_eq!(
            a["result"]["aliases"],
            json!([{"alias_name": "a", "collection_name": "plain"}])
        );
    }

    #[test]
    fn query_translation() {
        let q = translate_query_request(&json!({
            "query": [0.5, -1, 2.25],
            "filter": {"must": [{"key": "doc.lang", "match": {"value": "ko"}}]},
            "limit": 3,
            "with_payload": true,
            "with_vector": false,
            "using": null,
            "prefetch": null
        }))
        .unwrap();
        assert_eq!(q.vector, vec![0.5, -1.0, 2.25]);
        assert_eq!(q.limit, 3);
        assert!(q.with_payload);
        assert_eq!(
            q.filter,
            Some(PublicFilter::Match {
                path: FieldPath::new("doc.lang").unwrap(),
                value: PublicValue::Keyword("ko".into())
            })
        );
        let q = translate_query_request(&json!({"query": {"nearest": [1, 2]}})).unwrap();
        assert_eq!(
            (q.vector, q.filter, q.limit, q.with_payload),
            (vec![1.0, 2.0], None, 10, false)
        );

        let code = |b: Value| translate_query_request(&b).unwrap_err().code;
        let u = ErrorCode::UnsupportedCapability;
        let inv = ErrorCode::InvalidArgument;
        for key in UNSUPPORTED_QUERY_KEYS {
            let mut b = json!({"query": [1.0]});
            b[*key] = json!(1);
            assert_eq!(code(b), u, "{key}");
        }
        assert_eq!(code(json!({"query": [1.0], "using": "image"})), u);
        assert_eq!(code(json!({"query": [1.0], "params": {"exact": true}})), u);
        assert_eq!(code(json!({"query": [1.0], "score_threshold": 0.5})), u);
        assert_eq!(code(json!({"query": [1.0], "offset": 10})), u);
        assert_eq!(
            code(json!({"query": [1.0], "lookup_from": {"collection": "x"}})),
            u
        );
        assert_eq!(code(json!({"query": [1.0], "bogus": 1})), inv);
        assert_eq!(code(json!({})), u);
        assert_eq!(code(json!({"query": "doc-1"})), u);
        assert_eq!(code(json!({"query": 42})), u);
        assert_eq!(code(json!({"query": {"recommend": {"positive": [1]}}})), u);
        assert_eq!(code(json!({"query": {"fusion": "rrf"}})), u);
        assert_eq!(code(json!({"query": {"order_by": "x"}})), u);
        assert_eq!(
            code(json!({"query": {"nearest": [1.0], "mmr": {"diversity": 0.5}}})),
            u
        );
        assert_eq!(
            code(json!({"query": {"nearest": {"indices": [1], "values": [1.0]}}})),
            u
        );
        assert_eq!(code(json!({"query": [[1.0], [2.0]]})), u);
        assert_eq!(code(json!({"query": []})), inv);
        assert_eq!(code(json!({"query": [1e300]})), inv);
        assert_eq!(code(json!({"query": [1.0], "limit": 0})), inv);
        assert_eq!(code(json!({"query": [1.0], "limit": -1})), inv);
        assert_eq!(code(json!({"query": [1.0], "limit": 1.5})), inv);
        assert_eq!(code(json!({"query": [1.0], "with_payload": ["a"]})), u);
        assert_eq!(
            code(json!({"query": [1.0], "with_payload": {"include": ["a"]}})),
            u
        );
        assert_eq!(code(json!({"query": [1.0], "with_vector": true})), u);
        assert_eq!(
            code(json!({"query": [1.0], "filter": {"must": [{"has_id": [1]}]}})),
            u
        );
        assert_eq!(code(json!([1.0])), inv);
    }

    #[test]
    fn retrieve_translation() {
        let r =
            translate_retrieve_request(&json!({"ids": ["a", 42], "with_vector": false})).unwrap();
        assert_eq!(
            r.ids,
            vec![LogicalId::new("a").unwrap(), LogicalId::new("42").unwrap()]
        );
        assert!(r.with_payload);
        let r = translate_retrieve_request(
            &json!({"ids": [], "with_payload": false, "shard_key": null}),
        )
        .unwrap();
        assert!(r.ids.is_empty() && !r.with_payload);
        let code = |b: Value| translate_retrieve_request(&b).unwrap_err().code;
        assert_eq!(code(json!({})), ErrorCode::InvalidArgument);
        assert_eq!(code(json!({"ids": [-1]})), ErrorCode::InvalidArgument);
        assert_eq!(code(json!({"ids": [""]})), ErrorCode::InvalidArgument);
        assert_eq!(code(json!({"ids": [{"a": 1}]})), ErrorCode::InvalidArgument);
        assert_eq!(
            code(json!({"ids": ["a"], "with_vector": true})),
            ErrorCode::UnsupportedCapability
        );
        assert_eq!(
            code(json!({"ids": ["a"], "shard_key": "s"})),
            ErrorCode::UnsupportedCapability
        );
        assert_eq!(
            code(json!({"ids": ["a"], "extra": 1})),
            ErrorCode::InvalidArgument
        );
        let many: Vec<Value> = (0..=MAX_RETRIEVE_IDS).map(|i| json!(i)).collect();
        assert_eq!(code(json!({ "ids": many })), ErrorCode::LimitExceeded);
    }

    #[test]
    fn rendering() {
        let mut public = PublicFields::new();
        public.insert(
            FieldPath::new("doc.lang").unwrap(),
            PublicValue::Keyword("ko".into()),
        );
        public.insert(
            FieldPath::new("doc.year").unwrap(),
            PublicValue::Integer(2024),
        );
        let hits = vec![
            ProjectedHit {
                logical_id: LogicalId::new("doc-1").unwrap(),
                score: 0.5,
                public: Some(public.clone()),
            },
            ProjectedHit {
                logical_id: LogicalId::new("doc-2").unwrap(),
                score: 0.25,
                public: None,
            },
        ];
        let r = render_query_response(&hits, true, 0.002).unwrap();
        assert_eq!(
            r,
            json!({"result": {"points": [
                {"id": "doc-1", "version": 0, "score": 0.5, "payload": {"doc": {"lang": "ko", "year": 2024}}},
                {"id": "doc-2", "version": 0, "score": 0.25, "payload": {}}
            ]}, "status": "ok", "time": 0.002})
        );
        let r = render_query_response(&hits, false, 0.0).unwrap();
        assert!(r["result"]["points"][0].get("payload").is_none());

        let pts = vec![ProjectedPoint {
            logical_id: LogicalId::new("doc-1").unwrap(),
            public: Some(public),
        }];
        let r = render_retrieve_response(&pts, false, 0.0).unwrap();
        assert_eq!(r["result"], json!([{"id": "doc-1"}]));
        let r = render_get_point_response(&pts[0], 0.0).unwrap();
        assert_eq!(r["result"]["payload"]["doc"]["year"], json!(2024));
        assert_eq!(r["status"], json!("ok"));

        let e = render_error(&SecError::unsupported("route is not supported"), 0.0);
        assert_eq!(
            e["status"]["error"],
            json!("UNSUPPORTED_CAPABILITY: route is not supported")
        );
    }
}
