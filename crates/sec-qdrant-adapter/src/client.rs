//! Version-checked client for the public Qdrant REST API (v1.20.x).
//!
//! Only the endpoints the adapter needs are implemented. Every operation except
//! [`QdrantClient::server_version`] first makes sure the server reports a supported version
//! ([`SUPPORTED_QDRANT_MAJOR_MINOR`]); the result of that check is cached per client.

use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use sec_protocol::ids::FieldPath;
pub use sec_protocol::profile::Distance;
use sec_protocol::profile::PublicFieldKind;
use sec_protocol::{ErrorCode, SecError};

use crate::errors;

/// Accepted Qdrant server versions: any `1.20.x`. Anything else is refused.
pub const SUPPORTED_QDRANT_MAJOR_MINOR: (u64, u64) = (1, 20);
/// The exact release this adapter was built and tested against.
pub const TESTED_QDRANT_VERSION: &str = "1.20.2";
/// Upstream commit of [`TESTED_QDRANT_VERSION`].
pub const TESTED_QDRANT_COMMIT: &str = "23065a0bf6857c3e5da45f6c8939cc746cc0580e";

/// Upper bound on a Qdrant response body read by the adapter.
pub const MAX_RESPONSE_BYTES: usize = 64 << 20;
/// Upper bound on `limit` of a single query.
pub const MAX_QUERY_LIMIT: u32 = 10_000;
/// Largest dense vector Qdrant accepts.
pub const MAX_DIMENSION: u32 = 65_536;

/// Connection settings. The API key is redacted in `Debug` and zeroized on drop.
#[derive(Clone)]
pub struct QdrantConfig {
    /// e.g. `http://qdrant.internal:6333` (no trailing path is required).
    pub base_url: String,
    /// Sent as the `api-key` header.
    pub api_key: Option<Zeroizing<String>>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    /// Points per upsert request.
    pub upsert_batch_size: usize,
    /// PEM CA certificates trusted in addition to the web PKI roots (internal PKI).
    pub ca_pem: Option<Vec<u8>>,
    /// Accept `http://` to a non-loopback host ([`crate::transport::check_transport`]).
    pub allow_insecure_http: bool,
}

impl QdrantConfig {
    pub fn new(base_url: impl Into<String>, api_key: Option<String>) -> Self {
        QdrantConfig {
            base_url: base_url.into(),
            api_key: api_key.map(Zeroizing::new),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(60),
            upsert_batch_size: 256,
            ca_pem: None,
            allow_insecure_http: false,
        }
    }
}

impl fmt::Debug for QdrantConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QdrantConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("upsert_batch_size", &self.upsert_batch_size)
            .field("ca_pem", &self.ca_pem.is_some())
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// What `GET /` reported.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServerVersion {
    pub title: String,
    pub version: String,
    #[serde(default)]
    pub commit: Option<String>,
}

impl ServerVersion {
    /// `(major, minor, patch)` if the version string is a plain `x.y.z` release.
    pub fn parsed(&self) -> Option<(u64, u64, u64)> {
        let mut it = self.version.split('.');
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        let patch = it.next()?.parse().ok()?;
        if it.next().is_some() {
            return None;
        }
        Some((major, minor, patch))
    }

    pub fn is_supported(&self) -> bool {
        matches!(self.parsed(), Some((ma, mi, _)) if (ma, mi) == SUPPORTED_QDRANT_MAJOR_MINOR)
    }
}

/// Payload index type for a public field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadIndexKind {
    Keyword,
    Integer,
    Float,
    Bool,
}

impl PayloadIndexKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PayloadIndexKind::Keyword => "keyword",
            PayloadIndexKind::Integer => "integer",
            PayloadIndexKind::Float => "float",
            PayloadIndexKind::Bool => "bool",
        }
    }
}

impl From<PublicFieldKind> for PayloadIndexKind {
    fn from(k: PublicFieldKind) -> Self {
        match k {
            PublicFieldKind::Keyword => PayloadIndexKind::Keyword,
            PublicFieldKind::Integer => PayloadIndexKind::Integer,
            PublicFieldKind::Float => PayloadIndexKind::Float,
            PublicFieldKind::Bool => PayloadIndexKind::Bool,
        }
    }
}

/// A point to upsert. Ids are always UUIDs in adapter-managed collections.
#[derive(Debug, Clone, PartialEq)]
pub struct QdrantPoint {
    pub id: Uuid,
    pub vector: Vec<f32>,
    pub payload: Map<String, Value>,
}

/// A retrieved point.
#[derive(Debug, Clone, PartialEq)]
pub struct QdrantRecord {
    pub id: Uuid,
    pub payload: Option<Map<String, Value>>,
}

/// A query hit.
#[derive(Debug, Clone, PartialEq)]
pub struct QdrantScoredPoint {
    pub id: Uuid,
    pub score: f32,
    pub payload: Option<Map<String, Value>>,
}

/// `POST /collections/{name}/points/query` with a nearest (dense vector) query.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryPoints {
    pub vector: Vec<f32>,
    /// Qdrant filter JSON (see [`crate::filter::to_qdrant`]).
    pub filter: Option<Value>,
    pub limit: u32,
    pub with_payload: bool,
}

/// Cheap to clone: all clones share one connection pool and one version-check result.
#[derive(Clone)]
pub struct QdrantClient {
    inner: Arc<Inner>,
}

struct Inner {
    base_url: String,
    http: reqwest::Client,
    upsert_batch_size: usize,
    verified: OnceLock<ServerVersion>,
}

impl fmt::Debug for QdrantClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QdrantClient")
            .field("base_url", &self.inner.base_url)
            .field("api_key", &"<redacted>")
            .field("verified", &self.inner.verified.get().map(|v| &v.version))
            .finish()
    }
}

#[derive(Deserialize)]
struct Envelope<T> {
    result: T,
}

#[derive(Deserialize)]
struct UpdateResult {
    status: String,
}

#[derive(Deserialize)]
struct ExistsResult {
    exists: bool,
}

#[derive(Deserialize)]
struct CountResult {
    count: u64,
}

#[derive(Deserialize)]
struct RawRecord {
    id: Value,
    #[serde(default)]
    payload: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
struct RawScored {
    id: Value,
    score: f32,
    #[serde(default)]
    payload: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
struct RawQueryResponse {
    points: Vec<RawScored>,
}

fn parse_point_id(v: &Value) -> Result<Uuid, SecError> {
    v.as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(errors::bad_response)
}

/// Collection names the adapter is willing to put into a URL path.
pub fn validate_collection_name(name: &str) -> Result<(), SecError> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(errors::invalid("invalid qdrant collection name"))
    }
}

fn check_vector(v: &[f32]) -> Result<(), SecError> {
    if v.is_empty() || v.len() > MAX_DIMENSION as usize {
        return Err(errors::invalid("invalid vector dimension"));
    }
    if v.iter().any(|x| !x.is_finite()) {
        return Err(errors::invalid("vector contains a non-finite value"));
    }
    Ok(())
}

impl QdrantClient {
    /// Build a client. No network traffic happens here; the version check runs before the
    /// first operation (or explicitly via [`QdrantClient::verify_server`]).
    pub fn new(config: QdrantConfig) -> Result<Self, SecError> {
        let base_url = config.base_url.trim_end_matches('/').to_string();
        let parsed =
            reqwest::Url::parse(&base_url).map_err(|_| errors::invalid("invalid qdrant url"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.host_str().is_none()
        {
            return Err(errors::invalid("invalid qdrant url"));
        }
        crate::transport::check_transport(&base_url, config.allow_insecure_http)?;
        if config.upsert_batch_size == 0 {
            return Err(errors::invalid("upsert batch size must be positive"));
        }
        let mut headers = HeaderMap::new();
        if let Some(key) = &config.api_key {
            let mut v = HeaderValue::from_str(key)
                .map_err(|_| errors::invalid("invalid qdrant api key"))?;
            v.set_sensitive(true);
            headers.insert("api-key", v);
        }
        let http = crate::transport::client_builder(config.ca_pem.as_deref())?
            .default_headers(headers)
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            // Qdrant sits on the internal network; never route adapter traffic through an
            // ambient HTTP(S)_PROXY.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| SecError::internal())?;
        Ok(QdrantClient {
            inner: Arc::new(Inner {
                base_url,
                http,
                upsert_batch_size: config.upsert_batch_size,
                verified: OnceLock::new(),
            }),
        })
    }

    /// [`QdrantClient::new`] followed by [`QdrantClient::verify_server`].
    pub async fn connect(config: QdrantConfig) -> Result<Self, SecError> {
        let c = Self::new(config)?;
        c.verify_server().await?;
        Ok(c)
    }

    pub fn upsert_batch_size(&self) -> usize {
        self.inner.upsert_batch_size
    }

    /// The version check result, if it already ran successfully.
    pub fn verified_version(&self) -> Option<&ServerVersion> {
        self.inner.verified.get()
    }

    /// `GET /` without any version enforcement: reports what the server says it is.
    pub async fn server_version(&self) -> Result<ServerVersion, SecError> {
        let (status, body) = self.send("server_version", Method::GET, "/", None).await?;
        if !status.is_success() {
            return Err(errors::from_status("server_version", status));
        }
        serde_json::from_slice(&body).map_err(|_| errors::bad_response())
    }

    /// Check that the server is a supported Qdrant release and cache the result.
    pub async fn verify_server(&self) -> Result<ServerVersion, SecError> {
        if let Some(v) = self.inner.verified.get() {
            return Ok(v.clone());
        }
        let v = self.server_version().await?;
        if !v.is_supported() {
            tracing::error!(
                observed_version = %v.version,
                observed_commit = v.commit.as_deref().unwrap_or("unknown"),
                supported = ?SUPPORTED_QDRANT_MAJOR_MINOR,
                "refusing to operate against an unsupported qdrant version"
            );
            return Err(SecError::new(
                ErrorCode::Unavailable,
                "unsupported qdrant server version",
            ));
        }
        if v.version != TESTED_QDRANT_VERSION || v.commit.as_deref() != Some(TESTED_QDRANT_COMMIT) {
            tracing::warn!(
                observed_version = %v.version,
                observed_commit = v.commit.as_deref().unwrap_or("unknown"),
                tested_version = TESTED_QDRANT_VERSION,
                "qdrant version is in the supported range but differs from the tested release"
            );
        }
        let _ = self.inner.verified.set(v.clone());
        Ok(v)
    }

    async fn ensure_verified(&self) -> Result<(), SecError> {
        if self.inner.verified.get().is_none() {
            self.verify_server().await?;
        }
        Ok(())
    }

    async fn send(
        &self,
        op: &'static str,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Vec<u8>), SecError> {
        let url = format!("{}{}", self.inner.base_url, path_and_query);
        let mut req = self.inner.http.request(method, url);
        if let Some(b) = body {
            req = req.json(b);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| errors::from_transport(op, &e))?;
        let status = resp.status();
        if resp
            .content_length()
            .is_some_and(|l| l > MAX_RESPONSE_BYTES as u64)
        {
            tracing::warn!(op, "qdrant response exceeds the adapter limit");
            return Err(errors::bad_response());
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| errors::from_transport(op, &e))?
        {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                tracing::warn!(op, "qdrant response exceeds the adapter limit");
                return Err(errors::bad_response());
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, buf))
    }

    async fn call<T: DeserializeOwned>(
        &self,
        op: &'static str,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<T, SecError> {
        self.ensure_verified().await?;
        let (status, bytes) = self.send(op, method, path_and_query, body).await?;
        if !status.is_success() {
            return Err(errors::from_status(op, status));
        }
        let env: Envelope<T> = serde_json::from_slice(&bytes).map_err(|_| {
            tracing::warn!(op, "qdrant response did not decode");
            errors::bad_response()
        })?;
        Ok(env.result)
    }

    fn expect_completed(op: &'static str, r: &UpdateResult) -> Result<(), SecError> {
        if r.status == "completed" {
            Ok(())
        } else {
            tracing::warn!(op, "qdrant update was not completed although wait=true");
            Err(errors::unavailable())
        }
    }

    pub async fn collection_exists(&self, name: &str) -> Result<bool, SecError> {
        validate_collection_name(name)?;
        let r: ExistsResult = self
            .call(
                "collection_exists",
                Method::GET,
                &format!("/collections/{name}/exists"),
                None,
            )
            .await?;
        Ok(r.exists)
    }

    /// Create a collection with one unnamed dense vector.
    pub async fn create_collection(
        &self,
        name: &str,
        size: u32,
        distance: Distance,
    ) -> Result<(), SecError> {
        validate_collection_name(name)?;
        if size == 0 || size > MAX_DIMENSION {
            return Err(errors::invalid("invalid vector dimension"));
        }
        let distance = match distance {
            Distance::Dot => "Dot",
            Distance::Cosine => "Cosine",
        };
        let body = json!({ "vectors": { "size": size, "distance": distance } });
        self.ensure_verified().await?;
        let path = format!("/collections/{name}");
        let (status, bytes) = self
            .send("create_collection", Method::PUT, &path, Some(&body))
            .await?;
        if status == StatusCode::CONFLICT {
            return Err(SecError::new(
                ErrorCode::AlreadyExists,
                "qdrant collection already exists",
            ));
        }
        if !status.is_success() {
            return Err(errors::from_status("create_collection", status));
        }
        let env: Envelope<bool> =
            serde_json::from_slice(&bytes).map_err(|_| errors::bad_response())?;
        if env.result {
            Ok(())
        } else {
            Err(errors::qdrant_internal())
        }
    }

    /// Delete a collection. Returns `false` if it did not exist.
    pub async fn delete_collection(&self, name: &str) -> Result<bool, SecError> {
        validate_collection_name(name)?;
        self.ensure_verified().await?;
        let path = format!("/collections/{name}");
        let (status, bytes) = self
            .send("delete_collection", Method::DELETE, &path, None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            return Err(errors::from_status("delete_collection", status));
        }
        let env: Envelope<bool> =
            serde_json::from_slice(&bytes).map_err(|_| errors::bad_response())?;
        Ok(env.result)
    }

    pub async fn create_payload_index(
        &self,
        name: &str,
        field: &FieldPath,
        kind: PayloadIndexKind,
    ) -> Result<(), SecError> {
        validate_collection_name(name)?;
        let body = json!({ "field_name": field.as_str(), "field_schema": kind.as_str() });
        let r: UpdateResult = self
            .call(
                "create_payload_index",
                Method::PUT,
                &format!("/collections/{name}/index?wait=true"),
                Some(&body),
            )
            .await?;
        Self::expect_completed("create_payload_index", &r)
    }

    /// Upsert in batches of [`QdrantConfig::upsert_batch_size`], each with `wait=true`.
    pub async fn upsert_points(&self, name: &str, points: &[QdrantPoint]) -> Result<(), SecError> {
        validate_collection_name(name)?;
        for p in points {
            check_vector(&p.vector)?;
        }
        let path = format!("/collections/{name}/points?wait=true");
        for chunk in points.chunks(self.inner.upsert_batch_size) {
            let pts: Vec<Value> = chunk
                .iter()
                .map(|p| json!({ "id": p.id.hyphenated().to_string(), "vector": p.vector, "payload": p.payload }))
                .collect();
            let body = json!({ "points": pts });
            let r: UpdateResult = self
                .call("upsert_points", Method::PUT, &path, Some(&body))
                .await?;
            Self::expect_completed("upsert_points", &r)?;
        }
        Ok(())
    }

    pub async fn delete_points(&self, name: &str, ids: &[Uuid]) -> Result<(), SecError> {
        validate_collection_name(name)?;
        if ids.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = ids.iter().map(|i| i.hyphenated().to_string()).collect();
        let body = json!({ "points": ids });
        let r: UpdateResult = self
            .call(
                "delete_points",
                Method::POST,
                &format!("/collections/{name}/points/delete?wait=true"),
                Some(&body),
            )
            .await?;
        Self::expect_completed("delete_points", &r)
    }

    /// Nearest-neighbour query.
    pub async fn query_points(
        &self,
        name: &str,
        q: &QueryPoints,
    ) -> Result<Vec<QdrantScoredPoint>, SecError> {
        validate_collection_name(name)?;
        check_vector(&q.vector)?;
        if q.limit == 0 || q.limit > MAX_QUERY_LIMIT {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "query limit out of range",
            ));
        }
        let mut body = json!({
            "query": q.vector,
            "limit": q.limit,
            "with_payload": q.with_payload,
            "with_vector": false,
        });
        if let Some(f) = &q.filter {
            body["filter"] = f.clone();
        }
        let r: RawQueryResponse = self
            .call(
                "query_points",
                Method::POST,
                &format!("/collections/{name}/points/query"),
                Some(&body),
            )
            .await?;
        r.points
            .into_iter()
            .map(|p| {
                Ok(QdrantScoredPoint {
                    id: parse_point_id(&p.id)?,
                    score: p.score,
                    payload: p.payload,
                })
            })
            .collect()
    }

    /// Retrieve points by id; missing ids are absent from the result.
    pub async fn retrieve_points(
        &self,
        name: &str,
        ids: &[Uuid],
        with_payload: bool,
    ) -> Result<Vec<QdrantRecord>, SecError> {
        validate_collection_name(name)?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = ids.iter().map(|i| i.hyphenated().to_string()).collect();
        let body = json!({ "ids": ids, "with_payload": with_payload, "with_vector": false });
        let r: Vec<RawRecord> = self
            .call(
                "retrieve_points",
                Method::POST,
                &format!("/collections/{name}/points"),
                Some(&body),
            )
            .await?;
        r.into_iter()
            .map(|p| {
                Ok(QdrantRecord {
                    id: parse_point_id(&p.id)?,
                    payload: p.payload,
                })
            })
            .collect()
    }

    /// Exact point count of the whole collection.
    pub async fn count_points(&self, name: &str) -> Result<u64, SecError> {
        validate_collection_name(name)?;
        let body = json!({ "exact": true });
        let r: CountResult = self
            .call(
                "count_points",
                Method::POST,
                &format!("/collections/{name}/points/count"),
                Some(&body),
            )
            .await?;
        Ok(r.count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_range() {
        let v = |s: &str| ServerVersion {
            title: "qdrant".into(),
            version: s.into(),
            commit: None,
        };
        assert!(v("1.20.2").is_supported());
        assert!(v("1.20.0").is_supported());
        assert!(v("1.20.17").is_supported());
        assert!(!v("1.21.0").is_supported());
        assert!(!v("1.2.0").is_supported());
        assert!(!v("2.20.0").is_supported());
        assert!(!v("1.20").is_supported());
        assert!(!v("1.20.2-rc1").is_supported());
        assert!(!v("1.20.2.1").is_supported());
    }

    #[test]
    fn config_debug_redacts_key() {
        let c = QdrantConfig::new("http://127.0.0.1:6333", Some("super-secret-key".into()));
        let d = format!("{c:?}");
        assert!(!d.contains("super-secret-key"));
        assert!(d.contains("<redacted>"));
        let client = QdrantClient::new(c).unwrap();
        assert!(!format!("{client:?}").contains("super-secret-key"));
    }

    #[test]
    fn rejects_bad_urls_and_names() {
        for u in ["ftp://x", "not a url", "http://h:1/?q=1", "http://h:1/#f"] {
            assert!(
                QdrantClient::new(QdrantConfig::new(u, None)).is_err(),
                "{u}"
            );
        }
        assert!(
            QdrantClient::new(QdrantConfig::new("https://qdrant.internal:6333/", None)).is_ok()
        );
        for n in ["", "a/b", "a%2Fb", "..", "a b", "a?b", "é"] {
            assert!(validate_collection_name(n).is_err(), "{n}");
        }
        assert!(validate_collection_name("secp_00ff_g1").is_ok());
        assert!(check_vector(&[]).is_err());
        assert!(check_vector(&[f32::NAN]).is_err());
        assert!(check_vector(&[1.0, f32::INFINITY]).is_err());
        assert!(check_vector(&[1.0, 2.0]).is_ok());
    }
}
