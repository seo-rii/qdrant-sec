//! Reading a legacy collection through the legacy fork's public REST API
//! (`POST /collections/{name}/points/scroll` with payload and vectors), or from JSON files that
//! hold exactly the scroll response shape (one file per page, in order).
//!
//! The legacy server is only read: nothing here writes to it. Pages are chained by
//! `next_page_offset`; a page set whose chain is broken, that repeats a point or that ends
//! with a dangling offset is refused (a silently truncated inventory would be wrong).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::{Digest32, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Result, err, fail, invalid, io, json};

/// Largest accepted scroll page (bytes of JSON).
pub const MAX_PAGE_BYTES: usize = 64 << 20;
/// Default page size requested from a live legacy server.
pub const DEFAULT_PAGE_SIZE: u32 = 256;

/// A Qdrant point id: unsigned integer or UUID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LegacyPointId {
    Num(u64),
    Uuid(String),
}

impl LegacyPointId {
    /// The string the legacy fork used for the point id in AADs and signatures (decimal for
    /// integers, lowercase hyphenated for UUIDs).
    pub fn as_legacy_string(&self) -> String {
        match self {
            LegacyPointId::Num(n) => n.to_string(),
            LegacyPointId::Uuid(u) => u.clone(),
        }
    }

    fn validate(&self) -> Result<()> {
        if let LegacyPointId::Uuid(u) = self {
            let parsed = uuid::Uuid::parse_str(u).map_err(|_| invalid("point id is not a UUID"))?;
            if parsed.hyphenated().to_string() != *u {
                return fail(
                    ErrorCode::InvalidArgument,
                    "point id UUID is not in canonical form",
                );
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for LegacyPointId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_legacy_string())
    }
}

/// One point of a scroll response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyPoint {
    pub id: LegacyPointId,
    #[serde(default)]
    pub payload: Option<Map<String, Value>>,
    #[serde(default)]
    pub vector: Option<Value>,
    /// Custom sharding (distributed deployments). Recorded by the inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_key: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_value: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrollResult {
    pub points: Vec<LegacyPoint>,
    #[serde(default)]
    pub next_page_offset: Option<LegacyPointId>,
}

/// `POST /collections/{name}/points/scroll` response body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrollResponse {
    pub result: ScrollResult,
    pub status: Value,
    #[serde(default)]
    pub time: Option<f64>,
    #[serde(default)]
    pub usage: Option<Value>,
}

impl ScrollResponse {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PAGE_BYTES {
            return fail(ErrorCode::LimitExceeded, "scroll page too large");
        }
        let r: ScrollResponse = serde_json::from_slice(bytes).map_err(json("scroll response"))?;
        if r.status != Value::String("ok".into()) {
            return fail(
                ErrorCode::Unavailable,
                "legacy scroll response status is not ok",
            );
        }
        for p in &r.result.points {
            p.id.validate()?;
        }
        if let Some(o) = &r.result.next_page_offset {
            o.validate()?;
        }
        Ok(r)
    }
}

/// A source of scroll pages.
#[async_trait]
pub trait ScrollSource: Send {
    /// Lineage label recorded in the certificate (no credentials).
    fn label(&self) -> String;
    /// The page that starts at `offset` (`None` = first page).
    async fn page(&mut self, offset: Option<&LegacyPointId>) -> Result<ScrollResponse>;
}

/// Scroll pages saved as JSON files (each exactly a scroll response), in page order.
#[derive(Debug, Clone)]
pub struct FileScrollSource {
    files: Vec<PathBuf>,
    next: usize,
    label: String,
}

impl FileScrollSource {
    pub fn new(label: impl Into<String>, files: Vec<PathBuf>) -> Result<Self> {
        if files.is_empty() {
            return Err(invalid("no scroll files given"));
        }
        Ok(FileScrollSource {
            files,
            next: 0,
            label: label.into(),
        })
    }
}

#[async_trait]
impl ScrollSource for FileScrollSource {
    fn label(&self) -> String {
        format!("file:{}", self.label)
    }

    async fn page(&mut self, offset: Option<&LegacyPointId>) -> Result<ScrollResponse> {
        let Some(path) = self.files.get(self.next) else {
            return fail(
                ErrorCode::InvalidArgument,
                "scroll chain continues past the last file",
            );
        };
        self.next += 1;
        let meta = fs_err::metadata(path).map_err(io)?;
        if meta.len() > MAX_PAGE_BYTES as u64 {
            return fail(ErrorCode::LimitExceeded, "scroll page too large");
        }
        let bytes = fs_err::read(path).map_err(io)?;
        let page = ScrollResponse::parse(&bytes)?;
        if page.result.next_page_offset.is_none() && self.next < self.files.len() {
            return fail(
                ErrorCode::IntegrityViolation,
                "scroll chain ends before the last file",
            );
        }
        // A file page must start at the offset the previous page announced.
        if let Some(o) = offset
            && page.result.points.first().map(|p| &p.id) != Some(o)
        {
            return fail(
                ErrorCode::IntegrityViolation,
                "scroll file does not start at the announced next_page_offset",
            );
        }
        Ok(page)
    }
}

/// A live legacy server (`POST {base}/collections/{name}/points/scroll`).
#[derive(Debug, Clone)]
pub struct HttpScrollSource {
    http: reqwest::Client,
    base_url: String,
    collection: String,
    api_key: Option<String>,
    page_size: u32,
}

fn valid_collection_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl HttpScrollSource {
    pub fn new(
        base_url: impl Into<String>,
        collection: impl Into<String>,
        api_key: Option<String>,
        page_size: u32,
    ) -> Result<Self> {
        let collection = collection.into();
        if !valid_collection_name(&collection) {
            return Err(invalid("legacy collection name has unsupported characters"));
        }
        if page_size == 0 || page_size > 10_000 {
            return Err(invalid("page size must be within 1..=10000"));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|_| err(ErrorCode::Internal, "cannot build HTTP client"))?;
        Ok(HttpScrollSource {
            http,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            collection,
            api_key,
            page_size,
        })
    }
}

#[async_trait]
impl ScrollSource for HttpScrollSource {
    fn label(&self) -> String {
        format!("{}/collections/{}", self.base_url, self.collection)
    }

    async fn page(&mut self, offset: Option<&LegacyPointId>) -> Result<ScrollResponse> {
        let body = serde_json::json!({
            "limit": self.page_size,
            "offset": offset,
            "with_payload": true,
            "with_vector": true,
        });
        let mut req = self
            .http
            .post(format!(
                "{}/collections/{}/points/scroll",
                self.base_url, self.collection
            ))
            .json(&body);
        if let Some(k) = &self.api_key {
            req = req.header("api-key", k);
        }
        let resp = req
            .send()
            .await
            .map_err(|_| err(ErrorCode::Unavailable, "legacy server unreachable"))?;
        if !resp.status().is_success() {
            return fail(
                ErrorCode::Unavailable,
                format!("legacy scroll returned HTTP {}", resp.status().as_u16()),
            );
        }
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_PAGE_BYTES as u64)
        {
            return fail(ErrorCode::LimitExceeded, "scroll page too large");
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| err(ErrorCode::Unavailable, "legacy scroll response truncated"))?;
        ScrollResponse::parse(&bytes)
    }
}

/// Every point of one legacy collection plus the lineage of the read.
#[derive(Debug, Clone)]
pub struct LegacySnapshot {
    pub collection: String,
    pub source_label: String,
    pub pages: usize,
    pub points: Vec<LegacyPoint>,
}

impl LegacySnapshot {
    /// Digest over every point in canonical JSON (keys sorted, independent of the page
    /// split). Two reads of an unchanged collection give the same digest.
    pub fn source_digest(&self) -> Digest32 {
        let mut sorted: Vec<&LegacyPoint> = self.points.iter().collect();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        let mut w = CanonicalWriter::nested();
        w.u8(1).str(&self.collection);
        w.list(sorted, |w, p| {
            let v = serde_json::to_value(p).unwrap_or(Value::Null);
            w.bytes(&canonical_json(&v));
        });
        w.digest_sha256()
    }

    pub fn point_ids(&self) -> BTreeSet<LegacyPointId> {
        self.points.iter().map(|p| p.id.clone()).collect()
    }
}

/// Read every page of `source`. `max_points` bounds the total.
pub async fn read_snapshot(
    collection: &str,
    source: &mut dyn ScrollSource,
    max_points: usize,
) -> Result<LegacySnapshot> {
    let mut points: Vec<LegacyPoint> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut offset: Option<LegacyPointId> = None;
    let mut pages = 0usize;
    loop {
        let page = source.page(offset.as_ref()).await?;
        pages += 1;
        if page.result.points.is_empty() && page.result.next_page_offset.is_some() {
            return fail(
                ErrorCode::IntegrityViolation,
                "empty scroll page with a next offset",
            );
        }
        if let Some(o) = &offset
            && page.result.points.first().map(|p| &p.id) != Some(o)
        {
            return fail(
                ErrorCode::IntegrityViolation,
                "scroll page does not start at the requested offset",
            );
        }
        for p in page.result.points {
            if !seen.insert(p.id.clone()) {
                return fail(
                    ErrorCode::IntegrityViolation,
                    format!("point {} appears twice in the scroll", p.id),
                );
            }
            points.push(p);
            if points.len() > max_points {
                return fail(ErrorCode::LimitExceeded, "collection exceeds max_points");
            }
        }
        match page.result.next_page_offset {
            None => break,
            Some(o) => {
                if seen.contains(&o) {
                    return fail(
                        ErrorCode::IntegrityViolation,
                        "scroll offset points back to a seen point",
                    );
                }
                offset = Some(o);
            }
        }
    }
    Ok(LegacySnapshot {
        collection: collection.to_owned(),
        source_label: source.label(),
        pages,
        points,
    })
}

/// JSON with object keys sorted recursively (independent of serde_json's map ordering).
pub fn canonical_json(v: &Value) -> Vec<u8> {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let sorted: BTreeMap<&String, Value> =
                    m.iter().map(|(k, v)| (k, sort(v))).collect();
                let mut out = Map::new();
                for (k, v) in sorted {
                    out.insert(k.clone(), v);
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sort(v)).unwrap_or_default()
}

/// Parsed vector field of a point.
#[derive(Debug, Clone, PartialEq)]
pub enum LegacyVector {
    Dense(Vec<f32>),
    Sparse { len: usize },
    Multi { count: usize, dim: usize },
}

/// Parse the `vector` field: an array (default unnamed vector) or an object of named vectors.
/// The unnamed vector is returned under the name `""`.
pub fn parse_vectors(v: Option<&Value>) -> Result<BTreeMap<String, LegacyVector>> {
    let mut out = BTreeMap::new();
    match v {
        None | Some(Value::Null) => {}
        Some(Value::Array(_)) => {
            out.insert(String::new(), parse_one(v.unwrap_or(&Value::Null))?);
        }
        Some(Value::Object(m)) => {
            for (name, x) in m {
                out.insert(name.clone(), parse_one(x)?);
            }
        }
        Some(_) => return Err(invalid("unsupported vector shape")),
    }
    Ok(out)
}

fn dense(a: &[Value]) -> Option<Vec<f32>> {
    a.iter()
        .map(|x| x.as_f64().map(|f| f as f32).filter(|f| f.is_finite()))
        .collect()
}

fn parse_one(v: &Value) -> Result<LegacyVector> {
    match v {
        Value::Array(a) if a.iter().all(Value::is_array) && !a.is_empty() => {
            let rows: Option<Vec<Vec<f32>>> = a
                .iter()
                .map(|r| r.as_array().and_then(|r| dense(r)))
                .collect();
            let rows = rows.ok_or_else(|| invalid("malformed multivector"))?;
            Ok(LegacyVector::Multi {
                count: rows.len(),
                dim: rows.first().map_or(0, Vec::len),
            })
        }
        Value::Array(a) => {
            Ok(LegacyVector::Dense(dense(a).ok_or_else(|| {
                invalid("vector holds a non-finite or non-numeric value")
            })?))
        }
        Value::Object(m) if m.contains_key("indices") && m.contains_key("values") => {
            Ok(LegacyVector::Sparse {
                len: m["indices"].as_array().map_or(0, Vec::len),
            })
        }
        _ => Err(invalid("unsupported vector shape")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_page_and_ids() {
        let page = br#"{"result":{"points":[{"id":1,"payload":{"a":1},"vector":[0.5,1]},
            {"id":"6f0e4c1e-36a1-4f43-9b5e-1b0d7b3f2a10","payload":null,"vector":{"v":[1,2],"s":{"indices":[1],"values":[0.5]}}}],
            "next_page_offset":null},"status":"ok","time":0.01}"#;
        let r = ScrollResponse::parse(page).unwrap();
        assert_eq!(r.result.points.len(), 2);
        assert_eq!(r.result.points[0].id.as_legacy_string(), "1");
        let v = parse_vectors(r.result.points[1].vector.as_ref()).unwrap();
        assert_eq!(v["v"], LegacyVector::Dense(vec![1.0, 2.0]));
        assert_eq!(v["s"], LegacyVector::Sparse { len: 1 });
        // Unknown fields and non-canonical UUIDs are refused.
        assert!(ScrollResponse::parse(br#"{"result":{"points":[],"x":1},"status":"ok"}"#).is_err());
        assert!(
            ScrollResponse::parse(
                br#"{"result":{"points":[{"id":"6F0E4C1E-36A1-4F43-9B5E-1B0D7B3F2A10"}]},"status":"ok"}"#
            )
            .is_err()
        );
        assert!(
            ScrollResponse::parse(br#"{"result":{"points":[]},"status":{"error":"x"}}"#).is_err()
        );
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"d":2,"c":[{"z":1,"y":2}]}}"#).unwrap();
        assert_eq!(
            canonical_json(&a),
            br#"{"a":{"c":[{"y":2,"z":1}],"d":2},"b":1}"#.to_vec()
        );
    }
}
