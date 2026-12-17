//! Recognize the legacy envelope markers in a point (porting notes 01 §3–§6, 03 §5–§6,
//! 04 §0).
//!
//! | marker | where | legacy provider |
//! |---|---|---|
//! | `{"$qdrant_sec": {kind: "payload_text", ..}}` | payload field | `payload/aes-256-gcm@v1` |
//! | `{"$qdrant_sec": {kind: "metadata_value", ..}}` | payload field | `metadata/aes-256-gcm@v1` |
//! | `{"$qdrant_client_aead": {..}}` | payload field | `payload/client-aead@v1` (+ `metadata/blind-index-hmac@v1` when it carries blind indexes) |
//! | `$qdrant_sec_vectors.<name> = {"$qdrant_sec_ckks_vector": ..}` | sidecar | `vector/openfhe-ckks@v1` |
//! | `$qdrant_sec_vectors.<name> = {"$qdrant_sec_client_ckks_vector": ..}` | sidecar | `vector/client-ckks@v1` |
//! | `<field>__blind_eq` | payload field | `metadata/blind-index-hmac@v1` token |
//!
//! A marker object must be the only key of its object (legacy rule). Any other key that
//! starts with `$qdrant` (for example the generic `$qdrant_ciphertext`, which no legacy runtime
//! produced) is refused instead of being copied as plaintext.

use sec_crypto::legacy::ckks::LegacyClientCkksVector;
use sec_crypto::legacy::managed::{LegacyEncryptedEnvelope, LegacyStoredPayload, PAYLOAD_MARKER};
use sec_crypto::legacy::payload::{CLIENT_PAYLOAD_MARKER, LegacyClientPayloadEnvelope};
use sec_protocol::ErrorCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Result, at, fail};
use crate::scroll::LegacyPoint;

pub const VECTORS_SIDECAR: &str = "$qdrant_sec_vectors";
pub const TRUSTED_CKKS_MARKER: &str = "$qdrant_sec_ckks_vector";
pub const CLIENT_CKKS_MARKER: &str = "$qdrant_sec_client_ckks_vector";
pub const BLIND_INDEX_SUFFIX: &str = "__blind_eq";

pub const PROVIDER_MANAGED_PAYLOAD: &str = "payload/aes-256-gcm@v1";
pub const PROVIDER_MANAGED_METADATA: &str = "metadata/aes-256-gcm@v1";
pub const PROVIDER_CLIENT_PAYLOAD: &str = "payload/client-aead@v1";
pub const PROVIDER_BLIND_INDEX: &str = "metadata/blind-index-hmac@v1";
pub const PROVIDER_TRUSTED_CKKS: &str = "vector/openfhe-ckks@v1";
pub const PROVIDER_CLIENT_CKKS: &str = "vector/client-ckks@v1";
pub const PROVIDER_PRIVATE_HNSW: &str = "vector/private-hnsw-oram@v1";
pub const PROVIDER_PRIVATE_RESULT: &str = "payload/private-result-oram@v1";
pub const PROVIDER_PRIVATE_HNSW_V2: &str = "vector/private-hnsw-oram@v2";

/// `EncryptedCkksVector` (legacy `vector.rs`): the trusted-bridge vector sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyTrustedCkksVector {
    pub version: u8,
    pub scheme: String,
    pub envelope: LegacyEncryptedEnvelope,
}

/// AEAD plaintext of a trusted CKKS sidecar (`VerifiedCkksVector`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyVerifiedCkksVector {
    pub crypto_schema_version: u16,
    pub encryption_epoch: u64,
    pub key_id: String,
    pub vector_name: String,
    pub slots: u64,
    pub context_digest: String,
    /// b64url of the raw OpenFHE ciphertext.
    pub ciphertext: String,
}

/// One classified payload field (dotted path from the payload root).
#[derive(Debug, Clone, PartialEq)]
pub enum LegacyField {
    Managed {
        path: String,
        stored: LegacyStoredPayload,
    },
    Client {
        path: String,
        envelope: LegacyClientPayloadEnvelope,
    },
    BlindIndexToken {
        path: String,
    },
    Plain {
        path: String,
        value: Value,
    },
}

impl LegacyField {
    pub fn path(&self) -> &str {
        match self {
            LegacyField::Managed { path, .. }
            | LegacyField::Client { path, .. }
            | LegacyField::BlindIndexToken { path }
            | LegacyField::Plain { path, .. } => path,
        }
    }
}

/// One CKKS sidecar entry.
#[derive(Debug, Clone, PartialEq)]
pub enum LegacySidecar {
    Trusted {
        vector_name: String,
        vector: LegacyTrustedCkksVector,
    },
    Client {
        vector_name: String,
        vector: LegacyClientCkksVector,
    },
}

impl LegacySidecar {
    pub fn vector_name(&self) -> &str {
        match self {
            LegacySidecar::Trusted { vector_name, .. }
            | LegacySidecar::Client { vector_name, .. } => vector_name,
        }
    }
}

/// A point with its payload split into envelopes, sidecars and plain fields.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassifiedPoint {
    pub id: String,
    pub fields: Vec<LegacyField>,
    pub sidecars: Vec<LegacySidecar>,
}

fn single_marker(m: &Map<String, Value>) -> Option<(&str, &Value)> {
    if m.len() != 1 {
        return None;
    }
    let (k, v) = m.iter().next()?;
    k.starts_with("$qdrant").then_some((k.as_str(), v))
}

fn contains_marker(v: &Value) -> bool {
    match v {
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| k.starts_with("$qdrant") || contains_marker(v)),
        Value::Array(a) => a.iter().any(contains_marker),
        _ => false,
    }
}

fn walk(path: &str, v: &Value, point: &str, out: &mut Vec<LegacyField>) -> Result<()> {
    match v {
        Value::Object(m) => {
            if let Some((marker, inner)) = single_marker(m) {
                let field = match marker {
                    PAYLOAD_MARKER => LegacyField::Managed {
                        path: path.to_owned(),
                        stored: LegacyStoredPayload::from_marker_value(v)
                            .map_err(|e| at(point, e))?,
                    },
                    CLIENT_PAYLOAD_MARKER => LegacyField::Client {
                        path: path.to_owned(),
                        envelope: LegacyClientPayloadEnvelope::from_marker_value(v)
                            .map_err(|e| at(point, e))?,
                    },
                    other => {
                        let _ = inner;
                        return fail(
                            ErrorCode::UnsupportedCapability,
                            format!(
                                "point {point}: unsupported legacy marker {other:?} at {path:?}"
                            ),
                        );
                    }
                };
                out.push(field);
                return Ok(());
            }
            if m.keys().any(|k| k.starts_with("$qdrant")) {
                return fail(
                    ErrorCode::InvalidArgument,
                    format!("point {point}: a legacy marker must be the only key ({path:?})"),
                );
            }
            if !contains_marker(v) {
                out.push(LegacyField::Plain {
                    path: path.to_owned(),
                    value: v.clone(),
                });
                return Ok(());
            }
            for (k, child) in m {
                walk(&format!("{path}.{k}"), child, point, out)?;
            }
            Ok(())
        }
        Value::Array(_) if contains_marker(v) => fail(
            ErrorCode::UnsupportedCapability,
            format!("point {point}: legacy envelopes inside arrays are not supported ({path:?})"),
        ),
        _ => {
            if path.ends_with(BLIND_INDEX_SUFFIX) {
                out.push(LegacyField::BlindIndexToken {
                    path: path.to_owned(),
                });
            } else {
                out.push(LegacyField::Plain {
                    path: path.to_owned(),
                    value: v.clone(),
                });
            }
            Ok(())
        }
    }
}

fn sidecars(v: &Value, point: &str) -> Result<Vec<LegacySidecar>> {
    let Value::Object(m) = v else {
        return fail(
            ErrorCode::InvalidArgument,
            format!("point {point}: {VECTORS_SIDECAR} must be an object"),
        );
    };
    let mut out = Vec::new();
    for (name, entry) in m {
        let marker = entry.as_object().and_then(single_marker);
        let sidecar = match marker {
            Some((TRUSTED_CKKS_MARKER, inner)) => LegacySidecar::Trusted {
                vector_name: name.clone(),
                vector: serde_json::from_value(inner.clone()).map_err(|_| {
                    at(
                        point,
                        sec_protocol::SecError::invalid("malformed trusted CKKS sidecar"),
                    )
                })?,
            },
            Some((CLIENT_CKKS_MARKER, inner)) => LegacySidecar::Client {
                vector_name: name.clone(),
                vector: serde_json::from_value(inner.clone()).map_err(|_| {
                    at(
                        point,
                        sec_protocol::SecError::invalid("malformed client CKKS sidecar"),
                    )
                })?,
            },
            _ => {
                return fail(
                    ErrorCode::UnsupportedCapability,
                    format!("point {point}: unsupported CKKS sidecar entry {name:?}"),
                );
            }
        };
        out.push(sidecar);
    }
    Ok(out)
}

/// Classify one point's payload.
pub fn classify(point: &LegacyPoint) -> Result<ClassifiedPoint> {
    let id = point.id.as_legacy_string();
    let mut fields = Vec::new();
    let mut side = Vec::new();
    if let Some(payload) = &point.payload {
        for (k, v) in payload {
            if k == VECTORS_SIDECAR {
                side = sidecars(v, &id)?;
            } else if k.starts_with("$qdrant") {
                return fail(
                    ErrorCode::UnsupportedCapability,
                    format!("point {id}: unsupported top-level legacy marker {k:?}"),
                );
            } else {
                walk(k, v, &id, &mut fields)?;
            }
        }
    }
    // A dotted key (`{"a.b": 1}`) and a nested one (`{"a": {"b": 2}}`) flatten to the same
    // or overlapping paths: refuse instead of letting one overwrite or shadow the other.
    let paths: std::collections::BTreeSet<&str> = fields.iter().map(LegacyField::path).collect();
    if paths.len() != fields.len() {
        return fail(
            ErrorCode::InvalidArgument,
            format!(
                "point {id}: a payload path occurs twice (a dotted key collides with a nested one)"
            ),
        );
    }
    for p in &paths {
        for (i, _) in p.match_indices('.') {
            if paths.contains(&p[..i]) {
                return fail(
                    ErrorCode::InvalidArgument,
                    format!(
                        "point {id}: payload path {p:?} overlaps {:?} (a dotted key collides with a nested one)",
                        &p[..i]
                    ),
                );
            }
        }
    }
    Ok(ClassifiedPoint {
        id,
        fields,
        sidecars: side,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scroll::LegacyPointId;
    use serde_json::json;

    fn point(payload: Value) -> LegacyPoint {
        LegacyPoint {
            id: LegacyPointId::Num(7),
            payload: payload.as_object().cloned(),
            vector: None,
            shard_key: None,
            order_value: None,
        }
    }

    #[test]
    fn dotted_key_colliding_with_a_nested_key_is_refused() {
        // Flattened to the same path (the nested object is walked because of its marker).
        let e = classify(&point(json!({"a.c": "x", "a": {"b": managed(), "c": "y"}}))).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        assert!(e.message.contains("occurs twice"), "{}", e.message);
        // Overlapping paths: a plain object at `a` and a dotted key below it.
        let e = classify(&point(json!({"a.b": "x", "a": {"b": "y"}}))).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        assert!(e.message.contains("overlaps"), "{}", e.message);
        // Without a collision a dotted key stays one plain field.
        let c = classify(&point(json!({"a.b": "x", "x": {"c": "y"}}))).unwrap();
        assert_eq!(c.fields.len(), 2);
    }

    fn managed() -> Value {
        json!({"$qdrant_sec": {"kind": "payload_text", "schema_version": 1, "encryption_epoch": 5,
            "envelope": {"version": 1, "algorithm": "AES-256-GCM", "key_id": "k",
                "material_fingerprint": "f", "nonce": "AAECAwQFBgcICQoL", "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA"}}})
    }

    #[test]
    fn finds_nested_markers_and_plain_fields() {
        let c = classify(&point(json!({
            "title": "plain",
            "document": {"body": managed(), "lang": "ko"},
            "body__blind_eq": "tok",
            "meta": {"a": 1, "b": [1, 2]},
        })))
        .unwrap();
        let mut paths: Vec<&str> = c.fields.iter().map(LegacyField::path).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "body__blind_eq",
                "document.body",
                "document.lang",
                "meta",
                "title"
            ]
        );
        let kind = |p: &str| c.fields.iter().find(|f| f.path() == p).unwrap().clone();
        assert!(matches!(
            kind("body__blind_eq"),
            LegacyField::BlindIndexToken { .. }
        ));
        assert!(matches!(kind("document.body"), LegacyField::Managed { .. }));
    }

    #[test]
    fn refuses_unknown_and_mixed_markers() {
        let generic = json!({"x": {"$qdrant_ciphertext": {"version": 1}}});
        assert_eq!(
            classify(&point(generic)).unwrap_err().code,
            ErrorCode::UnsupportedCapability
        );
        let mut mixed = managed();
        mixed["other"] = json!(1);
        assert!(classify(&point(json!({ "x": mixed }))).is_err());
        let arr = json!({"x": [managed()]});
        assert!(classify(&point(arr)).is_err());
        let top = json!({"$qdrant_sec": managed()["$qdrant_sec"].clone()});
        assert!(classify(&point(top)).is_err());
        let side = json!({"$qdrant_sec_vectors": {"v": {"$qdrant_unknown": {}}}});
        assert!(classify(&point(side)).is_err());
    }
}
