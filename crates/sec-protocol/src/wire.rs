//! REST/gRPC wire DTOs shared by `sec-service` and `sec-client` (spec §11).
//!
//! All request DTOs use `deny_unknown_fields` (spec §10). Binary fields are base64url no-pad.
//! The gRPC surface carries the same structures (see `proto/qdrant_sec/v1/sec.proto`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalEncode, CanonicalWriter};
use crate::capability::CapabilityRow;
use crate::head::{RootEntry, SignedStateHead, encode_root_set};
use crate::ids::{
    CollectionId, ExportId, FenceToken, FieldPath, IncarnationId, IndexName, KeyEpoch, KeyId,
    LogicalId, RequestId, SessionId, TenantId,
};
use crate::manifest::{Signature, SignedManifest, SigningKeyRef};
use crate::profile::{Consistency, Distance, Operation, Profile};
use crate::request::{OperationView, RequestMeta, SignedReceipt};
use crate::{Digest32, domains};

// ---------------------------------------------------------------------------------------------
// Public field values and filters
// ---------------------------------------------------------------------------------------------

/// A value of an allowlisted public field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PublicValue {
    Bool(bool),
    Integer(i64),
    Float(f64),
    Keyword(String),
}

pub type PublicFields = BTreeMap<FieldPath, PublicValue>;

/// Filter over public fields only. Every path must be in the manifest allowlist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PublicFilter {
    And(Vec<PublicFilter>),
    Or(Vec<PublicFilter>),
    Not(Box<PublicFilter>),
    Match {
        path: FieldPath,
        value: PublicValue,
    },
    Range {
        path: FieldPath,
        gte: Option<f64>,
        lte: Option<f64>,
    },
}

// ---------------------------------------------------------------------------------------------
// Envelopes
// ---------------------------------------------------------------------------------------------

/// AEAD envelope v2 as it appears on the wire (see `sec_crypto::envelope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedEnvelopeWire {
    pub version: u32,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub writer_epoch: u32,
    #[serde(with = "crate::b64::serde_bytes")]
    pub nonce: Vec<u8>,
    #[serde(with = "crate::b64::serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// Client-produced CKKS ciphertext with its binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CkksCiphertextWire {
    pub context_digest: Digest32,
    #[serde(with = "crate::b64::serde_bytes")]
    pub ciphertext: Vec<u8>,
}

// ---------------------------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CkksProfileInfo {
    pub profile_name: String,
    pub context_digest: Digest32,
    pub ring_dimension: u32,
    pub slots: u32,
    pub max_dimension: u32,
    pub security_level_bits: u32,
    pub distances: Vec<Distance>,
    pub real_backend: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesResponse {
    pub api_version: String,
    pub schema_version: u32,
    pub worker_protocol_version: u32,
    pub profiles: Vec<Profile>,
    pub distances: Vec<Distance>,
    pub default_limits: crate::manifest::Limits,
    pub authority_key: SigningKeyRef,
    pub capabilities: Vec<CapabilityRow>,
    pub ckks_profiles: Vec<CkksProfileInfo>,
}

// ---------------------------------------------------------------------------------------------
// Collections
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCollectionRequest {
    pub request_id: RequestId,
    /// Signed by the owner (client-keyed profiles). Managed profiles send an unsigned
    /// manifest with `signature = None`; the service authority signs it.
    pub manifest: crate::manifest::SecurityManifest,
    pub owner_signature: Option<Signature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionView {
    pub manifest: SignedManifest,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
    pub head: SignedStateHead,
    pub status: CollectionStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Active,
    /// A private read happened without a resolved outcome; only recovery sessions may open.
    RecoveryRequired,
    /// Export/migration freeze: no new sessions or writes.
    Frozen,
    Deleted,
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

/// One record write. Which fields are allowed depends on the profile (enforced by
/// `sec-policy`); unknown combinations are rejected, never ignored.
/// `Debug` redacts the plaintext of protected fields (only their paths are shown), so a
/// `?request` in a log line cannot leak them (spec §17).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordWrite {
    pub logical_id: LogicalId,
    /// managed_payload: public vector projected to Qdrant.
    /// trusted_ckks with trusted plaintext ingest: plaintext vector encrypted by the worker.
    #[serde(default)]
    pub vector: Option<Vec<f32>>,
    /// managed_payload only: plaintext of protected fields, sealed by the gateway before the
    /// first durable serialization (spec §18).
    #[serde(default)]
    pub protected: Option<BTreeMap<FieldPath, String>>,
    #[serde(default)]
    pub public: PublicFields,
    /// trusted_ckks (client ingest) / client_ckks_storage.
    #[serde(default)]
    pub ckks: Option<CkksCiphertextWire>,
    /// Client AEAD payload (client-keyed profiles).
    #[serde(default)]
    pub client_payload: Option<SealedEnvelopeWire>,
    /// Owner signature over [`record_signing_message`]; required for client-keyed writes.
    #[serde(default)]
    pub signature: Option<Signature>,
    /// Owner record version, chosen by the owner and bound by the signature
    /// ([`domains::RECORD_SIGNATURE_V2`]). Required by client_ckks_storage: the service only
    /// accepts a version above the stored one, and readers compare it with their own
    /// high-water mark (rollback / replay of an older signed version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_version: Option<u64>,
}

/// Canonical message an owner signs for a client-produced record (CKKS ciphertext and/or
/// client payload envelope).
///
/// ```text
/// v1 (owner_version = None):
///   canonical(RECORD_SIGNATURE; str tenant, uuid collection, uuid incarnation, str logical_id,
///             option<(digest context, digest SHA256(ct))> ckks, option<envelope*> payload,
///             list<(str path, public value)> public)
/// v2 (owner_version = Some(v)):
///   canonical(RECORD_SIGNATURE_V2; str tenant, uuid collection, uuid incarnation,
///             str logical_id, u64 v, ...same as v1...)
/// envelope* = u32 version, str key_id, u64 key_epoch, u32 writer_epoch, bytes nonce,
///             digest SHA256(ciphertext)
/// ```
pub fn record_signing_message(
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    record: &RecordWrite,
) -> Vec<u8> {
    record_signing_message_parts(
        tenant,
        collection,
        incarnation,
        &RecordSignedParts {
            logical_id: &record.logical_id,
            owner_version: record.owner_version,
            ckks: record.ckks.as_ref(),
            client_payload: record.client_payload.as_ref(),
            public: &record.public,
        },
    )
}

/// The parts of a record that its owner signature covers (shared by [`RecordWrite`] and
/// [`RecordView`], so a reader verifies exactly what the writer signed).
#[derive(Debug, Clone, Copy)]
pub struct RecordSignedParts<'a> {
    pub logical_id: &'a LogicalId,
    pub owner_version: Option<u64>,
    pub ckks: Option<&'a CkksCiphertextWire>,
    pub client_payload: Option<&'a SealedEnvelopeWire>,
    pub public: &'a PublicFields,
}

impl RecordView {
    /// What the owner signature of this stored record covers.
    pub fn signed_parts(&self) -> RecordSignedParts<'_> {
        RecordSignedParts {
            logical_id: &self.logical_id,
            owner_version: self.owner_version,
            ckks: self.ckks.as_ref(),
            client_payload: self.client_payload.as_ref(),
            public: &self.public,
        }
    }
}

/// [`record_signing_message`] over explicit parts.
pub fn record_signing_message_parts(
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    record: &RecordSignedParts<'_>,
) -> Vec<u8> {
    let domain = if record.owner_version.is_some() {
        domains::RECORD_SIGNATURE_V2
    } else {
        domains::RECORD_SIGNATURE
    };
    let mut w = CanonicalWriter::new(domain);
    w.str(tenant.as_str())
        .uuid(collection.as_uuid())
        .uuid(incarnation.as_uuid())
        .str(record.logical_id.as_str());
    if let Some(v) = record.owner_version {
        w.u64(v);
    }
    w.opt(record.ckks, |w, c| {
        w.digest(&c.context_digest)
            .digest(&crate::sha256(&c.ciphertext));
    })
    .opt(record.client_payload, |w, e| {
        w.u32(e.version)
            .str(e.key_id.as_str())
            .u64(e.key_epoch.0)
            .u32(e.writer_epoch)
            .bytes(&e.nonce)
            .digest(&crate::sha256(&e.ciphertext));
    })
    .list(record.public.iter(), |w, (k, v)| {
        w.str(k.as_str());
        encode_public_value(w, v);
    });
    w.finish()
}

pub fn encode_public_value(w: &mut CanonicalWriter, v: &PublicValue) {
    match v {
        PublicValue::Bool(b) => {
            w.u8(1).bool(*b);
        }
        PublicValue::Integer(i) => {
            w.u8(2).u64(*i as u64);
        }
        PublicValue::Float(f) => {
            w.u8(3).u64(f.to_bits());
        }
        PublicValue::Keyword(s) => {
            w.u8(4).str(s);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteRecordsRequest {
    pub meta: RequestMeta,
    pub records: Vec<RecordWrite>,
}

impl WriteRecordsRequest {
    /// Digest of the records. A batch in which any record carries an owner record version
    /// uses [`domains::RECORD_WRITE_V2`] and encodes `option<u64> owner_version` after each
    /// logical id; other batches keep the original layout.
    pub fn body_digest(&self) -> Result<Digest32, crate::ProtocolError> {
        let versioned = self.records.iter().any(|r| r.owner_version.is_some());
        let mut w = CanonicalWriter::new(if versioned {
            domains::RECORD_WRITE_V2
        } else {
            domains::RECORD_WRITE
        });
        let mut err = None;
        w.list(self.records.iter(), |w, r| {
            w.str(r.logical_id.as_str());
            if versioned {
                w.opt(r.owner_version.as_ref(), |w, v| {
                    w.u64(*v);
                });
            }
            w.opt(r.vector.as_ref(), |w, v| {
                w.list(v.iter(), |w, x| {
                    if let Err(e) = w.f32(*x) {
                        err = Some(e);
                    }
                });
            });
            w.opt(r.protected.as_ref(), |w, m| {
                w.list(m.iter(), |w, (k, v)| {
                    w.str(k.as_str()).str(v);
                });
            });
            w.list(r.public.iter(), |w, (k, v)| {
                w.str(k.as_str());
                encode_public_value(w, v);
            });
            w.opt(r.ckks.as_ref(), |w, c| {
                w.digest(&c.context_digest).bytes(&c.ciphertext);
            });
            w.opt(r.client_payload.as_ref(), |w, e| {
                w.u32(e.version)
                    .str(e.key_id.as_str())
                    .u64(e.key_epoch.0)
                    .u32(e.writer_epoch)
                    .bytes(&e.nonce)
                    .bytes(&e.ciphertext);
            });
            w.opt(r.signature.as_ref(), |w, s| {
                w.str(s.key_id.as_str()).u8(s.alg.tag()).bytes(&s.bytes);
            });
        });
        if let Some(e) = err {
            return Err(e);
        }
        Ok(w.digest_sha256())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRecordsRequest {
    pub meta: RequestMeta,
    pub ids: Vec<LogicalId>,
}

impl DeleteRecordsRequest {
    pub fn body_digest(&self) -> Digest32 {
        let mut w = CanonicalWriter::new(domains::RECORD_WRITE);
        w.u8(0xD0).list(self.ids.iter(), |w, id| {
            w.str(id.as_str());
        });
        w.digest_sha256()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteResponse {
    pub receipt: SignedReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetRecordsRequest {
    pub tenant_id: TenantId,
    pub ids: Vec<LogicalId>,
    /// Read at this `data_generation` (defaults to the current head).
    #[serde(default)]
    pub revision: Option<u64>,
    /// managed_payload: return plaintext of protected fields (needs managed_decrypt).
    #[serde(default)]
    pub decrypt: bool,
}

/// `Debug` redacts decrypted protected fields (only their paths are shown).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordView {
    pub logical_id: LogicalId,
    pub version_revision: u64,
    #[serde(default)]
    pub public: PublicFields,
    #[serde(default)]
    pub vector: Option<Vec<f32>>,
    /// Sealed protected fields (managed) — ciphertext only.
    #[serde(default)]
    pub sealed: Option<BTreeMap<FieldPath, SealedEnvelopeWire>>,
    /// Decrypted protected fields, only with `decrypt=true` and managed_decrypt permission.
    #[serde(default)]
    pub protected: Option<BTreeMap<FieldPath, String>>,
    #[serde(default)]
    pub ckks: Option<CkksCiphertextWire>,
    #[serde(default)]
    pub client_payload: Option<SealedEnvelopeWire>,
    #[serde(default)]
    pub signature: Option<Signature>,
    /// Owner record version bound by `signature` (client_ckks_storage; see
    /// [`RecordWrite::owner_version`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_version: Option<u64>,
}

/// Paths of protected plaintext fields, for `Debug` (values redacted).
struct RedactedFields<'a>(&'a Option<BTreeMap<FieldPath, String>>);

impl std::fmt::Debug for RedactedFields<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            None => f.write_str("None"),
            Some(m) => f
                .debug_map()
                .entries(m.keys().map(|k| (k, "<redacted>")))
                .finish(),
        }
    }
}

impl std::fmt::Debug for RecordWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordWrite")
            .field("logical_id", &self.logical_id)
            .field("vector", &self.vector)
            .field("protected", &RedactedFields(&self.protected))
            .field("public", &self.public)
            .field("ckks", &self.ckks)
            .field("client_payload", &self.client_payload)
            .field("signature", &self.signature)
            .field("owner_version", &self.owner_version)
            .finish()
    }
}

impl std::fmt::Debug for RecordView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordView")
            .field("logical_id", &self.logical_id)
            .field("version_revision", &self.version_revision)
            .field("public", &self.public)
            .field("vector", &self.vector)
            .field("sealed", &self.sealed)
            .field("protected", &RedactedFields(&self.protected))
            .field("ckks", &self.ckks)
            .field("client_payload", &self.client_payload)
            .field("signature", &self.signature)
            .field("owner_version", &self.owner_version)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetRecordsResponse {
    pub data_generation: u64,
    pub records: Vec<RecordView>,
    /// Requested ids that do not exist (or are tombstoned) at this generation.
    pub missing: Vec<LogicalId>,
}

// ---------------------------------------------------------------------------------------------
// Search (managed / trusted CKKS)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchQuery {
    /// Plaintext vector: managed_payload, or trusted_ckks with trusted plaintext ingest.
    Vector(Vec<f32>),
    /// Client-encrypted CKKS query, signed by an owner key over [`ckks_query_signing_message`].
    Ckks {
        ciphertext: CkksCiphertextWire,
        signature: Signature,
        /// End of the authorization's validity (signed); the service refuses expired
        /// authorizations and a reused request id until this time.
        expires_at_unix_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    pub tenant_id: TenantId,
    pub request_id: RequestId,
    pub query: SearchQuery,
    #[serde(default)]
    pub filter: Option<PublicFilter>,
    pub limit: u32,
    #[serde(default)]
    pub with_public: bool,
    /// Pin the scan to this data generation (trusted_ckks). Default: current head.
    #[serde(default)]
    pub revision: Option<u64>,
}

/// Largest number of searches in one [`SearchBatchRequest`].
pub const MAX_SEARCH_BATCH: usize = 32;

/// Several searches answered from one scan of one pinned data generation (`trusted_ckks`).
/// Every search is a complete [`SearchRequest`]: validated, owner-authorized and single-use on
/// its own. All of them name the batch's tenant and the same `revision`, and their request ids
/// are distinct. One refused search refuses the batch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchBatchRequest {
    pub tenant_id: TenantId,
    /// `1..=MAX_SEARCH_BATCH`.
    pub searches: Vec<SearchRequest>,
}

/// One response per search, in request order, all at the same `applied_revision`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchBatchResponse {
    pub results: Vec<SearchResponse>,
}

/// What an owner signs to authorize decryption of a CKKS query's scores (spec §12.3).
///
/// Version 2 (domain `CKKS_QUERY` = `qdrant-sec/v2/ckks-query/2`) binds the operation graph
/// the scores are released for: the filter (as [`public_filter_digest`]), `with_public`, the
/// result count and an expiry, in addition to the identity, request id, context, ciphertext
/// and optional revision.
// Every field is part of the signed canonical message; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
pub fn ckks_query_signing_message(
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    request_id: &RequestId,
    context_digest: &Digest32,
    ciphertext_digest: &Digest32,
    revision: Option<u64>,
    limit: u32,
    filter_digest: &Digest32,
    with_public: bool,
    expires_at_unix_ms: u64,
) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domains::CKKS_QUERY);
    w.str(tenant.as_str())
        .uuid(collection.as_uuid())
        .uuid(incarnation.as_uuid())
        .str(request_id.as_str())
        .digest(context_digest)
        .digest(ciphertext_digest)
        .opt(revision, |w, r| {
            w.u64(r);
        })
        .u32(limit)
        .digest(filter_digest)
        .bool(with_public)
        .u64(expires_at_unix_ms);
    w.finish()
}

/// Canonical digest of an optional public filter: `SHA256(canonical(PUBLIC_FILTER;
/// option<filter>))` with `filter = u8 1 list<filter> (and) | u8 2 list<filter> (or) |
/// u8 3 filter (not) | u8 4 str path value (match) | u8 5 str path option<f64 bits>
/// option<f64 bits> (range)`. `None` has its own fixed digest.
pub fn public_filter_digest(filter: Option<&PublicFilter>) -> Digest32 {
    fn enc(w: &mut CanonicalWriter, f: &PublicFilter) {
        match f {
            PublicFilter::And(v) => {
                w.u8(1).list(v.iter(), enc);
            }
            PublicFilter::Or(v) => {
                w.u8(2).list(v.iter(), enc);
            }
            PublicFilter::Not(inner) => {
                w.u8(3);
                enc(w, inner);
            }
            PublicFilter::Match { path, value } => {
                w.u8(4).str(path.as_str());
                encode_public_value(w, value);
            }
            PublicFilter::Range { path, gte, lte } => {
                w.u8(5)
                    .str(path.as_str())
                    .opt(*gte, |w, x| {
                        w.u64(x.to_bits());
                    })
                    .opt(*lte, |w, x| {
                        w.u64(x.to_bits());
                    });
            }
        }
    }
    let mut w = CanonicalWriter::new(domains::PUBLIC_FILTER);
    w.opt(filter, enc);
    w.digest_sha256()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchHit {
    pub logical_id: LogicalId,
    pub score: f32,
    #[serde(default)]
    pub public: Option<PublicFields>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchResponse {
    pub hits: Vec<SearchHit>,
    pub consistency: Consistency,
    /// Data generation the result reflects.
    pub applied_revision: u64,
    /// Number of records scored (trusted_ckks full scan).
    #[serde(default)]
    pub scanned: Option<u64>,
}

// ---------------------------------------------------------------------------------------------
// Private ORAM sessions (spec §13–§15)
// ---------------------------------------------------------------------------------------------

// Deserialized through `SessionKindRepr`: serde ignores unknown keys next to the tag of an
// internally tagged *unit* variant even with `deny_unknown_fields` (`{"kind": "search",
// "x": 1}` would be accepted). The JSON form is unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields,
    try_from = "SessionKindRepr"
)]
pub enum SessionKind {
    /// Initial bulk load: writes every bucket of every index; head must be at genesis.
    Genesis,
    /// One search: fixed transcript of read windows, then one commit.
    Search,
    /// Finish an interrupted session's operation under a new fence (spec §15).
    Recovery { original_session_id: SessionId },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SessionKindTag {
    Genesis,
    Search,
    Recovery,
}

/// Strict wire form of [`SessionKind`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionKindRepr {
    kind: SessionKindTag,
    #[serde(default)]
    original_session_id: Option<SessionId>,
}

impl TryFrom<SessionKindRepr> for SessionKind {
    type Error = &'static str;

    fn try_from(r: SessionKindRepr) -> Result<Self, Self::Error> {
        match (r.kind, r.original_session_id) {
            (SessionKindTag::Genesis, None) => Ok(SessionKind::Genesis),
            (SessionKindTag::Search, None) => Ok(SessionKind::Search),
            (SessionKindTag::Recovery, Some(original_session_id)) => Ok(SessionKind::Recovery {
                original_session_id,
            }),
            (SessionKindTag::Recovery, None) => Err("recovery session needs original_session_id"),
            _ => Err("original_session_id is only allowed for recovery sessions"),
        }
    }
}

/// Lifetime the owner clients give a private open or abandon authorization
/// (`expires_at_unix_ms - now`). A service accepts expiries up to its request lifetime plus the
/// clock skew, so its `policy.max_request_ttl_ms` must be at least this (the service
/// configuration refuses less).
pub const OWNER_AUTHORIZATION_TTL_MS: u64 = 5 * 60_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenSessionRequest {
    pub tenant_id: TenantId,
    pub request_id: RequestId,
    pub kind: SessionKind,
    pub ttl_ms: u64,
    /// Owner key that will sign this session's commit.
    pub owner_key_id: KeyId,
    /// Access revision of the head the owner's checkpoint is at (the session baseline).
    pub baseline_revision: u64,
    /// End of the owner authorization (Unix ms, signed). The service refuses it afterwards
    /// (within the policy's clock skew) and refuses expiries beyond its request lifetime; until
    /// then it keeps the digest of every consumed open message, so a captured signature opens at
    /// most the one session it was made for (an exact retry while that session is open is
    /// idempotent).
    pub expires_at_unix_ms: u64,
    /// Owner signature (key `owner_key_id`) over [`private_open_signing_message`]. Only the
    /// checkpoint owner can open a session: a session that reads and expires forces recovery,
    /// which only the owner's journal can complete.
    pub owner_signature: Signature,
}

fn encode_session_kind(w: &mut CanonicalWriter, kind: &SessionKind) {
    match kind {
        SessionKind::Genesis => {
            w.u8(1);
        }
        SessionKind::Search => {
            w.u8(2);
        }
        SessionKind::Recovery {
            original_session_id,
        } => {
            w.u8(3).uuid(original_session_id.as_uuid());
        }
    }
}

/// What the checkpoint owner signs to open a private session:
/// `canonical(PRIVATE_OPEN; str tenant, uuid collection, uuid incarnation, str request_id,
/// kind, u64 ttl_ms, u64 baseline_revision, u64 expires_at_unix_ms)` with
/// `kind = u8 1 (genesis) | u8 2 (search) | u8 3 uuid original_session_id (recovery)`.
#[allow(clippy::too_many_arguments)]
pub fn private_open_signing_message(
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    request_id: &RequestId,
    kind: &SessionKind,
    ttl_ms: u64,
    baseline_revision: u64,
    expires_at_unix_ms: u64,
) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domains::PRIVATE_OPEN);
    w.str(tenant.as_str())
        .uuid(collection.as_uuid())
        .uuid(incarnation.as_uuid())
        .str(request_id.as_str());
    encode_session_kind(&mut w, kind);
    w.u64(ttl_ms).u64(baseline_revision).u64(expires_at_unix_ms);
    w.finish()
}

/// Replay key of a signed open request: `sha256(private_open_signing_message(..))` of the
/// request as received (the service records it until the authorization expires).
pub fn private_open_request_digest(
    collection: &CollectionId,
    incarnation: &IncarnationId,
    req: &OpenSessionRequest,
) -> Digest32 {
    crate::sha256(&private_open_signing_message(
        &req.tenant_id,
        collection,
        incarnation,
        &req.request_id,
        &req.kind,
        req.ttl_ms,
        req.baseline_revision,
        req.expires_at_unix_ms,
    ))
}

/// Owner-signed abandonment of the unresolved private operation(s) at a baseline (`POST
/// .../private/abandon`): resolves them without a commit when the owner cannot complete them
/// (lost journal, or a session it never opened). The transcript those operations revealed stays
/// revealed, and the next search uses fresh randomness (privacy-relevant, RECOVERY.md).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonSessionRequest {
    pub tenant_id: TenantId,
    pub request_id: RequestId,
    /// Access revision of the head the unresolved operations started from (= current head).
    pub baseline_revision: u64,
    /// End of the owner authorization (Unix ms, signed); see
    /// [`OpenSessionRequest::expires_at_unix_ms`]. Each signed abandon executes at most once:
    /// an exact retry answers `abandoned = 0` and the windows revealed then, the same
    /// `request_id` with another message is `REPLAY_CONFLICT`.
    pub expires_at_unix_ms: u64,
    /// Owner signature over [`private_abandon_signing_message`].
    pub owner_signature: Signature,
}

/// `canonical(PRIVATE_ABANDON; str tenant, uuid collection, uuid incarnation, str request_id,
/// u64 baseline_revision, u64 expires_at_unix_ms)`.
pub fn private_abandon_signing_message(
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    request_id: &RequestId,
    baseline_revision: u64,
    expires_at_unix_ms: u64,
) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domains::PRIVATE_ABANDON);
    w.str(tenant.as_str())
        .uuid(collection.as_uuid())
        .uuid(incarnation.as_uuid())
        .str(request_id.as_str())
        .u64(baseline_revision)
        .u64(expires_at_unix_ms);
    w.finish()
}

/// Replay key of a signed abandon request: `sha256(private_abandon_signing_message(..))`.
pub fn private_abandon_request_digest(
    collection: &CollectionId,
    incarnation: &IncarnationId,
    req: &AbandonSessionRequest,
) -> Digest32 {
    crate::sha256(&private_abandon_signing_message(
        &req.tenant_id,
        collection,
        incarnation,
        &req.request_id,
        req.baseline_revision,
        req.expires_at_unix_ms,
    ))
}

/// Response of `POST .../private/abandon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonSessionResponse {
    /// Unresolved operations resolved by this request (0 on an exact retry of the same signed
    /// request).
    pub abandoned: u64,
    pub status: CollectionStatus,
    /// Every read window the abandoned operations recorded (their sessions and recovery
    /// sessions, ascending session then seq; the same windows on an exact retry). The owner
    /// re-randomizes the positions behind these leaves before its next search (RECOVERY §7.2),
    /// so a later query never reveals a leaf the abandoned operation already showed.
    #[serde(default)]
    pub revealed_windows: Vec<RecordedWindow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrant {
    pub session_id: SessionId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub kind: SessionKind,
    pub lease_generation: u64,
    pub fence: FenceToken,
    pub baseline_revision: u64,
    pub baseline_roots: Vec<RootEntry>,
    pub expires_at_unix_ms: u64,
    /// For recovery sessions: the windows recorded by the original session, in order.
    pub recorded_windows: Vec<RecordedWindow>,
    /// For recovery sessions: digest of the original prepared commit, if one was staged.
    pub original_commit_digest: Option<Digest32>,
}

impl CanonicalEncode for SessionGrant {
    const DOMAIN: &'static str = domains::RECOVERY_APPROVAL;

    fn encode_fields(&self, w: &mut CanonicalWriter) {
        w.uuid(self.session_id.as_uuid())
            .uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid());
        match &self.kind {
            SessionKind::Genesis => {
                w.u8(1);
            }
            SessionKind::Search => {
                w.u8(2);
            }
            SessionKind::Recovery {
                original_session_id,
            } => {
                w.u8(3).uuid(original_session_id.as_uuid());
            }
        }
        w.u64(self.lease_generation)
            .u64(self.fence.0)
            .u64(self.baseline_revision);
        encode_root_set(w, &self.baseline_roots);
        w.u64(self.expires_at_unix_ms)
            .list(self.recorded_windows.iter(), |w, rw| {
                w.u32(rw.seq)
                    .str(rw.index.as_str())
                    .digest(&rw.window_digest);
            })
            .opt(self.original_commit_digest.as_ref(), |w, d| {
                w.digest(d);
            });
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSessionGrant {
    pub grant: SessionGrant,
    /// Service authority signature over the grant digest.
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedWindow {
    pub seq: u32,
    pub index: IndexName,
    pub leaves: Vec<u64>,
    pub window_digest: Digest32,
}

/// One fixed-size read window: an ordered list of leaves (duplicates preserved) in one index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadWindowRequest {
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub fence: FenceToken,
    pub seq: u32,
    pub index: IndexName,
    pub leaves: Vec<u64>,
}

impl ReadWindowRequest {
    /// Digest recorded by the server before it answers; the same (seq, digest) is idempotent.
    pub fn window_digest(&self, collection: &CollectionId) -> Digest32 {
        window_digest(
            collection,
            &self.session_id,
            self.seq,
            &self.index,
            &self.leaves,
        )
    }
}

pub fn window_digest(
    collection: &CollectionId,
    session: &SessionId,
    seq: u32,
    index: &IndexName,
    leaves: &[u64],
) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::READ_WINDOW);
    w.uuid(collection.as_uuid())
        .uuid(session.as_uuid())
        .u32(seq)
        .str(index.as_str())
        .list(leaves.iter(), |w, l| {
            w.u64(*l);
        });
    w.digest_sha256()
}

/// Ordered transcript digest over all window digests of a session.
pub fn read_transcript_digest(window_digests: &[Digest32]) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::READ_TRANSCRIPT);
    w.list(window_digests.iter(), |w, d| {
        w.digest(d);
    });
    w.digest_sha256()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketWire {
    pub bucket_id: u64,
    pub write_revision: u64,
    #[serde(with = "crate::b64::serde_bytes")]
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontierHash {
    pub bucket_id: u64,
    pub hash: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadWindowResponse {
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub session_id: SessionId,
    pub seq: u32,
    pub index: IndexName,
    pub baseline_revision: u64,
    pub window_digest: Digest32,
    /// Every bucket on the union of the requested paths, ascending bucket id.
    pub buckets: Vec<BucketWire>,
    /// Hashes of children of union buckets that are not themselves in the union, ascending.
    pub frontier: Vec<FrontierHash>,
}

/// Upload a chunk of writeback buckets for a session (genesis needs many chunks).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageBucketsRequest {
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub fence: FenceToken,
    pub index: IndexName,
    pub chunk_seq: u32,
    pub buckets: Vec<BucketWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageBucketsResponse {
    pub chunk_seq: u32,
    pub staged_buckets: u64,
}

/// The binding an owner signs for a private commit (spec §13.3 (2)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCommitBinding {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub request_id: RequestId,
    pub session_id: SessionId,
    pub kind: SessionKind,
    pub lease_generation: u64,
    pub fence: FenceToken,
    pub old_access_revision: u64,
    pub old_root_set: Vec<RootEntry>,
    pub new_access_revision: u64,
    pub new_data_generation: u64,
    pub new_root_set: Vec<RootEntry>,
    pub read_transcript_digest: Digest32,
    /// SHA-256 over the canonical list of (index, bucket_id, sha256(ciphertext)) written.
    pub writeback_digest: Digest32,
    pub checkpoint_commitment: Digest32,
    /// Recovery sessions: digest of the signed session grant being completed.
    pub recovery_grant_digest: Option<Digest32>,
}

impl CanonicalEncode for PrivateCommitBinding {
    const DOMAIN: &'static str = domains::PRIVATE_COMMIT;

    fn encode_fields(&self, w: &mut CanonicalWriter) {
        w.str(self.tenant_id.as_str())
            .uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid())
            .str(self.request_id.as_str())
            .uuid(self.session_id.as_uuid());
        match &self.kind {
            SessionKind::Genesis => {
                w.u8(1);
            }
            SessionKind::Search => {
                w.u8(2);
            }
            SessionKind::Recovery {
                original_session_id,
            } => {
                w.u8(3).uuid(original_session_id.as_uuid());
            }
        }
        w.u64(self.lease_generation)
            .u64(self.fence.0)
            .u64(self.old_access_revision);
        encode_root_set(w, &self.old_root_set);
        w.u64(self.new_access_revision)
            .u64(self.new_data_generation);
        encode_root_set(w, &self.new_root_set);
        w.digest(&self.read_transcript_digest)
            .digest(&self.writeback_digest)
            .digest(&self.checkpoint_commitment)
            .opt(self.recovery_grant_digest.as_ref(), |w, d| {
                w.digest(d);
            });
    }
}

pub fn private_commit_signing_message(binding_digest: &Digest32) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domains::PRIVATE_COMMIT_SIGNATURE);
    w.digest(binding_digest);
    w.finish()
}

/// The request digest of a private commit (idempotency key, receipt `request_digest`
/// and `new_head.last_request_digest`). `PrivateCommitRequest` carries no `RequestMeta`;
/// the binding already covers tenant, collection, incarnation, request id, session,
/// lease, fence, transcript, roots and checkpoint, so its canonical digest is the
/// single normative definition (design §2.5, §12.5).
pub fn private_commit_request_digest(binding: &PrivateCommitBinding) -> Digest32 {
    binding.canonical_digest()
}

/// `writeback_digest` helper: entries must be sorted by (index, bucket_id).
pub fn writeback_digest(entries: &[(IndexName, u64, Digest32)]) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::PRIVATE_COMMIT);
    w.u8(0xB0).list(entries.iter(), |w, (i, b, d)| {
        w.str(i.as_str()).u64(*b).digest(d);
    });
    w.digest_sha256()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCommitRequest {
    pub binding: PrivateCommitBinding,
    /// Owner signature over `private_commit_signing_message(binding digest)`.
    pub signature: Signature,
    /// The new head, signed by the owner over `head_signing_message`.
    pub new_head: SignedStateHead,
    /// Writeback buckets not already staged (may be empty when everything was staged).
    pub buckets: Vec<IndexedBucket>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedBucket {
    pub index: IndexName,
    pub bucket: BucketWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbortSessionRequest {
    pub tenant_id: TenantId,
    pub fence: FenceToken,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub request_digest: Digest32,
    /// For private commits: the checkpoint the client promoted.
    #[serde(default)]
    pub checkpoint_commitment: Option<Digest32>,
}

pub type OperationResponse = OperationView;

// ---------------------------------------------------------------------------------------------
// Export / import (spec §19, §21)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateExportRequest {
    pub tenant_id: TenantId,
    /// Idempotency key: an exact retry is answered with the same export, another request under
    /// it is refused.
    pub request_id: RequestId,
    /// Data generation to pin; default = current head (after private sessions are drained).
    #[serde(default)]
    pub revision: Option<u64>,
    /// `false`: one response carries every item. `true`: the response carries the signed
    /// manifest and the first cursor; the items are fetched with [`ExportPageRequest`]s and
    /// the export ends with a [`FinishExportRequest`] (or when its lease runs out).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paged: bool,
}

impl CreateExportRequest {
    /// Digest that identifies the request under its `request_id` (exact retries).
    pub fn request_digest(&self, collection: &CollectionId) -> Digest32 {
        let mut w = CanonicalWriter::new(domains::REQUEST);
        w.str("qdrant-sec/v2/create-export")
            .str(self.tenant_id.as_str())
            .uuid(collection.as_uuid())
            .str(self.request_id.as_str())
            .opt(self.revision, |w, r| {
                w.u64(r);
            })
            .bool(self.paged);
        w.digest_sha256()
    }
}

/// Position in a paged export: the items after it, in export order. It only selects a part of
/// an export the caller may read; a client detects skipped or repeated items with the
/// manifest's `item_count` and `content_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExportCursor {
    /// Records with a logical id after `after` (`None`: from the first one).
    Records { after: Option<LogicalId> },
    /// Buckets of `index` with an id after `after` (`None`: from its first one), then those of
    /// the following indexes.
    Buckets {
        index: IndexName,
        after: Option<u64>,
    },
}

/// Next items of a paged export. The page is as large as the collection's
/// `max_response_bytes` allows, and fetching it renews the export's lease.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPageRequest {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub cursor: ExportCursor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPageResponse {
    pub export_id: ExportId,
    pub items: Vec<ExportItem>,
    /// `None`: this was the last page.
    pub next: Option<ExportCursor>,
}

/// How a paged export ended for the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportOutcome {
    Completed,
    Aborted,
}

/// End a paged export: its generation is unpinned and a private collection is unfrozen.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishExportRequest {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub outcome: ExportOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportManifest {
    pub export_id: ExportId,
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub profile: Profile,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
    pub data_generation: u64,
    pub access_revision: u64,
    pub root_set: Vec<RootEntry>,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub context_digest: Option<Digest32>,
    pub checkpoint_commitment: Option<Digest32>,
    pub item_count: u64,
    /// SHA-256 over the canonical concatenation of item digests in export order.
    pub content_digest: Digest32,
    pub created_at_unix_ms: u64,
}

impl CanonicalEncode for ExportManifest {
    const DOMAIN: &'static str = domains::EXPORT_MANIFEST;

    fn encode_fields(&self, w: &mut CanonicalWriter) {
        w.uuid(self.export_id.as_uuid())
            .str(self.tenant_id.as_str())
            .uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid())
            .u8(self.profile.tag())
            .digest(&self.manifest_digest)
            .digest(&self.policy_digest)
            .u64(self.data_generation)
            .u64(self.access_revision);
        encode_root_set(w, &self.root_set);
        w.str(self.key_id.as_str())
            .u64(self.key_epoch.0)
            .opt(self.context_digest.as_ref(), |w, d| {
                w.digest(d);
            })
            .opt(self.checkpoint_commitment.as_ref(), |w, d| {
                w.digest(d);
            })
            .u64(self.item_count)
            .digest(&self.content_digest)
            .u64(self.created_at_unix_ms);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedExportManifest {
    pub manifest: ExportManifest,
    pub signature: Signature,
}

/// One exported item: a record version or an ORAM bucket. Ciphertext only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
// Items are streamed one at a time; boxing would only add an allocation per item.
#[allow(clippy::large_enum_variant)]
pub enum ExportItem {
    Record(RecordView),
    Bucket(IndexedBucket),
}

/// Canonical digest of one export item (language-neutral; CRYPTO_PROFILES §export):
///
/// ```text
/// record = canonical(EXPORT_ITEM; u8 1, str logical_id, u64 version_revision,
///            list<(str path, public value)>, option<list<u32 f32-bits>> vector,
///            option<list<(str path, envelope)>> sealed, option<list<(str path, str)>> protected,
///            option<(digest context, bytes ciphertext)> ckks, option<envelope> client_payload,
///            option<(str key_id, u8 alg, bytes)> signature)
/// envelope = u32 version, str key_id, u64 key_epoch, u32 writer_epoch, bytes nonce, bytes ct
/// bucket = canonical(EXPORT_ITEM; u8 2, str index, u64 bucket_id, u64 write_revision,
///            bytes ciphertext)
/// versioned record (owner_version = Some(v)) = as record, but tag u8 3 and `u64 v` right
///            after version_revision
/// ```
pub fn export_item_digest(item: &ExportItem) -> Digest32 {
    fn env(w: &mut CanonicalWriter, e: &SealedEnvelopeWire) {
        w.u32(e.version)
            .str(e.key_id.as_str())
            .u64(e.key_epoch.0)
            .u32(e.writer_epoch)
            .bytes(&e.nonce)
            .bytes(&e.ciphertext);
    }
    let mut w = CanonicalWriter::new(domains::EXPORT_ITEM);
    match item {
        ExportItem::Record(r) => {
            w.u8(if r.owner_version.is_some() { 3 } else { 1 })
                .str(r.logical_id.as_str())
                .u64(r.version_revision);
            if let Some(v) = r.owner_version {
                w.u64(v);
            }
            w.list(r.public.iter(), |w, (k, v)| {
                w.str(k.as_str());
                encode_public_value(w, v);
            })
            .opt(r.vector.as_ref(), |w, v| {
                w.list(v.iter(), |w, x| {
                    w.u32(x.to_bits());
                });
            })
            .opt(r.sealed.as_ref(), |w, m| {
                w.list(m.iter(), |w, (k, e)| {
                    w.str(k.as_str());
                    env(w, e);
                });
            })
            .opt(r.protected.as_ref(), |w, m| {
                w.list(m.iter(), |w, (k, v)| {
                    w.str(k.as_str()).str(v);
                });
            })
            .opt(r.ckks.as_ref(), |w, c| {
                w.digest(&c.context_digest).bytes(&c.ciphertext);
            })
            .opt(r.client_payload.as_ref(), env)
            .opt(r.signature.as_ref(), |w, s| {
                w.str(s.key_id.as_str()).u8(s.alg.tag()).bytes(&s.bytes);
            });
        }
        ExportItem::Bucket(b) => {
            w.u8(2)
                .str(b.index.as_str())
                .u64(b.bucket.bucket_id)
                .u64(b.bucket.write_revision)
                .bytes(&b.bucket.ciphertext);
        }
    }
    w.digest_sha256()
}

/// `content_digest = SHA256(canonical(EXPORT_MANIFEST; str "export-content", list<digest>))`
/// over the [`export_item_digest`] of every item in export order.
pub fn export_content_digest(item_digests: &[Digest32]) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::EXPORT_MANIFEST);
    w.str("export-content").list(item_digests.iter(), |w, d| {
        w.digest(d);
    });
    w.digest_sha256()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportResponse {
    pub manifest: SignedExportManifest,
    /// Every item, in export order (empty for a paged export).
    pub items: Vec<ExportItem>,
    /// First cursor of a paged export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<ExportCursor>,
}

/// Import always creates a new incarnation (spec §19, §21.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub request_id: RequestId,
    /// New manifest (new collection_id or incarnation_id), owner-signed for client profiles.
    pub manifest: crate::manifest::SecurityManifest,
    pub owner_signature: Option<Signature>,
    /// Records re-bound/re-encrypted by the owner (or trusted migration worker) for the new
    /// identity.
    pub records: Vec<RecordWrite>,
    /// Source lineage for the migration certificate.
    pub source: Option<SignedExportManifest>,
}

/// Stable operation names for audit logs (no ids, paths or ciphertext hashes, spec §17).
pub fn audit_operation_name(op: Operation) -> &'static str {
    op.as_str()
}
