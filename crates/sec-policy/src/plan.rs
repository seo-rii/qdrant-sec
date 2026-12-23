//! [`ExecutionPlan`]: the only input the execution layer acts on. Every payload is already
//! validated and normalized; the executor never re-reads a wire DTO (spec §10).

use std::fmt;

use sec_protocol::Digest32;
use sec_protocol::head::SignedStateHead;
use sec_protocol::ids::{
    CollectionId, FenceToken, FieldPath, IncarnationId, IndexName, KeyId, LogicalId, RequestId,
    SessionId, TenantId,
};
use sec_protocol::manifest::{
    SearchBudget, SecurityManifest, Signature, SignedManifest, SigningKeyRef,
};
use sec_protocol::profile::{Consistency, Operation};
use sec_protocol::request::RequestMeta;
use sec_protocol::wire::{
    BucketWire, CkksCiphertextWire, IndexedBucket, PrivateCommitBinding, PublicFields,
    PublicFilter, SealedEnvelopeWire, SessionKind, SignedExportManifest,
};
use zeroize::Zeroizing;

/// A validated, normalized execution plan.
#[derive(Debug)]
// Plans are produced once and consumed by the executor; boxing would only add allocations.
#[allow(clippy::large_enum_variant)]
pub enum ExecutionPlan {
    CreateCollection(CreateCollectionPlan),
    GetManifest {
        collection_id: CollectionId,
    },
    DeleteCollection {
        collection_id: CollectionId,
        request_id: RequestId,
    },
    /// managed_payload write: the gateway seals `protected` with managed AEAD before the first
    /// durable serialization (spec §18) and projects `public_vector` + `public` to Qdrant.
    WriteManaged(WritePlan<ManagedRecordPlan>),
    /// trusted_ckks write: plaintext is encrypted by the trusted worker; client ciphertexts are
    /// stored as received (signature already verified).
    WriteTrustedCkks(WritePlan<TrustedCkksRecordPlan>),
    /// client_ckks_storage write: signed opaque ciphertexts.
    WriteClientCkks(WritePlan<ClientCkksRecordPlan>),
    DeleteRecords(DeletePlan),
    GetRecords {
        collection_id: CollectionId,
        /// Unique, non-empty, at most `max_batch_records`.
        ids: Vec<LogicalId>,
        /// Data generation to read at; `None` = current head.
        revision: Option<u64>,
        /// Return plaintext of protected fields (managed_payload; capability and
        /// `managed_decrypt` permission already checked).
        decrypt: bool,
    },
    /// managed_payload search on the Qdrant projection (eventual consistency).
    SearchManaged(SearchManagedPlan),
    /// trusted_ckks full scan (authoritative).
    SearchTrustedCkks(SearchTrustedCkksPlan),
    /// Several trusted_ckks searches in one scan: non-empty, distinct request ids, one
    /// `revision` and one context.
    SearchTrustedCkksBatch(Vec<SearchTrustedCkksPlan>),
    PrivateOpen(PrivateOpenPlan),
    PrivateRead(PrivateReadPlan),
    PrivateStage(PrivateStagePlan),
    PrivateCommit(PrivateCommitPlan),
    PrivateAbort {
        collection_id: CollectionId,
        session_id: SessionId,
        fence: FenceToken,
    },
    /// Owner-authorized abandon of every unresolved private group (no commit).
    PrivateAbandon(PrivateAbandonPlan),
    GetOperation {
        /// Always the principal's tenant.
        tenant_id: TenantId,
        collection_id: Option<CollectionId>,
        request_id: RequestId,
    },
    Ack {
        tenant_id: TenantId,
        collection_id: CollectionId,
        request_id: RequestId,
        request_digest: Digest32,
        /// Required for private profiles, absent otherwise.
        checkpoint_commitment: Option<Digest32>,
    },
    CreateExport {
        collection_id: CollectionId,
        request_id: RequestId,
        /// Identifies the request under `request_id` (exact retries).
        request_digest: Digest32,
        revision: Option<u64>,
        /// Answer with the manifest and a cursor instead of every item.
        paged: bool,
        content: ExportContent,
    },
    Import(ImportPlan),
    /// Managed key rotation: commit a new service-signed manifest at the newest configured key
    /// epoch, then re-encrypt every protected field under it (a data-key change, spec §17; not
    /// a wrapping-key rewrap).
    RotateWrappingKey {
        collection_id: CollectionId,
        request_id: RequestId,
    },
}

impl ExecutionPlan {
    /// Operation for audit logs (spec §17: no ids, paths or ciphertext hashes).
    pub fn operation(&self) -> Operation {
        match self {
            ExecutionPlan::CreateCollection(_) => Operation::CreateCollection,
            ExecutionPlan::GetManifest { .. } => Operation::GetManifest,
            ExecutionPlan::DeleteCollection { .. } => Operation::DeleteCollection,
            ExecutionPlan::WriteManaged(_)
            | ExecutionPlan::WriteTrustedCkks(_)
            | ExecutionPlan::WriteClientCkks(_) => Operation::WriteRecords,
            ExecutionPlan::DeleteRecords(_) => Operation::DeleteRecords,
            ExecutionPlan::GetRecords { decrypt: true, .. } => Operation::ManagedDecrypt,
            ExecutionPlan::GetRecords { .. } => Operation::GetRecords,
            ExecutionPlan::SearchTrustedCkksBatch(_) => Operation::SearchBatch,
            ExecutionPlan::SearchManaged(_) | ExecutionPlan::SearchTrustedCkks(_) => {
                Operation::Search
            }
            ExecutionPlan::PrivateOpen(p) => match p.kind {
                SessionKind::Genesis => Operation::PrivateBulkLoad,
                SessionKind::Search => Operation::PrivateOpenSession,
                SessionKind::Recovery { .. } => Operation::PrivateRecover,
            },
            ExecutionPlan::PrivateRead(_) => Operation::PrivateRead,
            ExecutionPlan::PrivateStage(_) | ExecutionPlan::PrivateCommit(_) => {
                Operation::PrivateCommit
            }
            ExecutionPlan::PrivateAbort { .. } | ExecutionPlan::PrivateAbandon(_) => {
                Operation::PrivateAbort
            }
            ExecutionPlan::GetOperation { .. } => Operation::GetOperation,
            ExecutionPlan::Ack { .. } => Operation::AckOperation,
            ExecutionPlan::CreateExport { .. } => Operation::CreateExport,
            ExecutionPlan::Import(_) => Operation::Import,
            ExecutionPlan::RotateWrappingKey { .. } => Operation::RotateKey,
        }
    }
}

/// How the new manifest gets its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestToStore {
    /// Client-keyed profile: owner signature verified against the manifest's owner keys.
    OwnerSigned(SignedManifest),
    /// Managed profile: `authority = Service { cfg.service_authority }` checked; the executor
    /// signs it with the service key before storing.
    ServiceToSign(SecurityManifest),
}

impl ManifestToStore {
    pub fn manifest(&self) -> &SecurityManifest {
        match self {
            ManifestToStore::OwnerSigned(s) => &s.manifest,
            ManifestToStore::ServiceToSign(m) => m,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateCollectionPlan {
    pub request_id: RequestId,
    pub manifest: ManifestToStore,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
}

/// Common header of record writes.
#[derive(Debug)]
pub struct WritePlan<R> {
    /// Validated request binding (tenant, collection, policy digest, expiry, CAS).
    pub meta: RequestMeta,
    /// `request_digest(WriteRecords, meta, body_digest)`; the idempotency key value.
    pub request_digest: Digest32,
    pub incarnation_id: IncarnationId,
    /// Unique logical ids, `1..=max_batch_records` records.
    pub records: Vec<R>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeletePlan {
    pub meta: RequestMeta,
    pub request_digest: Digest32,
    pub incarnation_id: IncarnationId,
    /// Unique, `1..=max_batch_records`.
    pub ids: Vec<LogicalId>,
}

/// One managed_payload record. `Debug` never prints protected plaintext.
pub struct ManagedRecordPlan {
    pub logical_id: LogicalId,
    /// Dimension-checked, finite; L2-normalized when the collection metric is cosine.
    pub public_vector: Vec<f32>,
    /// Plaintext of protected fields, sorted by path; to be sealed before first durable write.
    pub protected: Vec<(FieldPath, Zeroizing<String>)>,
    /// Allowlisted public fields with kinds checked (integers widened for float fields).
    pub public: PublicFields,
}

impl fmt::Debug for ManagedRecordPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedRecordPlan")
            .field("logical_id", &self.logical_id)
            .field("dimension", &self.public_vector.len())
            .field(
                "protected_paths",
                &self.protected.iter().map(|(p, _)| p).collect::<Vec<_>>(),
            )
            .field("public", &self.public)
            .finish()
    }
}

/// How a trusted_ckks record enters the collection.
pub enum CkksIngest {
    /// Trusted plaintext ingest (manifest `trusted_plaintext_ingest = true`): dimension-checked,
    /// finite, L2-normalized for cosine (zero vectors rejected); encrypted by the worker.
    Plaintext(Vec<f64>),
    /// Client ciphertext: context digest equals the manifest, size within
    /// `max_ciphertext_bytes`, owner signature over `record_signing_message` verified.
    /// The server cannot verify the dimension or normalization of a ciphertext.
    Ciphertext {
        bytes: Vec<u8>,
        context_digest: Digest32,
        signature: Signature,
    },
}

impl fmt::Debug for CkksIngest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CkksIngest::Plaintext(v) => write!(f, "Plaintext(<{} redacted values>)", v.len()),
            CkksIngest::Ciphertext {
                bytes, signature, ..
            } => f
                .debug_struct("Ciphertext")
                .field("len", &bytes.len())
                .field("signer", &signature.key_id)
                .finish(),
        }
    }
}

#[derive(Debug)]
pub struct TrustedCkksRecordPlan {
    pub logical_id: LogicalId,
    pub ingest: CkksIngest,
    pub public: PublicFields,
}

/// One client_ckks_storage record (opaque; signature verified).
#[derive(Debug, Clone, PartialEq)]
pub struct ClientCkksRecordPlan {
    pub logical_id: LogicalId,
    pub ciphertext: CkksCiphertextWire,
    /// Client AEAD envelope: version 2, 12-byte nonce, tag-sized minimum, `writer_epoch = 0`,
    /// manifest key id/epoch. Only present when `payload_protection = client_aead`.
    pub client_payload: Option<SealedEnvelopeWire>,
    pub public: PublicFields,
    pub signature: Signature,
    /// Owner record version bound by `signature` (required). The executor refuses a version
    /// that is not above the stored record's.
    pub owner_version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SearchManagedPlan {
    pub collection_id: CollectionId,
    pub request_id: RequestId,
    /// Dimension-checked, finite; normalized for cosine.
    pub vector: Vec<f32>,
    /// Every path allowlisted, kinds checked, no float equality, no overlap with protected
    /// paths.
    pub filter: Option<PublicFilter>,
    /// `1..=max_top_k`.
    pub limit: u32,
    pub with_public: bool,
    /// Always `Eventual` (Qdrant projection, spec §16).
    pub consistency: Consistency,
}

pub enum CkksQueryPlan {
    /// Trusted plaintext query, normalized for cosine; requires `trusted_plaintext_ingest`.
    Plain(Vec<f64>),
    /// Client ciphertext; owner signature over `ckks_query_signing_message` (request id,
    /// context, ciphertext digest, revision, limit) verified. Normalization of the encrypted
    /// vector cannot be verified by the server (spec §12.2).
    Cipher {
        ciphertext: Vec<u8>,
        ciphertext_digest: Digest32,
        signer: KeyId,
        /// End of the owner authorization; the executor rejects a reuse of the request id
        /// with this ciphertext until then (`REPLAY_CONFLICT`).
        expires_at_unix_ms: u64,
    },
}

impl fmt::Debug for CkksQueryPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CkksQueryPlan::Plain(v) => write!(f, "Plain(<{} redacted values>)", v.len()),
            CkksQueryPlan::Cipher {
                ciphertext, signer, ..
            } => f
                .debug_struct("Cipher")
                .field("len", &ciphertext.len())
                .field("signer", signer)
                .finish(),
        }
    }
}

#[derive(Debug)]
pub struct SearchTrustedCkksPlan {
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub request_id: RequestId,
    /// Manifest context digest; a configured worker serves it.
    pub context_digest: Digest32,
    pub query: CkksQueryPlan,
    pub filter: Option<PublicFilter>,
    pub limit: u32,
    pub with_public: bool,
    /// Data generation to pin (`None` = head at scan start).
    pub revision: Option<u64>,
    /// Always `Authoritative`.
    pub consistency: Consistency,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateOpenPlan {
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub request_id: RequestId,
    pub kind: SessionKind,
    pub ttl_ms: u64,
    /// Head access revision the owner signed (equals the head at validation time; the store
    /// re-checks it under its lock).
    pub baseline_revision: u64,
    /// `cfg.now_ms + ttl_ms`.
    pub expires_at_unix_ms: u64,
    /// Manifest owner key that must sign this session's commit.
    pub owner_key: SigningKeyRef,
    /// Fixed transcript shape the executor records windows against.
    pub budget: SearchBudget,
    /// Owner authorization replay key and the instant until which the store keeps it
    /// (`expires_at_unix_ms + max_clock_skew_ms`).
    pub owner_request: OwnerRequestStamp,
}

/// A consumed owner-signed request (private open or abandon): the digest of the signed message
/// and the end of its acceptance window. The store refuses a second use until then; afterwards
/// the policy refuses the expired signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRequestStamp {
    pub digest: Digest32,
    pub valid_until_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateReadPlan {
    pub collection_id: CollectionId,
    pub session_id: SessionId,
    pub fence: FenceToken,
    pub seq: u32,
    /// `hnsw` for `seq < upper_rounds + base_rounds`, `result` afterwards.
    pub index: IndexName,
    /// Exactly the budgeted count for this seq, each in `[0, 2^tree_height)`, order and
    /// duplicates preserved.
    pub leaves: Vec<u64>,
    /// The collection is `recovery_required`: the executor must only serve a recovery session.
    pub require_recovery_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateStagePlan {
    pub collection_id: CollectionId,
    pub session_id: SessionId,
    pub fence: FenceToken,
    pub index: IndexName,
    pub chunk_seq: u32,
    /// Strictly ascending bucket ids within the tree; exact ciphertext size.
    pub buckets: Vec<BucketWire>,
    pub require_recovery_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateCommitPlan {
    pub collection_id: CollectionId,
    pub session_id: SessionId,
    /// `binding.canonical_digest()`; also the idempotency key value and the new head's
    /// `last_request_digest`.
    pub request_digest: Digest32,
    /// Owner-signed binding (signature verified; structural rules checked).
    pub binding: PrivateCommitBinding,
    pub binding_signature: Signature,
    /// Owner-signed new head, consistent with the binding.
    pub new_head: SignedStateHead,
    /// Inline writeback buckets: index `hnsw`/`result`, in range, exact size,
    /// `write_revision = new_access_revision`, unique.
    pub buckets: Vec<IndexedBucket>,
    /// `binding.kind` is `Recovery`.
    pub recovery: bool,
}

/// What an export contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportContent {
    /// Record versions (ciphertext only) — non-private profiles.
    Records,
    /// ORAM buckets and roots only — private profiles. Never per-record views, so ids_hidden
    /// logical ids stay inside result-ORAM blocks.
    OramBuckets,
}

/// Records carried by an import, validated against the *new* manifest.
#[derive(Debug)]
pub enum ImportRecords {
    Managed(Vec<ManagedRecordPlan>),
    TrustedCkks(Vec<TrustedCkksRecordPlan>),
    ClientCkks(Vec<ClientCkksRecordPlan>),
    /// Private profiles: data arrives through a genesis session, never as records.
    None,
}

#[derive(Debug)]
pub struct ImportPlan {
    pub request_id: RequestId,
    pub manifest: ManifestToStore,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
    pub records: ImportRecords,
    /// Source lineage (signature verified against the service's own or trusted export
    /// authorities; tenant and profile match; incarnation differs).
    pub source: Option<SignedExportManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateAbandonPlan {
    pub collection_id: CollectionId,
    pub request_id: RequestId,
    /// Head access revision the owner signed.
    pub baseline_revision: u64,
    pub owner_request: OwnerRequestStamp,
}
