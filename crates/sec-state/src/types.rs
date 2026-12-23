//! Inputs and outputs of [`crate::StateStore`].
//!
//! Every type here carries only ciphertext, digests, public fields and counters. Private keys,
//! position maps, stashes and checkpoint bodies never reach the state store (spec §14.1).

use std::collections::BTreeMap;

use sec_protocol::head::{RootEntry, SignedStateHead, StateHead};
use sec_protocol::ids::{
    CollectionId, ExportId, FenceToken, FieldPath, IncarnationId, IndexName, KeyId, LogicalId,
    RequestId, SessionId, TenantId,
};
use sec_protocol::manifest::{Signature, SignedManifest};
use sec_protocol::profile::Operation;
use sec_protocol::request::{OperationStatus, OperationView, Receipt, SignedReceipt};
use sec_protocol::wire::{
    BucketWire, CkksCiphertextWire, CollectionStatus, IndexedBucket, PrivateCommitBinding,
    PublicFields, RecordedWindow, SealedEnvelopeWire, SessionKind,
};
use sec_protocol::{Digest32, ErrorCode, SecError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Result alias used by every store method. Errors carry stable public codes and generic
/// messages only.
pub type StoreResult<T> = Result<T, SecError>;

/// Signs receipts and service-authority heads. The store never owns signing keys; the service
/// passes its authority signer into each committing call.
///
/// Implementations must be deterministic for the same input (Ed25519 is): a transaction that
/// is retried after a serialization failure signs the same receipt again and must get the same
/// bytes. Signing is the only cryptographic operation a store performs inside a transaction;
/// payload encryption always happens before the store is called (spec §14.2).
pub trait ReceiptSigner: Send + Sync {
    fn sign_receipt(&self, receipt: Receipt) -> StoreResult<SignedReceipt>;
    fn sign_head(&self, head: &StateHead) -> StoreResult<Signature>;
}

/// Tunables shared by both implementations.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Total managed-AEAD nonces per `(key_id, key_epoch)` across all writers (spec §17).
    pub nonce_limit_per_key: u64,
    /// Largest single `reserve_nonces` request.
    pub max_nonce_reservation: u64,
    pub max_session_ttl_ms: u64,
    pub max_lease_ttl_ms: u64,
    pub max_scan_limit: u32,
    /// Bounded retries of SERIALIZABLE transactions (PostgreSQL only).
    pub max_tx_retries: u32,
    /// Most rows (session groups for sessions) of each history kind one `gc_history`
    /// transaction deletes (PostgreSQL only): a pass runs page by page and releases the
    /// collection's head lock between pages.
    pub history_gc_page: u32,
    /// Most new versions (record versions, bucket versions) one version-GC transaction
    /// examines (PostgreSQL only). The horizon is fixed in a short transaction under the
    /// collection lock; the deletes then run page by page without it.
    pub version_gc_page: u32,
    /// Bound on how far a caller's clock may run ahead of the database clock in expiry
    /// decisions (PostgreSQL only; `None`: the caller's `now_ms` is used as is). Session,
    /// read lease, export freeze and outbox claim expiry, and the GC horizons, use
    /// `min(now_ms, database clock + bound)`: an instance whose clock is fast (or was stepped
    /// forward) cannot expire state that the others still consider live by more than the
    /// bound. The service sets it to `policy.max_clock_skew_ms`.
    pub max_clock_ahead_ms: Option<u64>,
    /// Per-tenant bounds on what one tenant may keep in the store (spec §18).
    pub quotas: TenantQuotas,
}

/// Per-tenant storage quotas (`None`: unlimited). Exceeding one is `BudgetExceeded`; requests
/// that finish or clean up existing work (exact retries, private commits and recoveries,
/// aborts, abandons, deletes of collections) are never refused by them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TenantQuotas {
    /// Collections whose rows are not purged yet, deleted ones included (their data stays
    /// until the retention period ends).
    pub max_collections: Option<u64>,
    /// Rows of the operations history over all collections of the tenant. Checked before a new
    /// record write or delete and before a new genesis or search session, outside the write's
    /// transaction: concurrent requests may exceed it by their number.
    pub max_retained_operations: Option<u64>,
    /// Exports being produced (live export lease) at the same time.
    pub max_concurrent_exports: Option<u64>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig {
            nonce_limit_per_key: sec_crypto::nonce::DEFAULT_MANAGED_KEY_LIMIT,
            max_nonce_reservation: 1 << 24,
            max_session_ttl_ms: 24 * 3600 * 1000,
            max_lease_ttl_ms: 24 * 3600 * 1000,
            max_scan_limit: 10_000,
            max_tx_retries: 16,
            history_gc_page: 1_000,
            version_gc_page: 1_000,
            max_clock_ahead_ms: None,
            quotas: TenantQuotas::default(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Collections
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CreateCollectionInput {
    /// Already verified by the caller against the authority it trusts. The store re-checks the
    /// structure, the self-declared signature and the genesis head.
    pub manifest: SignedManifest,
    pub genesis_head: SignedStateHead,
    /// Request that created the collection when it is an import (resumable only by the same
    /// request id); `None` for a plain create.
    pub origin_request_id: Option<RequestId>,
    pub now_ms: u64,
}

/// Collection metadata beyond the public [`sec_protocol::wire::CollectionView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionMeta {
    pub created_at_ms: u64,
    pub lease_generation: u64,
    pub fence: u64,
    pub frozen_by_export: Option<ExportId>,
    pub active_projection_generation: Option<u64>,
    /// Scans below this data generation are refused (versions may have been collected).
    pub record_gc_floor: u64,
    /// Bucket reads below this access revision are refused.
    pub bucket_gc_floor: u64,
    /// Access revision of the latest acknowledged private commit.
    pub acked_access_revision: u64,
    /// Import request that created the collection (`None` for a plain create).
    pub origin_request_id: Option<RequestId>,
    /// When the collection was deleted (`None` while it is not).
    pub deleted_at_ms: Option<u64>,
    /// Request that deleted it: an exact retry of that request is answered again.
    pub delete_request_id: Option<RequestId>,
    /// When the deleted collection's rows were purged (only the tombstone is left).
    pub purged_at_ms: Option<u64>,
}

/// Result of [`crate::StateStore::delete_collection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteOutcome {
    /// Always `deleted`.
    pub status: CollectionStatus,
    /// The request was an exact retry of the delete that already happened.
    pub replayed: bool,
    /// Projection generations still to be removed from Qdrant (`dropping`): the caller drops
    /// them and marks them dropped; the GC pass retries whatever it could not.
    pub pending_generations: Vec<u64>,
}

/// Result of one [`crate::StateStore::purge_deleted_collection`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Rows deleted by this call.
    pub rows: u64,
    /// Every row except the tombstone is gone (`purged_at_ms` is set).
    pub purged: bool,
}

/// What the state store knows about a Qdrant projection collection, looked up by collection id
/// alone (the projection reconciler, which starts from Qdrant collection names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationOwner {
    pub tenant_id: TenantId,
    /// The collection is deleted (possibly purged).
    pub deleted: bool,
    /// Current active generation.
    pub active: Option<u64>,
    /// The state row of the generation, `None` if there is none (never registered here, or
    /// collected after it was dropped).
    pub generation: Option<ProjectionGeneration>,
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

/// Stored content of one record version. Protected values are ciphertext only; `public` and
/// `vector` are exactly what the profile allows in the clear (spec §18).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct RecordContent {
    #[serde(default)]
    pub public: PublicFields,
    /// Public vector (managed_payload projection). Never a protected vector.
    #[serde(default)]
    pub vector: Option<Vec<f32>>,
    /// Managed AEAD envelopes of protected fields.
    #[serde(default)]
    pub sealed: BTreeMap<FieldPath, SealedEnvelopeWire>,
    #[serde(default)]
    pub ckks: Option<CkksCiphertextWire>,
    #[serde(default)]
    pub client_payload: Option<SealedEnvelopeWire>,
    #[serde(default)]
    pub signature: Option<Signature>,
    /// Owner record version bound by `signature` (client_ckks_storage).
    #[serde(default)]
    pub owner_version: Option<u64>,
}

/// Mutations travel in batches of mostly `Put`s; boxing the content would only add an
/// allocation per record.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum RecordMutation {
    Put {
        logical_id: LogicalId,
        content: RecordContent,
    },
    Delete {
        logical_id: LogicalId,
    },
}

impl RecordMutation {
    pub fn logical_id(&self) -> &LogicalId {
        match self {
            RecordMutation::Put { logical_id, .. } | RecordMutation::Delete { logical_id } => {
                logical_id
            }
        }
    }
}

/// One idempotent record write or delete (spec §11, §14.2). All payload encryption already
/// happened; the store only persists.
#[derive(Debug, Clone)]
pub struct WriteOp {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub request_id: RequestId,
    pub request_digest: Digest32,
    /// `WriteRecords` or `DeleteRecords`.
    pub operation: Operation,
    /// CAS on the head's `access_revision`.
    pub expected_revision: Option<u64>,
    /// Digest of the manifest the batch was planned and sealed against. A new execution is
    /// refused with `StaleRevision` when the head has since moved to another manifest (a managed
    /// key rotation), so no record is committed under a superseded key epoch. `None` skips the
    /// check.
    pub manifest_digest: Option<Digest32>,
    /// New executions are refused after this instant; exact retries still get the receipt.
    pub expires_at_ms: u64,
    /// Request nonce of the client request, consumed in the same transaction as the write
    /// (spec §11): a nonce another request used is `ReplayConflict`. `None` for writes the
    /// service derives itself (import batches, key rotation).
    pub nonce: Option<SingleUseKey>,
    pub mutations: Vec<RecordMutation>,
    pub now_ms: u64,
}

/// What a single-use key identifies. Keys of different kinds never collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUseKind {
    /// `RequestMeta::request_nonce` of a record write or delete.
    RequestNonce,
    /// Request id of an owner-signed CKKS query.
    CkksQuery,
}

impl SingleUseKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SingleUseKind::RequestNonce => "request_nonce",
            SingleUseKind::CkksQuery => "ckks_query",
        }
    }
}

/// A key accepted once per collection until `valid_until_ms`, durably (every instance and
/// every restart sees it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleUseKey {
    pub key: Vec<u8>,
    /// What the key was used for (request digest, ciphertext digest).
    pub digest: Digest32,
    /// End of the authorization's acceptance window, clock skew included.
    pub valid_until_ms: u64,
}

/// Input of [`crate::StateStore::reserve_queries`].
#[derive(Debug, Clone)]
pub struct ReserveQueriesInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    /// Request ids of the owner-signed queries among them (single use).
    pub signed: Vec<SingleUseKey>,
    /// Number of CKKS queries about to be scored (signed or not).
    pub queries: u32,
    pub budget: Option<QueryBudget>,
    pub now_ms: u64,
}

/// Bound on scored CKKS queries per collection and fixed time window (spec §12.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryBudget {
    pub max_queries: u64,
    pub window_ms: u64,
}

/// A record version visible at some data generation.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredRecord {
    pub logical_id: LogicalId,
    /// Data generation at which this version was written.
    pub version_generation: u64,
    pub content: RecordContent,
}

/// Keyset cursor bound to one data generation (design §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCursor {
    pub data_generation: u64,
    pub after: LogicalId,
}

impl ScanCursor {
    /// Opaque token for clients: base64url(canonical(u64 generation, str after)).
    pub fn to_token(&self) -> String {
        let mut w = sec_protocol::canonical::CanonicalWriter::nested();
        w.u64(self.data_generation).str(self.after.as_str());
        sec_protocol::b64::encode(&w.finish())
    }

    pub fn from_token(token: &str) -> StoreResult<ScanCursor> {
        let bad = || SecError::invalid("invalid scan cursor");
        let bytes = sec_protocol::b64::decode(token).map_err(|_| bad())?;
        let mut r = sec_protocol::canonical::CanonicalReader::nested(&bytes);
        let data_generation = r.u64().map_err(|_| bad())?;
        let after = r.str(256).map_err(|_| bad())?.to_owned();
        r.finish().map_err(|_| bad())?;
        Ok(ScanCursor {
            data_generation,
            after: LogicalId::new(after).map_err(|_| bad())?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanPage {
    pub data_generation: u64,
    pub records: Vec<StoredRecord>,
    /// `None` when the scan is complete.
    pub next: Option<ScanCursor>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordLookup {
    pub data_generation: u64,
    pub found: Vec<StoredRecord>,
    /// Requested ids that do not exist (or are tombstoned) at this generation.
    pub missing: Vec<LogicalId>,
}

// ---------------------------------------------------------------------------------------------
// Read leases and GC
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LeasePurpose {
    /// Authoritative scan (trusted CKKS full scan, record reads).
    Scan,
    /// Export of a pinned revision.
    Export { export_id: ExportId },
    /// Queries against one projection generation.
    Projection { generation: u64 },
}

#[derive(Debug, Clone)]
pub struct AcquireLeaseInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub purpose: LeasePurpose,
    /// Default: the current head's data generation.
    pub data_generation: Option<u64>,
    pub ttl_ms: u64,
    pub now_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadLease {
    pub lease_id: Uuid,
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub purpose: LeasePurpose,
    pub data_generation: u64,
    pub access_revision: u64,
    pub expires_at_ms: u64,
    pub released: bool,
}

impl ReadLease {
    pub fn is_live(&self, now_ms: u64) -> bool {
        !self.released && now_ms < self.expires_at_ms
    }
}

/// How long finished bookkeeping is kept before [`crate::StateStore::gc_history`] deletes it
/// (the retention contract, RECOVERY.md §11.2). `history_ms` must exceed the longest request
/// lifetime (`max_request_ttl + 2 * max_clock_skew`): until a request can no longer be
/// executed, an exact retry must still find its operation and receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// Operations (receipts) other than committed private ones, finished private sessions
    /// with their read windows, finished exports and dropped projection generations, counted
    /// from creation (operations, exports, generations) or session expiry; consumed owner
    /// replay keys and single-use keys, counted from the end of their acceptance window.
    pub history_ms: u64,
}

/// Rows deleted by one [`crate::StateStore::gc_history`] pass over a collection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoryGcReport {
    /// Expired read leases (released leases are deleted on release).
    pub leases: u64,
    /// Finished private sessions (read windows and staged data go with them).
    pub sessions: u64,
    pub operations: u64,
    /// Owner open/abandon replay keys past their acceptance window.
    pub owner_requests: u64,
    /// Single-use keys (request nonces, signed CKKS queries) past their acceptance window.
    pub single_use_keys: u64,
    pub exports: u64,
    pub projection_generations: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcReport {
    pub deleted: u64,
    /// New floor: reads below it are refused from now on.
    pub floor: u64,
    /// Delete transactions the pass ran (PostgreSQL: one per page of new versions, none when
    /// nothing was written since the last completed pass; the in-memory store reports 0).
    pub batches: u64,
}

// ---------------------------------------------------------------------------------------------
// Nonces
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceUsage {
    pub used: u64,
    pub limit: u64,
    pub max_writer_epoch: u32,
}

// ---------------------------------------------------------------------------------------------
// Private sessions
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Open,
    Committed,
    Aborted,
    /// Expired (or fenced) without a commit. With recorded windows it is unresolved until a
    /// recovery session commits.
    Expired,
    /// An expired session whose operation was completed by a recovery session.
    Recovered,
}

impl SessionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionStatus::Open => "open",
            SessionStatus::Committed => "committed",
            SessionStatus::Aborted => "aborted",
            SessionStatus::Expired => "expired",
            SessionStatus::Recovered => "recovered",
        }
    }

    pub fn parse(s: &str) -> Option<SessionStatus> {
        [
            SessionStatus::Open,
            SessionStatus::Committed,
            SessionStatus::Aborted,
            SessionStatus::Expired,
            SessionStatus::Recovered,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

#[derive(Debug, Clone)]
pub struct OpenSessionInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub kind: SessionKind,
    /// Owner key that must sign this session's commit.
    pub owner_key_id: KeyId,
    pub ttl_ms: u64,
    pub now_ms: u64,
    /// Request that opens the session (the service always sets it). When set, the session's
    /// commit must carry the same request id, a recovery open must repeat the original
    /// session's request id, and an open with the request id of the live session is idempotent
    /// (same grant).
    pub request_id: Option<RequestId>,
    /// Access revision the owner signed as the session baseline; must equal the head.
    pub expected_baseline: Option<u64>,
    /// Replay key of the owner-signed open (the service always sets it). A key is consumed by
    /// the open it authorized: reused, it is only accepted as the idempotent re-open of that
    /// same, still open session (`REPLAY_CONFLICT` otherwise), and from `valid_until_ms` on it is
    /// refused outright.
    pub owner_request: Option<OwnerRequest>,
}

/// Replay key of an owner-signed request (private open or abandon): the digest of the signed
/// message and the end of its acceptance window. The store keeps it until then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRequest {
    pub digest: Digest32,
    pub valid_until_ms: u64,
}

/// Durable session record (server view; no client secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: SessionId,
    pub kind: SessionKind,
    pub owner_key_id: KeyId,
    pub lease_generation: u64,
    pub fence: FenceToken,
    pub baseline_data_generation: u64,
    pub baseline_access_revision: u64,
    pub baseline_roots: Vec<RootEntry>,
    /// Start of the current lease: the open, then every lease renewal (a read window or stage
    /// chunk renews it by progress, `logic::progress_lease`). `expires_at_ms - opened_at_ms`
    /// is the session's lease length.
    pub opened_at_ms: u64,
    pub expires_at_ms: u64,
    /// Lease end signed into the session's grant: `expires_at_ms` at open. Lease renewal
    /// leaves it unchanged, so an idempotent re-open re-signs the identical grant (the grant
    /// digest is recorded once and bound by a recovery commit).
    pub grant_expires_at_ms: u64,
    pub status: SessionStatus,
    /// Windows recorded under this session, ascending seq (recovery replays included).
    pub windows: Vec<StoredWindow>,
    pub prepared_request_id: Option<RequestId>,
    pub prepared_request_digest: Option<Digest32>,
    /// Request that opened the session (`None` for sessions opened without one).
    pub request_id: Option<RequestId>,
    /// Digest of the signed grant the service returned (recovery sessions bind it in their
    /// commit, `PrivateCommitBinding::recovery_grant_digest`).
    pub grant_digest: Option<Digest32>,
}

impl SessionRecord {
    /// Windows that count against the transcript budget (replays of an original session's
    /// windows by a recovery session do not).
    pub fn new_window_count(&self) -> usize {
        self.windows.iter().filter(|w| !w.replay).count()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWindow {
    pub window: RecordedWindow,
    /// True when a recovery session re-recorded a window of the original session.
    pub replay: bool,
    pub recorded_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct RecordWindowInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub session_id: SessionId,
    pub fence: FenceToken,
    pub seq: u32,
    pub index: IndexName,
    pub leaves: Vec<u64>,
    pub now_ms: u64,
}

/// Durable record of one read window, written before the server answers (spec §14.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRecord {
    pub window: RecordedWindow,
    pub incarnation_id: IncarnationId,
    pub baseline_revision: u64,
    /// True for an idempotent retry or a recovery replay (no new transcript budget used).
    pub repeated: bool,
}

/// One stored bucket version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBucket {
    pub bucket_id: u64,
    pub write_revision: u64,
    pub ciphertext: Vec<u8>,
    pub node_hash: Digest32,
}

impl StoredBucket {
    pub fn to_wire(&self) -> BucketWire {
        BucketWire {
            bucket_id: self.bucket_id,
            write_revision: self.write_revision,
            ciphertext: self.ciphertext.clone(),
        }
    }
}

impl sec_crypto::merkle::MerkleBucket for StoredBucket {
    fn bucket_id(&self) -> u64 {
        self.bucket_id
    }
    fn write_revision(&self) -> u64 {
        self.write_revision
    }
    fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

#[derive(Debug, Clone)]
pub struct StageInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub session_id: SessionId,
    pub fence: FenceToken,
    pub index: IndexName,
    pub chunk_seq: u32,
    pub buckets: Vec<BucketWire>,
    pub now_ms: u64,
}

/// Registers the exact commit a session will submit, before its buckets are uploaded. The
/// operation becomes `prepared` (spec §15); a recovery session later sees its digest.
#[derive(Debug, Clone)]
pub struct PrepareCommitInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub session_id: SessionId,
    pub fence: FenceToken,
    pub request_digest: Digest32,
    pub binding: PrivateCommitBinding,
    pub now_ms: u64,
}

/// A private commit (design §12.5). The caller computed `request_digest`; the store checks
/// every condition that needs database state under the head row lock, including owner
/// signatures and the server-side Merkle root recomputation from stored node hashes.
#[derive(Debug, Clone)]
pub struct CommitInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub binding: PrivateCommitBinding,
    /// Owner signature over the binding.
    pub binding_signature: Signature,
    pub request_digest: Digest32,
    /// New head signed by the owner.
    pub new_head: SignedStateHead,
    /// Writeback buckets not staged before (may be empty).
    pub inline_buckets: Vec<IndexedBucket>,
    pub now_ms: u64,
}

// ---------------------------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------------------------

/// Full operation row (superset of the public [`OperationView`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRecord {
    pub request_id: RequestId,
    pub request_digest: Digest32,
    pub operation: Operation,
    pub status: OperationStatus,
    pub session_id: Option<SessionId>,
    pub receipt: Option<SignedReceipt>,
    pub prepared_binding: Option<PrivateCommitBinding>,
    pub acked: bool,
    pub ack_checkpoint: Option<Digest32>,
}

impl OperationRecord {
    pub fn view(&self) -> OperationView {
        OperationView {
            request_id: self.request_id.clone(),
            request_digest: self.request_digest,
            operation: self.operation,
            status: self.status,
            receipt: self.receipt.clone(),
            acked: self.acked,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Outbox and projections
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutboxKind {
    /// Build a projection generation from the immutable source revision (spec §16).
    RebuildProjection { target_revision: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxItem {
    pub id: u64,
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub kind: OutboxKind,
    pub attempts: u32,
    pub claim_token: Uuid,
    pub claimed_until_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionStatus {
    Building,
    Ready,
    Active,
    Retired,
    /// Retired, no live lease, and claimed for deletion from Qdrant: new projection leases are
    /// refused.
    Dropping,
    Dropped,
}

impl ProjectionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ProjectionStatus::Building => "building",
            ProjectionStatus::Ready => "ready",
            ProjectionStatus::Active => "active",
            ProjectionStatus::Retired => "retired",
            ProjectionStatus::Dropping => "dropping",
            ProjectionStatus::Dropped => "dropped",
        }
    }

    pub fn parse(s: &str) -> Option<ProjectionStatus> {
        [
            ProjectionStatus::Building,
            ProjectionStatus::Ready,
            ProjectionStatus::Active,
            ProjectionStatus::Retired,
            ProjectionStatus::Dropping,
            ProjectionStatus::Dropped,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionGeneration {
    pub generation: u64,
    pub source_revision: u64,
    pub status: ProjectionStatus,
    pub point_count: Option<u64>,
    pub created_at_ms: u64,
}

// ---------------------------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CreateExportInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    /// Id of a new export. A retry (`request`) answers with the id of the original export.
    pub export_id: ExportId,
    /// Idempotency key; `None` always starts a new export.
    pub request: Option<ExportRequestKey>,
    /// Data generation to pin; default = current head. Private collections always pin the head.
    pub data_generation: Option<u64>,
    pub ttl_ms: u64,
    pub now_ms: u64,
}

/// Outcome of [`crate::StateStore::create_export`].
#[derive(Debug, Clone, PartialEq)]
pub struct CreatedExport {
    pub pin: ExportPin,
    /// The export was already being produced for an earlier request, which owns it. `false`:
    /// this request pinned it (again), so it has to finish or abort it.
    pub joined: bool,
}

/// Idempotency key of an export request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRequestKey {
    pub request_id: RequestId,
    pub request_digest: Digest32,
    /// A retry while the export is still being produced joins it (paged exports). Otherwise it
    /// is `OutcomePending`: another request is producing the single response.
    pub join: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportStatus {
    Producing,
    Completed,
    Aborted,
}

impl ExportStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ExportStatus::Producing => "producing",
            ExportStatus::Completed => "completed",
            ExportStatus::Aborted => "aborted",
        }
    }

    pub fn parse(s: &str) -> Option<ExportStatus> {
        [
            ExportStatus::Producing,
            ExportStatus::Completed,
            ExportStatus::Aborted,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

/// Revision pin of an export (spec §19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPin {
    pub export_id: ExportId,
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub manifest: SignedManifest,
    pub data_generation: u64,
    pub access_revision: u64,
    pub root_set: Vec<RootEntry>,
    pub checkpoint_commitment: Option<Digest32>,
    pub lease_id: Uuid,
    /// True when new private sessions are frozen until the export completes.
    pub freezes_sessions: bool,
    pub status: ExportStatus,
    pub created_at_ms: u64,
    /// Request that created the export and its digest (retries).
    pub request: Option<(RequestId, Digest32)>,
    /// Manifest the export was produced under (`None` for exports made before migration 0006).
    pub manifest_digest: Option<Digest32>,
}

// ---------------------------------------------------------------------------------------------
// Abandon, manifest rotation, GC listing
// ---------------------------------------------------------------------------------------------

/// Resolve the unresolved private operations at `baseline_revision` without a commit (owner
/// authorization is checked by the caller).
#[derive(Debug, Clone)]
pub struct AbandonInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    /// Request id of the signed abandon: one signed message per request id
    /// (`REPLAY_CONFLICT` for another message under the same id).
    pub request_id: RequestId,
    pub baseline_revision: u64,
    /// Replay key of the signed abandon: an exact retry answers `abandoned = 0` and the
    /// windows the original revealed, without touching any session; refused from
    /// `valid_until_ms` on.
    pub owner_request: OwnerRequest,
    pub now_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbandonOutcome {
    /// Sessions this call abandoned (0 for an exact retry).
    pub abandoned: u64,
    /// Current collection status.
    pub status: CollectionStatus,
    /// Windows the abandoned sessions recorded (see `AbandonSessionResponse`).
    pub revealed: Vec<RecordedWindow>,
}

/// Replace a service-authority manifest by one that differs only in `key_epoch` (managed key
/// rotation, spec §10): new manifest and policy digest, head `manifest_digest`, both revisions
/// + 1, committed operation and receipt.
#[derive(Debug, Clone)]
pub struct RotateManifestInput {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub new_manifest: SignedManifest,
    pub request_id: RequestId,
    pub request_digest: Digest32,
    pub now_ms: u64,
}

/// One live collection (GC sweep).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CollectionKey {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
}

// ---------------------------------------------------------------------------------------------
// Status helpers
// ---------------------------------------------------------------------------------------------

pub(crate) fn status_str(s: CollectionStatus) -> &'static str {
    match s {
        CollectionStatus::Active => "active",
        CollectionStatus::RecoveryRequired => "recovery_required",
        CollectionStatus::Frozen => "frozen",
        CollectionStatus::Deleted => "deleted",
    }
}

pub(crate) fn parse_status(s: &str) -> StoreResult<CollectionStatus> {
    match s {
        "active" => Ok(CollectionStatus::Active),
        "recovery_required" => Ok(CollectionStatus::RecoveryRequired),
        "frozen" => Ok(CollectionStatus::Frozen),
        "deleted" => Ok(CollectionStatus::Deleted),
        _ => Err(SecError::internal()),
    }
}

pub(crate) fn op_status_str(s: OperationStatus) -> &'static str {
    match s {
        OperationStatus::Prepared => "prepared",
        OperationStatus::Committed => "committed",
        OperationStatus::Aborted => "aborted",
    }
}

pub(crate) fn parse_op_status(s: &str) -> StoreResult<OperationStatus> {
    match s {
        "prepared" => Ok(OperationStatus::Prepared),
        "committed" => Ok(OperationStatus::Committed),
        "aborted" => Ok(OperationStatus::Aborted),
        _ => Err(SecError::internal()),
    }
}

/// Short constructors for the stable error codes with generic messages.
pub(crate) mod err {
    use super::*;

    pub fn not_found(what: &'static str) -> SecError {
        SecError::new(ErrorCode::NotFound, what)
    }
    pub fn stale(what: &'static str) -> SecError {
        SecError::new(ErrorCode::StaleRevision, what)
    }
    pub fn fenced(what: &'static str) -> SecError {
        SecError::new(ErrorCode::LeaseFenced, what)
    }
    pub fn replay(what: &'static str) -> SecError {
        SecError::new(ErrorCode::ReplayConflict, what)
    }
    pub fn budget(what: &'static str) -> SecError {
        SecError::new(ErrorCode::BudgetExceeded, what)
    }
    pub fn recovery(what: &'static str) -> SecError {
        SecError::new(ErrorCode::RecoveryRequired, what)
    }
    pub fn integrity(what: &'static str) -> SecError {
        SecError::new(ErrorCode::IntegrityViolation, what)
    }
    pub fn unavailable(what: &'static str) -> SecError {
        SecError::new(ErrorCode::Unavailable, what)
    }
    pub fn unsupported(what: &'static str) -> SecError {
        SecError::new(ErrorCode::UnsupportedCapability, what)
    }
    pub fn limit(what: &'static str) -> SecError {
        SecError::new(ErrorCode::LimitExceeded, what)
    }
    pub fn pending(what: &'static str) -> SecError {
        SecError::new(ErrorCode::OutcomePending, what)
    }
    pub fn exists(what: &'static str) -> SecError {
        SecError::new(ErrorCode::AlreadyExists, what)
    }
}
