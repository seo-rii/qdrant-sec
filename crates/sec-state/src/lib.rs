//! qdrant-sec v2 transactional state store (spec §14–§17, §19; design §5, §12.5, §14).
//!
//! [`StateStore`] is the only persistence interface of the service. Two implementations behave
//! identically and pass the same [`conformance`] suite:
//!
//! - [`PgStore`]: PostgreSQL 18 (tokio-postgres + deadpool). Head transitions lock the head row
//!   (`SELECT … FOR UPDATE`) inside `SERIALIZABLE` transactions with a bounded retry on
//!   serialization failure/deadlock. Retries replay only already-prepared data; no payload
//!   encryption ever runs inside a transaction.
//! - [`MemStore`]: in-process, mutex-protected, for fast tests.
//!
//! Time is injected (`now_ms` parameters) so leases and sessions expire deterministically in
//! tests. The store never holds private keys, position maps, stashes or checkpoint bodies; it
//! stores checkpoint commitments only (spec §14.1). Receipts and service heads are signed
//! through a caller-supplied [`ReceiptSigner`].
#![forbid(unsafe_code)]

mod codec;
#[cfg(feature = "conformance")]
pub mod conformance;
pub mod layout;
mod logic;
pub mod mem;
pub mod nonce_alloc;
pub mod pg;
pub mod types;

use async_trait::async_trait;
use sec_protocol::ids::{
    CollectionId, ExportId, FenceToken, IndexName, KeyEpoch, KeyId, LogicalId, RequestId,
    SessionId, TenantId,
};
use sec_protocol::request::SignedReceipt;
use sec_protocol::wire::{
    CollectionStatus, CollectionView, ReadWindowResponse, SessionGrant, StageBucketsResponse,
};
use sec_protocol::{Digest32, ErrorCode, SecError};
use uuid::Uuid;

pub use mem::{MemBackup, MemStore};
pub use nonce_alloc::DurableNonceAllocator;
pub use pg::{PgConnectOptions, PgStore};
pub use types::*;

/// Persistence interface of qdrant-sec (design §5). All methods are short transactions; none
/// keeps a transaction open across a client round trip.
#[async_trait]
pub trait StateStore: Send + Sync {
    // ----- collections -----------------------------------------------------------------------

    /// Store a new collection with its manifest and genesis head. `AlreadyExists` if the
    /// `(tenant, collection)` key is taken.
    async fn create_collection(&self, input: CreateCollectionInput) -> StoreResult<CollectionView>;

    /// Manifest, head and status. Deleted collections are `NotFound`.
    async fn get_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<CollectionView>;

    async fn get_collection_meta(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<CollectionMeta>;

    /// Live (not deleted) collections of `tenant` whose manifest display name equals
    /// `display_name`, ascending collection id. Display names are labels, never identities; the
    /// Qdrant compat layer resolves names within the caller's tenant only (spec §11, §16).
    async fn find_collections_by_name(
        &self,
        tenant: &TenantId,
        display_name: &str,
    ) -> StoreResult<Vec<CollectionId>>;

    /// Administrative status change. Unfreezing while an unresolved private session exists
    /// moves the collection to `recovery_required` (the owner recovers or abandons); clearing
    /// `recovery_required` itself then fails with `RecoveryRequired`; while an export holds the
    /// freeze, `Unavailable`. `deleted` has the effects of [`Self::delete_collection`] without
    /// a request id.
    async fn set_collection_status(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        status: CollectionStatus,
        now_ms: u64,
    ) -> StoreResult<CollectionView>;

    /// Delete a collection, first phase (RECOVERY.md §11.3): `deleted` from now on (every API
    /// call sees `NotFound`), live read leases are revoked and every projection generation not
    /// yet dropped is claimed for deletion (`dropping`) in the same transaction. The caller
    /// removes those generations from Qdrant and marks them dropped; whatever it cannot, the GC
    /// pass retries ([`Self::list_deleted_collections`]). An exact retry (same `request_id`) of
    /// the delete is answered again with the generations still pending; any other request on
    /// a deleted collection is `NotFound`.
    async fn delete_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_id: &RequestId,
        now_ms: u64,
    ) -> StoreResult<DeleteOutcome>;

    /// Deleted collections whose rows are not purged yet, in `(tenant, collection)` order after
    /// `after` (projection cleanup and purge sweep).
    async fn list_deleted_collections(
        &self,
        after: Option<CollectionKey>,
        limit: u32,
    ) -> StoreResult<Vec<CollectionKey>>;

    /// Delete a deleted collection's rows (records, buckets, sessions and windows, operations,
    /// owner keys, leases, exports, outbox rows, projection generations) once every projection
    /// generation is dropped and `retention.history_ms` has passed since the delete; the
    /// collection and head rows stay as a tombstone (collection ids are never reused). The
    /// PostgreSQL store deletes `StoreConfig::history_gc_page` rows per table and transaction
    /// and returns after one pass over the tables: call again until `purged`.
    async fn purge_deleted_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        retention: Retention,
        now_ms: u64,
    ) -> StoreResult<PurgeReport>;

    // ----- records ---------------------------------------------------------------------------

    /// Idempotent record write/delete in one transaction: operation lookup, CAS, version
    /// insert at the next data generation, head advance, committed operation + receipt and,
    /// for projected profiles, an outbox `RebuildProjection` row.
    async fn write_records(
        &self,
        op: WriteOp,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt>;

    /// Latest non-tombstoned version `<= data_generation` per logical id, ascending id,
    /// keyset-paginated. A cursor from another generation is rejected.
    async fn scan_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        data_generation: u64,
        cursor: Option<ScanCursor>,
        limit: u32,
    ) -> StoreResult<ScanPage>;

    async fn get_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        ids: &[LogicalId],
        data_generation: Option<u64>,
    ) -> StoreResult<RecordLookup>;

    /// Before CKKS queries are scored: consume the request ids of the owner-signed ones and
    /// charge all of them to the collection's query budget, in one transaction (both or
    /// neither). A request id consumed before is `ReplayConflict` until its authorization's
    /// window ends; more than `budget.max_queries` queries in the current window is
    /// `BudgetExceeded`. The charge is not returned if the search fails later.
    async fn reserve_queries(&self, input: ReserveQueriesInput) -> StoreResult<()>;

    // ----- read leases and GC ----------------------------------------------------------------

    async fn acquire_read_lease(&self, input: AcquireLeaseInput) -> StoreResult<ReadLease>;

    /// Extend a live lease. Expired, released or unknown leases are `LeaseFenced`.
    async fn renew_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
        ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<ReadLease>;

    /// Delete the lease (`NotFound` if it does not exist). Released leases leave no row behind.
    async fn release_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
    ) -> StoreResult<()>;

    /// `LeaseFenced` unless the lease is live: a scan under an expired lease must not produce a
    /// successful result. A lease that no longer exists (released, collected after expiry, or
    /// never issued) is `LeaseFenced` too.
    async fn check_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
        now_ms: u64,
    ) -> StoreResult<ReadLease>;

    /// Delete record versions superseded at or before `min(head, oldest live lease)`. The
    /// PostgreSQL store raises the floor in a short transaction under the collection lock and
    /// then deletes without it, `StoreConfig::version_gc_page` new versions per transaction,
    /// reading only versions written since its last completed pass.
    async fn gc_record_versions(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<GcReport>;

    /// Delete bucket versions superseded at or before `min(head, latest acked checkpoint,
    /// oldest live lease, baseline of any open or unresolved session)`, paged like
    /// [`Self::gc_record_versions`].
    async fn gc_bucket_versions(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<GcReport>;

    /// Delete history that no longer affects any decision, so storage and per-transaction
    /// reads stay bounded by live state plus the retention window (RECOVERY.md §11.2):
    ///
    /// - expired read leases (released leases are deleted on release);
    /// - owner open/abandon replay keys and single-use keys (request nonces, signed CKKS
    ///   queries) whose acceptance window ended more than `retention.history_ms` ago (the
    ///   margin covers instances whose clocks lag this one);
    /// - older than `retention.history_ms`: finished private sessions of groups no recovery
    ///   open can name any more, with their read windows and staged data (an unresolved root
    ///   and its recovery sessions are kept until resolved, and so is an expired search root
    ///   that committed nothing while the head is still at its baseline); aborted operations and
    ///   committed operations outside private sessions, once their session is gone; finished
    ///   exports; dropped projection generations other than the newest generation number.
    ///
    /// Prepared operations and committed private operations (compact receipt and request
    /// digest, acknowledged or not) are never deleted: an owner repeats its ACK and an exact
    /// retry of a private commit finds its receipt for the incarnation's lifetime (spec §15).
    /// An exact retry of another deleted operation is no longer answered from its receipt: the
    /// retention must exceed the longest request lifetime, after which the service refuses the
    /// request as expired anyway. The PostgreSQL store deletes page by page
    /// (`StoreConfig::history_gc_page`), releasing the head lock between pages.
    async fn gc_history(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        retention: Retention,
        now_ms: u64,
    ) -> StoreResult<HistoryGcReport>;

    /// Delete at most `limit` completed outbox rows finished at or before `before_ms`.
    async fn gc_outbox(&self, before_ms: u64, limit: u32) -> StoreResult<u64>;

    // ----- managed nonces (design §14) -------------------------------------------------------

    /// Durably allocate the next writer epoch of `(key_id, key_epoch)`; strictly increasing.
    async fn register_writer(&self, key_id: &KeyId, key_epoch: KeyEpoch) -> StoreResult<u32> {
        self.register_writer_above(key_id, key_epoch, 0).await
    }

    /// Durably allocate a writer epoch of `(key_id, key_epoch)` strictly above both every epoch
    /// this store handed out and `floor` (an epoch known to be used outside this database: the
    /// service's nonce floor after a restore). Atomic: `max(stored, floor) + 1` becomes the
    /// stored maximum.
    async fn register_writer_above(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        floor: u32,
    ) -> StoreResult<u32>;

    /// Reserve `count` counters of a registered writer. Ranges never overlap and are never
    /// reissued; the total per key is bounded (`BudgetExceeded`). A writer the database does
    /// not know (it was restored to before the registration) is refused with an error that
    /// [`is_unknown_nonce_writer`] recognizes.
    async fn reserve_nonces(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        writer_epoch: u32,
        count: u64,
    ) -> StoreResult<sec_crypto::nonce::NonceLease>;

    async fn nonce_usage(&self, key_id: &KeyId, key_epoch: KeyEpoch) -> StoreResult<NonceUsage>;

    // ----- private sessions (spec §13–§15, design §12) ---------------------------------------

    /// Open a session with a new lease generation and fence. Returns the unsigned grant (the
    /// service signs it).
    async fn open_session(&self, input: OpenSessionInput) -> StoreResult<SessionGrant>;

    async fn get_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
    ) -> StoreResult<SessionRecord>;

    /// Extend an open session explicitly (the service renews private sessions by progress
    /// instead: every recorded read window and stage chunk restarts the lease).
    async fn renew_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        fence: FenceToken,
        ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<SessionRecord>;

    /// Durably record a read window before the server answers it.
    async fn record_read_window(&self, input: RecordWindowInput) -> StoreResult<WindowRecord>;

    /// Latest version `<= revision` of each bucket id (ascending, unique). Missing buckets are
    /// an integrity violation.
    async fn read_buckets(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        index: &IndexName,
        revision: u64,
        bucket_ids: &[u64],
    ) -> StoreResult<Vec<StoredBucket>>;

    /// Stored node hashes of the latest versions `<= revision` (ascending, unique).
    async fn node_hashes(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        index: &IndexName,
        revision: u64,
        bucket_ids: &[u64],
    ) -> StoreResult<Vec<(u64, Digest32)>>;

    /// Assemble the answer to a recorded window: path-union buckets at the session baseline and
    /// frontier hashes.
    async fn load_window(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        seq: u32,
    ) -> StoreResult<ReadWindowResponse>;

    /// Register the exact commit of a session (operation `prepared`).
    async fn prepare_commit(&self, input: PrepareCommitInput) -> StoreResult<OperationRecord>;

    /// Stage writeback buckets for a session; invisible to serving until commit.
    async fn stage_buckets(&self, input: StageInput) -> StoreResult<StageBucketsResponse>;

    /// Commit a private session (design §12.5) in one transaction.
    async fn commit_private(
        &self,
        input: CommitInput,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt>;

    /// Abort an open session that has not recorded any window; otherwise `RecoveryRequired`.
    async fn abort_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        fence: FenceToken,
        now_ms: u64,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<()>;

    /// Expire every open session past its deadline. Sessions with recorded windows leave their
    /// collection `recovery_required` (a frozen collection stays frozen). Also lifts the freeze
    /// of exports whose lease is gone or expired (the export is aborted). Returns the number of
    /// sessions expired.
    async fn expire_sessions(&self, now_ms: u64) -> StoreResult<u64>;

    /// Resolve every unresolved private group without a commit (owner-authorized by the
    /// caller; the abandoned read transcript stays revealed). Refused while a session is open
    /// (`LeaseFenced`) or when `baseline_revision` is not the head (`StaleRevision`). Roots and
    /// their expired recovery sessions become `aborted`; `recovery_required` becomes `active`.
    async fn abandon_unresolved(&self, input: AbandonInput) -> StoreResult<AbandonOutcome>;

    /// Record the digest of the grant the service signed for an open session; a recovery
    /// commit must reference it (`recovery_grant_digest`).
    async fn set_session_grant_digest(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        grant_digest: Digest32,
    ) -> StoreResult<()>;

    /// Managed key rotation: replace the service-signed manifest by one that only raises
    /// `key_epoch`, with a head transition, committed operation and receipt (idempotent by
    /// request id).
    async fn rotate_manifest(
        &self,
        input: RotateManifestInput,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt>;

    /// Live collections in `(tenant, collection)` order after `after` (GC sweep).
    async fn list_collections_for_gc(
        &self,
        after: Option<CollectionKey>,
        limit: u32,
    ) -> StoreResult<Vec<CollectionKey>>;

    // ----- operations ------------------------------------------------------------------------

    async fn get_operation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_id: &RequestId,
    ) -> StoreResult<Option<OperationRecord>>;

    /// Record the client ACK; for private commits the checkpoint commitment must equal the one
    /// in the committed receipt.
    async fn ack_operation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_digest: &Digest32,
        checkpoint_commitment: Option<Digest32>,
        now_ms: u64,
    ) -> StoreResult<OperationRecord>;

    // ----- projections and outbox (spec §16) -------------------------------------------------

    async fn register_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        source_revision: u64,
        now_ms: u64,
    ) -> StoreResult<ProjectionGeneration>;

    async fn mark_projection_ready(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        point_count: u64,
    ) -> StoreResult<ProjectionGeneration>;

    /// CAS on the active pointer: `expected_active` must be the current active generation and
    /// `generation` must be ready and newer (older generations can never be activated).
    async fn activate_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        expected_active: Option<u64>,
        now_ms: u64,
    ) -> StoreResult<ProjectionGeneration>;

    /// Live generations (every status except `dropped`), ascending. Also answers for a
    /// deleted collection (its generations still to be dropped). Dropped generations are
    /// history: no hot path reads them.
    async fn list_projection_generations(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<Vec<ProjectionGeneration>>;

    /// One generation by number (any status), read by key.
    async fn get_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
    ) -> StoreResult<Option<ProjectionGeneration>>;

    /// Reconciler lookup by collection id alone (any tenant, deleted and purged collections
    /// included): the owner and the state of one generation. `None` if the collection id is
    /// unknown to this store.
    async fn projection_generation_owner(
        &self,
        collection: &CollectionId,
        generation: u64,
    ) -> StoreResult<Option<GenerationOwner>>;

    /// Generations safe to delete from Qdrant: retired ones and losers (`building`/`ready`
    /// below the active generation), with no live projection lease.
    async fn droppable_projection_generations(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<Vec<ProjectionGeneration>>;

    /// Claim a droppable generation (retired or loser) with no live lease for deletion
    /// (`dropping`): projection leases on it are refused from then on. Idempotent.
    async fn begin_drop_projection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        now_ms: u64,
    ) -> StoreResult<()>;

    async fn mark_projection_dropped(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        now_ms: u64,
    ) -> StoreResult<()>;

    /// Claim pending (or claim-expired) outbox rows.
    async fn claim_outbox(
        &self,
        limit: u32,
        claim_ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<Vec<OutboxItem>>;

    /// Complete a claimed row. A claim token superseded by a later claim is `LeaseFenced`.
    async fn complete_outbox(&self, id: u64, claim_token: Uuid, now_ms: u64) -> StoreResult<()>;

    // ----- exports (spec §19) ----------------------------------------------------------------

    /// Pin a revision for an export (a private collection is frozen for new sessions until it
    /// finishes). With `input.request`, an exact retry (same request id and digest) returns the
    /// original export instead of a second one: while it is still being produced, if the
    /// request joins (`OutcomePending` otherwise); once it is finished or its lease expired,
    /// the same export is pinned again at the same revision, or `StaleRevision` when that
    /// revision, root set or manifest is no longer the one it was produced from. The request
    /// id with another digest is `ReplayConflict`. A managed key rotation makes the manifest
    /// another one, also while the export is still being produced.
    async fn create_export(&self, input: CreateExportInput) -> StoreResult<CreatedExport>;

    async fn get_export(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
    ) -> StoreResult<ExportPin>;

    /// Records of the pinned generation (requires the export lease to be live).
    async fn export_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        cursor: Option<ScanCursor>,
        limit: u32,
        now_ms: u64,
    ) -> StoreResult<ScanPage>;

    /// Buckets of one index at the pinned access revision, ascending id after `after`.
    #[allow(clippy::too_many_arguments)]
    async fn export_buckets(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        index: &IndexName,
        after: Option<u64>,
        limit: u32,
        now_ms: u64,
    ) -> StoreResult<Vec<StoredBucket>>;

    /// Finish an export: release its lease and lift the session freeze.
    async fn finish_export(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        status: ExportStatus,
        now_ms: u64,
    ) -> StoreResult<ExportPin>;
}

/// Message of the `InvalidArgument` error of [`StateStore::reserve_nonces`] for a writer epoch
/// (or key) the database has no record of.
pub(crate) const UNKNOWN_NONCE_WRITER: &str = "unknown nonce writer";

/// Whether `e` is [`StateStore::reserve_nonces`]'s refusal of a writer epoch the database has
/// no record of: a database restored to before that writer's registration under the process
/// that registered it.
pub fn is_unknown_nonce_writer(e: &SecError) -> bool {
    e.code == ErrorCode::InvalidArgument && e.message == UNKNOWN_NONCE_WRITER
}

/// Convenience: a delete is a [`WriteOp`] made only of [`RecordMutation::Delete`].
#[allow(clippy::too_many_arguments)]
pub fn delete_op(
    tenant_id: TenantId,
    collection_id: CollectionId,
    request_id: RequestId,
    request_digest: Digest32,
    expected_revision: Option<u64>,
    expires_at_ms: u64,
    ids: Vec<LogicalId>,
    now_ms: u64,
) -> WriteOp {
    WriteOp {
        tenant_id,
        collection_id,
        request_id,
        request_digest,
        operation: sec_protocol::profile::Operation::DeleteRecords,
        expected_revision,
        manifest_digest: None,
        expires_at_ms,
        nonce: None,
        mutations: ids
            .into_iter()
            .map(|logical_id| RecordMutation::Delete { logical_id })
            .collect(),
        now_ms,
    }
}
