//! In-process [`StateStore`] for fast tests. One mutex makes every call atomic; every call
//! validates through [`crate::logic`] before it mutates anything, so a rejected call leaves no
//! partial state (the same contract the PostgreSQL transactions give).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use sec_crypto::merkle;
use sec_crypto::nonce::NonceLease;
use sec_protocol::ids::{
    CollectionId, ExportId, FenceToken, IndexName, KeyEpoch, KeyId, LogicalId, RequestId,
    SessionId, TenantId,
};
use sec_protocol::request::{OperationStatus, SignedReceipt};
use sec_protocol::wire::{
    BucketWire, CollectionStatus, CollectionView, FrontierHash, IndexedBucket, ReadWindowResponse,
    RecordedWindow, SessionGrant, SessionKind, StageBucketsResponse,
};
use sec_protocol::{Digest32, SecError};
use uuid::Uuid;

use crate::layout::{find_layout, index_layouts};
use crate::logic::{self, CollState, Existing, StageDecision, WindowDecision};
use crate::types::*;
use crate::{ReceiptSigner, StateStore};

type BucketVersions = BTreeMap<u64, (Vec<u8>, Digest32)>;

#[derive(Debug, Clone)]
struct MemColl {
    state: CollState,
    records: BTreeMap<LogicalId, BTreeMap<u64, Option<RecordContent>>>,
    buckets: BTreeMap<IndexName, BTreeMap<u64, BucketVersions>>,
    sessions: BTreeMap<SessionId, SessionRecord>,
    staged: BTreeMap<SessionId, BTreeMap<(IndexName, u64), BucketWire>>,
    chunks: BTreeMap<(SessionId, IndexName, u32), Digest32>,
    ops: BTreeMap<RequestId, OperationRecord>,
    projections: BTreeMap<u64, ProjectionGeneration>,
    exports: BTreeMap<ExportId, ExportPin>,
    leases: BTreeMap<Uuid, ReadLease>,
    /// Consumed owner open/abandon replay keys by digest.
    owner_requests: BTreeMap<Digest32, logic::OwnerRecord>,
    /// Windows revealed by consumed abandons, by the abandon's digest (exact retries).
    abandon_windows: BTreeMap<Digest32, Vec<RecordedWindow>>,
    /// Consumed single-use keys: `(kind, key) -> (digest, valid until)`.
    single_use: BTreeMap<(SingleUseKind, Vec<u8>), (Digest32, u64)>,
    /// CKKS query budget window: `(start, used)`.
    query_usage: Option<(u64, u64)>,
    /// Creation time of each operation (retention).
    op_created: BTreeMap<RequestId, u64>,
    /// Highest owner record version ever written per logical id (`logic::plan_owner_marks`).
    owner_marks: BTreeMap<LogicalId, u64>,
}

#[derive(Debug, Clone, Default)]
struct MemKey {
    used: u64,
    max_writer: u32,
    /// Next counter per registered writer epoch.
    writers: BTreeMap<u32, u64>,
}

#[derive(Debug, Clone)]
struct MemOutbox {
    tenant_id: TenantId,
    collection_id: CollectionId,
    kind: OutboxKind,
    attempts: u32,
    claim: Option<(Uuid, u64)>,
    done: bool,
    completed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct MemState {
    collections: BTreeMap<(TenantId, CollectionId), MemColl>,
    keys: BTreeMap<(KeyId, KeyEpoch), MemKey>,
    outbox: BTreeMap<u64, MemOutbox>,
    next_outbox: u64,
}

/// In-memory store. Cloning (or [`MemStore::reopen`]) shares the same state, which simulates a
/// process restart over the same durable database.
#[derive(Debug, Clone)]
pub struct MemStore {
    inner: Arc<Mutex<MemState>>,
    cfg: StoreConfig,
}

impl Default for MemStore {
    fn default() -> Self {
        Self::new(StoreConfig::default())
    }
}

impl MemStore {
    pub fn new(cfg: StoreConfig) -> Self {
        MemStore {
            inner: Arc::new(Mutex::new(MemState::default())),
            cfg,
        }
    }

    /// A new handle over the same state (a "restarted process").
    pub fn reopen(&self) -> Self {
        self.clone()
    }

    /// A new handle over the same state with another configuration.
    pub fn reopen_with(&self, cfg: StoreConfig) -> Self {
        MemStore {
            inner: Arc::clone(&self.inner),
            cfg,
        }
    }

    fn lock(&self) -> StoreResult<MutexGuard<'_, MemState>> {
        self.inner.lock().map_err(|_| SecError::internal())
    }

    /// Every export record of a collection, by export id (test and diagnostic inspection; the
    /// service only reads exports by id).
    pub fn exports(&self, t: &TenantId, c: &CollectionId) -> StoreResult<Vec<ExportPin>> {
        Ok(self.lock()?.coll(t, c)?.exports.values().cloned().collect())
    }

    /// A point-in-time copy of the whole state (a "database backup"), for restore tests.
    pub fn backup(&self) -> StoreResult<MemBackup> {
        Ok(MemBackup(self.lock()?.clone()))
    }

    /// Replace the whole state with a backup, under every handle sharing it (a "database
    /// restore" under running processes).
    pub fn restore(&self, backup: &MemBackup) -> StoreResult<()> {
        *self.lock()? = backup.0.clone();
        Ok(())
    }
}

/// Opaque copy of a [`MemStore`]'s state ([`MemStore::backup`]).
#[derive(Debug, Clone)]
pub struct MemBackup(MemState);

impl MemState {
    /// Every collection of `tenant`, deleted ones included.
    fn tenant<'a>(&'a self, tenant: &'a TenantId) -> impl Iterator<Item = &'a MemColl> {
        self.collections
            .iter()
            .filter(move |((t, _), _)| t == tenant)
            .map(|(_, c)| c)
    }

    fn check_operation_quota(&self, tenant: &TenantId, cfg: &StoreConfig) -> StoreResult<()> {
        let Some(max) = cfg.quotas.max_retained_operations else {
            return Ok(());
        };
        let held = self.tenant(tenant).map(|c| c.ops.len() as u64).sum();
        logic::check_quota(held, Some(max), logic::OPERATION_QUOTA)
    }

    fn coll(&self, t: &TenantId, c: &CollectionId) -> StoreResult<&MemColl> {
        self.collections
            .get(&(t.clone(), *c))
            .ok_or_else(|| err::not_found("collection not found"))
    }

    fn coll_mut(&mut self, t: &TenantId, c: &CollectionId) -> StoreResult<&mut MemColl> {
        self.collections
            .get_mut(&(t.clone(), *c))
            .ok_or_else(|| err::not_found("collection not found"))
    }
}

impl MemColl {
    fn single_use(&self, kind: SingleUseKind, key: &[u8]) -> Option<(Digest32, u64)> {
        self.single_use.get(&(kind, key.to_vec())).copied()
    }

    fn consume(&mut self, kind: SingleUseKind, k: &SingleUseKey) {
        self.single_use
            .insert((kind, k.key.clone()), (k.digest, k.valid_until_ms));
    }

    /// Insert or overwrite an operation (`logic::check_op_overwrite`), recording its creation
    /// time on first insert. Call before mutating anything else for the same request.
    fn put_op(&mut self, op: OperationRecord, now_ms: u64) -> StoreResult<()> {
        logic::check_op_overwrite(self.ops.get(&op.request_id), &op)?;
        self.op_created
            .entry(op.request_id.clone())
            .or_insert(now_ms);
        self.ops.insert(op.request_id.clone(), op);
        Ok(())
    }

    fn expire_due(&mut self, now_ms: u64) -> u64 {
        let due: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| logic::is_due(s, now_ms))
            .map(|s| s.session_id)
            .collect();
        for id in &due {
            let effect = {
                let s = self.sessions.get_mut(id).expect("listed above");
                s.status = SessionStatus::Expired;
                logic::expiry_effect(s)
            };
            // A frozen collection stays frozen: its unresolved sessions are derived from the
            // session table when it is unfrozen.
            if effect.needs_recovery
                && !self.unresolved().is_empty()
                && !matches!(
                    self.state.status,
                    CollectionStatus::Deleted | CollectionStatus::Frozen
                )
            {
                self.state.status = CollectionStatus::RecoveryRequired;
            }
            if effect.abort_prepared {
                for op in self.ops.values_mut() {
                    if op.session_id == Some(*id) && op.status == OperationStatus::Prepared {
                        op.status = OperationStatus::Aborted;
                    }
                }
            }
            self.staged.remove(id);
            self.chunks.retain(|(s, _, _), _| s != id);
        }
        due.len() as u64
    }

    fn open_exists(&self) -> bool {
        self.open_session().is_some()
    }

    fn open_session(&self) -> Option<&SessionRecord> {
        self.sessions
            .values()
            .find(|s| s.status == SessionStatus::Open)
    }

    fn all_sessions(&self) -> Vec<SessionRecord> {
        self.sessions.values().cloned().collect()
    }

    fn unresolved(&self) -> Vec<SessionRecord> {
        logic::unresolved_roots(&self.all_sessions())
    }

    /// Lift the freeze of an export that no longer runs (lease gone or expired): abort it and
    /// release its lease.
    fn lift_stale_export_freeze(&mut self, now_ms: u64) {
        let Some(e) = self.state.meta.frozen_by_export else {
            return;
        };
        let pin = self.exports.get(&e);
        let lease = pin.and_then(|p| self.leases.get(&p.lease_id));
        if !logic::export_freeze_is_stale(pin, lease, now_ms) {
            return;
        }
        if let Some(p) = self.exports.get_mut(&e)
            && p.status == ExportStatus::Producing
        {
            p.status = ExportStatus::Aborted;
            self.leases.remove(&p.lease_id);
        }
        self.state.meta.frozen_by_export = None;
        if self.state.status == CollectionStatus::Frozen {
            self.state.status = CollectionStatus::Active;
        }
    }

    /// Lazy housekeeping before a state transition.
    fn settle(&mut self, now_ms: u64) {
        self.expire_due(now_ms);
        self.lift_stale_export_freeze(now_ms);
    }

    fn session(&self, id: &SessionId) -> StoreResult<&SessionRecord> {
        self.sessions
            .get(id)
            .ok_or_else(|| err::not_found("session not found"))
    }

    /// Recovery group of a session (empty for non-recovery sessions).
    fn group_of(&self, s: &SessionRecord) -> Vec<SessionRecord> {
        match &s.kind {
            SessionKind::Recovery {
                original_session_id,
            } => self.group(original_session_id),
            _ => Vec::new(),
        }
    }

    fn group(&self, root: &SessionId) -> Vec<SessionRecord> {
        let mut v: Vec<SessionRecord> = self
            .sessions
            .values()
            .filter(|s| {
                s.session_id == *root
                    || matches!(&s.kind, SessionKind::Recovery { original_session_id } if original_session_id == root)
            })
            .cloned()
            .collect();
        v.sort_by_key(|s| s.lease_generation);
        v
    }

    /// First prepared operation of a recovery group, in lease order.
    fn group_prepared(&self, group: &[SessionRecord]) -> Option<OperationRecord> {
        group
            .iter()
            .filter_map(|s| s.prepared_request_id.as_ref())
            .filter_map(|r| self.ops.get(r))
            .next()
            .cloned()
    }

    fn bucket_at(&self, index: &IndexName, id: u64, rev: u64) -> Option<StoredBucket> {
        let (wr, (ct, h)) = self
            .buckets
            .get(index)?
            .get(&id)?
            .range(..=rev)
            .next_back()?;
        Some(StoredBucket {
            bucket_id: id,
            write_revision: *wr,
            ciphertext: ct.clone(),
            node_hash: *h,
        })
    }

    fn record_at(&self, id: &LogicalId, g: u64) -> Option<StoredRecord> {
        let (vg, content) = self.records.get(id)?.range(..=g).next_back()?;
        content.as_ref().map(|c| StoredRecord {
            logical_id: id.clone(),
            version_generation: *vg,
            content: c.clone(),
        })
    }

    fn scan(&self, g: u64, cursor: Option<&ScanCursor>, limit: u32) -> ScanPage {
        use std::ops::Bound;
        let lower = match cursor {
            Some(c) => Bound::Excluded(c.after.clone()),
            None => Bound::Unbounded,
        };
        let mut records = Vec::new();
        let mut more = false;
        for id in self
            .records
            .range((lower, Bound::Unbounded))
            .map(|(k, _)| k)
        {
            if let Some(r) = self.record_at(id, g) {
                if records.len() == limit as usize {
                    more = true;
                    break;
                }
                records.push(r);
            }
        }
        let next = if more {
            records.last().map(|r: &StoredRecord| ScanCursor {
                data_generation: g,
                after: r.logical_id.clone(),
            })
        } else {
            None
        };
        ScanPage {
            data_generation: g,
            records,
            next,
        }
    }

    fn leases_vec(&self) -> Vec<ReadLease> {
        self.leases.values().cloned().collect()
    }

    /// Live generations (not dropped).
    fn gens(&self) -> Vec<ProjectionGeneration> {
        self.projections
            .values()
            .filter(|g| g.status != ProjectionStatus::Dropped)
            .cloned()
            .collect()
    }

    fn droppable(&self, now_ms: u64) -> Vec<ProjectionGeneration> {
        logic::droppable(
            &self.gens(),
            self.state.meta.active_projection_generation,
            &self.leases_vec(),
            now_ms,
        )
    }

    /// Delete (`logic::plan_delete`): mark deleted, revoke leases, claim live generations.
    fn delete(
        &mut self,
        request_id: Option<&RequestId>,
        now_ms: u64,
    ) -> StoreResult<DeleteOutcome> {
        let replayed = logic::plan_delete(&self.state, request_id)?;
        if !replayed {
            logic::apply_delete(&mut self.state, request_id, now_ms);
            self.leases.clear();
            for g in self.projections.values_mut() {
                if g.status != ProjectionStatus::Dropped {
                    g.status = ProjectionStatus::Dropping;
                }
            }
        }
        Ok(DeleteOutcome {
            status: self.state.status,
            replayed,
            pending_generations: self
                .projections
                .values()
                .filter(|g| g.status == ProjectionStatus::Dropping)
                .map(|g| g.generation)
                .collect(),
        })
    }
}

#[async_trait]
impl StateStore for MemStore {
    async fn create_collection(&self, input: CreateCollectionInput) -> StoreResult<CollectionView> {
        let state = logic::plan_create(&input)?;
        let mut st = self.lock()?;
        let m = &input.manifest.manifest;
        let key = (m.tenant_id.clone(), m.collection_id);
        if st.collections.contains_key(&key) {
            return Err(err::exists("collection already exists"));
        }
        // Collection ids are global (Qdrant names and point ids derive from them).
        if st.collections.keys().any(|(_, id)| *id == m.collection_id) {
            return Err(err::exists("collection id is already in use"));
        }
        let held = st
            .tenant(&m.tenant_id)
            .filter(|c| c.state.meta.purged_at_ms.is_none())
            .count() as u64;
        logic::check_quota(
            held,
            self.cfg.quotas.max_collections,
            logic::COLLECTION_QUOTA,
        )?;
        let view = state.view();
        st.collections.insert(
            key,
            MemColl {
                state,
                records: BTreeMap::new(),
                buckets: BTreeMap::new(),
                sessions: BTreeMap::new(),
                staged: BTreeMap::new(),
                chunks: BTreeMap::new(),
                ops: BTreeMap::new(),
                projections: BTreeMap::new(),
                exports: BTreeMap::new(),
                leases: BTreeMap::new(),
                owner_requests: BTreeMap::new(),
                abandon_windows: BTreeMap::new(),
                single_use: BTreeMap::new(),
                query_usage: None,
                op_created: BTreeMap::new(),
                owner_marks: BTreeMap::new(),
            },
        );
        Ok(view)
    }

    async fn get_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<CollectionView> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        c.state.not_deleted()?;
        Ok(c.state.view())
    }

    async fn get_collection_meta(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<CollectionMeta> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        c.state.not_deleted()?;
        Ok(c.state.meta.clone())
    }

    async fn find_collections_by_name(
        &self,
        tenant: &TenantId,
        display_name: &str,
    ) -> StoreResult<Vec<CollectionId>> {
        let st = self.lock()?;
        Ok(st
            .collections
            .iter()
            .filter(|((t, _), c)| {
                t == tenant
                    && c.state.status != CollectionStatus::Deleted
                    && c.state.manifest.manifest.display_name.as_str() == display_name
            })
            .map(|((_, id), _)| *id)
            .collect())
    }

    async fn set_collection_status(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        status: CollectionStatus,
        now_ms: u64,
    ) -> StoreResult<CollectionView> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.settle(now_ms);
        if status == CollectionStatus::Deleted {
            c.state.not_deleted()?;
            c.delete(None, now_ms)?;
            return Ok(c.state.view());
        }
        let target = logic::plan_set_status(&c.state, status, !c.unresolved().is_empty())?;
        c.state.status = target;
        Ok(c.state.view())
    }

    async fn delete_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_id: &RequestId,
        now_ms: u64,
    ) -> StoreResult<DeleteOutcome> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.delete(Some(request_id), now_ms)
    }

    async fn list_deleted_collections(
        &self,
        after: Option<CollectionKey>,
        limit: u32,
    ) -> StoreResult<Vec<CollectionKey>> {
        let st = self.lock()?;
        let mut v: Vec<CollectionKey> = st
            .collections
            .iter()
            .filter(|(_, c)| {
                c.state.status == CollectionStatus::Deleted && c.state.meta.purged_at_ms.is_none()
            })
            .map(|((t, id), _)| CollectionKey {
                tenant_id: t.clone(),
                collection_id: *id,
            })
            .filter(|k| after.as_ref().is_none_or(|a| k > a))
            .collect();
        v.sort();
        v.truncate(limit as usize);
        Ok(v)
    }

    async fn purge_deleted_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        retention: Retention,
        now_ms: u64,
    ) -> StoreResult<PurgeReport> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        if c.state.meta.purged_at_ms.is_some() {
            return Ok(PurgeReport {
                rows: 0,
                purged: true,
            });
        }
        if !logic::purge_due(&c.state, c.gens().len(), &retention, now_ms) {
            return Ok(PurgeReport::default());
        }
        let rows = c.records.values().map(|v| v.len()).sum::<usize>()
            + c.buckets
                .values()
                .flat_map(|i| i.values())
                .map(|v| v.len())
                .sum::<usize>()
            + c.sessions
                .values()
                .map(|s| 1 + s.windows.len())
                .sum::<usize>()
            + c.staged.values().map(|m| m.len()).sum::<usize>()
            + c.chunks.len()
            + c.ops.len()
            + c.projections.len()
            + c.exports.len()
            + c.leases.len()
            + c.owner_requests.len()
            + c.single_use.len()
            + usize::from(c.query_usage.is_some())
            + c.owner_marks.len();
        c.records.clear();
        c.buckets.clear();
        c.sessions.clear();
        c.staged.clear();
        c.chunks.clear();
        c.ops.clear();
        c.op_created.clear();
        c.projections.clear();
        c.exports.clear();
        c.leases.clear();
        c.owner_requests.clear();
        c.abandon_windows.clear();
        c.single_use.clear();
        c.query_usage = None;
        c.owner_marks.clear();
        c.state.meta.purged_at_ms = Some(now_ms);
        let before = st.outbox.len();
        st.outbox
            .retain(|_, o| !(o.tenant_id == *tenant && o.collection_id == *collection));
        Ok(PurgeReport {
            rows: (rows + before - st.outbox.len()) as u64,
            purged: true,
        })
    }

    async fn write_records(
        &self,
        op: WriteOp,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt> {
        let mut st = self.lock()?;
        let quota = st.check_operation_quota(&op.tenant_id, &self.cfg);
        let c = st.coll_mut(&op.tenant_id, &op.collection_id)?;
        match logic::check_existing(c.ops.get(&op.request_id), &op.request_digest)? {
            Existing::Committed(r) => return Ok(*r),
            Existing::Prepared => return Err(err::pending("operation outcome is pending")),
            Existing::None => {}
        }
        quota?;
        let plan = logic::plan_write(&c.state, &op, signer)?;
        let marks = logic::plan_owner_marks(&c.owner_marks, &op.mutations)?;
        if let Some(n) = &op.nonce {
            let stored = c.single_use(SingleUseKind::RequestNonce, &n.key);
            logic::check_single_use(stored, n, true, op.now_ms)?;
        }
        c.put_op(plan.op, op.now_ms)?;
        if let Some(n) = &op.nonce {
            c.consume(SingleUseKind::RequestNonce, n);
        }
        c.owner_marks.extend(marks);
        for m in &op.mutations {
            let content = match m {
                RecordMutation::Put { content, .. } => Some(content.clone()),
                RecordMutation::Delete { .. } => None,
            };
            c.records
                .entry(m.logical_id().clone())
                .or_default()
                .insert(plan.new_generation, content);
        }
        c.state.head = plan.new_head;
        if let Some(kind) = plan.outbox {
            st.next_outbox += 1;
            let id = st.next_outbox;
            st.outbox.insert(
                id,
                MemOutbox {
                    tenant_id: op.tenant_id.clone(),
                    collection_id: op.collection_id,
                    kind,
                    attempts: 0,
                    claim: None,
                    done: false,
                    completed_at_ms: None,
                },
            );
        }
        Ok(plan.receipt)
    }

    async fn reserve_queries(&self, input: ReserveQueriesInput) -> StoreResult<()> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        c.state.not_deleted()?;
        let mut batch = BTreeSet::new();
        for k in &input.signed {
            let stored = c.single_use(SingleUseKind::CkksQuery, &k.key);
            logic::check_single_use(stored, k, false, input.now_ms)?;
            if !batch.insert(&k.key) {
                return Err(err::replay("single-use request key was already used"));
            }
        }
        if let Some(b) = &input.budget {
            c.query_usage = Some(logic::plan_query_charge(
                c.query_usage,
                input.queries,
                b,
                input.now_ms,
            )?);
        }
        for k in &input.signed {
            c.consume(SingleUseKind::CkksQuery, k);
        }
        Ok(())
    }

    async fn scan_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        data_generation: u64,
        cursor: Option<ScanCursor>,
        limit: u32,
    ) -> StoreResult<ScanPage> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        logic::check_scan_args(
            &c.state,
            data_generation,
            cursor.as_ref(),
            limit,
            self.cfg.max_scan_limit,
        )?;
        Ok(c.scan(data_generation, cursor.as_ref(), limit))
    }

    async fn get_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        ids: &[LogicalId],
        data_generation: Option<u64>,
    ) -> StoreResult<RecordLookup> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        c.state.not_deleted()?;
        let g = data_generation.unwrap_or(c.state.head().data_generation);
        c.state.check_record_generation(g)?;
        if ids.len() > self.cfg.max_scan_limit as usize {
            return Err(err::limit("too many ids"));
        }
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for id in ids {
            match c.record_at(id, g) {
                Some(r) => found.push(r),
                None => missing.push(id.clone()),
            }
        }
        Ok(RecordLookup {
            data_generation: g,
            found,
            missing,
        })
    }

    async fn acquire_read_lease(&self, input: AcquireLeaseInput) -> StoreResult<ReadLease> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        if let LeasePurpose::Projection { generation } = input.purpose {
            logic::check_projection_leasable(c.projections.get(&generation).map(|g| g.status))?;
        }
        let lease = logic::plan_lease(&c.state, &input, &self.cfg)?;
        c.leases.insert(lease.lease_id, lease.clone());
        Ok(lease)
    }

    async fn renew_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
        ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<ReadLease> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let l = c
            .leases
            .get(&lease_id)
            .ok_or_else(|| err::fenced("read lease is not live"))?;
        let renewed = logic::plan_renew(l, ttl_ms, now_ms, &self.cfg)?;
        c.leases.insert(lease_id, renewed.clone());
        Ok(renewed)
    }

    async fn release_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
    ) -> StoreResult<()> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.leases
            .remove(&lease_id)
            .ok_or_else(|| err::not_found("lease not found"))?;
        Ok(())
    }

    async fn check_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
        now_ms: u64,
    ) -> StoreResult<ReadLease> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        let l = c
            .leases
            .get(&lease_id)
            .ok_or_else(|| err::fenced("read lease is not live"))?;
        if !l.is_live(now_ms) {
            return Err(err::fenced("read lease expired"));
        }
        Ok(l.clone())
    }

    async fn gc_record_versions(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<GcReport> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.state.not_deleted()?;
        let h = logic::record_horizon(&c.state, &c.leases_vec(), now_ms);
        let mut deleted = 0u64;
        for versions in c.records.values_mut() {
            // Superseded versions: a newer version exists at or below the horizon.
            let newest_le_h = versions.range(..=h).next_back().map(|(g, _)| *g);
            if let Some(keep_from) = newest_le_h {
                let old: Vec<u64> = versions.range(..keep_from).map(|(g, _)| *g).collect();
                for g in old {
                    versions.remove(&g);
                    deleted += 1;
                }
                // A tombstone that is the only remaining version and at or below the horizon.
                if versions.len() == 1 && versions.get(&keep_from).is_some_and(|v| v.is_none()) {
                    versions.clear();
                    deleted += 1;
                }
            }
        }
        c.records.retain(|_, v| !v.is_empty());
        c.state.meta.record_gc_floor = c.state.meta.record_gc_floor.max(h);
        Ok(GcReport {
            deleted,
            floor: c.state.meta.record_gc_floor,
            batches: 0,
        })
    }

    async fn gc_bucket_versions(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<GcReport> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.state.not_deleted()?;
        c.settle(now_ms);
        let pinned = logic::pinning_sessions(&c.all_sessions());
        let h = logic::bucket_horizon(&c.state, &c.leases_vec(), &pinned, now_ms);
        let mut deleted = 0u64;
        for per_index in c.buckets.values_mut() {
            for versions in per_index.values_mut() {
                if let Some(keep_from) = versions.range(..=h).next_back().map(|(r, _)| *r) {
                    let old: Vec<u64> = versions.range(..keep_from).map(|(r, _)| *r).collect();
                    for r in old {
                        versions.remove(&r);
                        deleted += 1;
                    }
                }
            }
        }
        c.state.meta.bucket_gc_floor = c.state.meta.bucket_gc_floor.max(h);
        Ok(GcReport {
            deleted,
            floor: c.state.meta.bucket_gc_floor,
            batches: 0,
        })
    }

    async fn register_writer_above(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        floor: u32,
    ) -> StoreResult<u32> {
        let mut st = self.lock()?;
        let k = st.keys.entry((key_id.clone(), key_epoch)).or_default();
        let we = k
            .max_writer
            .max(floor)
            .checked_add(1)
            .ok_or_else(|| err::budget("writer epochs exhausted"))?;
        k.max_writer = we;
        k.writers.insert(we, 0);
        Ok(we)
    }

    async fn reserve_nonces(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        writer_epoch: u32,
        count: u64,
    ) -> StoreResult<NonceLease> {
        let mut st = self.lock()?;
        let k = st
            .keys
            .get_mut(&(key_id.clone(), key_epoch))
            .ok_or_else(|| SecError::invalid(crate::UNKNOWN_NONCE_WRITER))?;
        let next = *k
            .writers
            .get(&writer_epoch)
            .ok_or_else(|| SecError::invalid(crate::UNKNOWN_NONCE_WRITER))?;
        let end = logic::check_reserve(k.used, count, next, &self.cfg)?;
        k.used += count;
        k.writers.insert(writer_epoch, end);
        Ok(NonceLease {
            key_id: key_id.clone(),
            key_epoch,
            writer_epoch,
            next,
            end,
        })
    }

    async fn nonce_usage(&self, key_id: &KeyId, key_epoch: KeyEpoch) -> StoreResult<NonceUsage> {
        let st = self.lock()?;
        let k = st
            .keys
            .get(&(key_id.clone(), key_epoch))
            .cloned()
            .unwrap_or_default();
        Ok(NonceUsage {
            used: k.used,
            limit: self.cfg.nonce_limit_per_key,
            max_writer_epoch: k.max_writer,
        })
    }

    async fn open_session(&self, input: OpenSessionInput) -> StoreResult<SessionGrant> {
        let mut st = self.lock()?;
        let quota = st.check_operation_quota(&input.tenant_id, &self.cfg);
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        c.settle(input.now_ms);
        let (group, prepared) = match &input.kind {
            SessionKind::Recovery {
                original_session_id,
            } => {
                let g = c.group(original_session_id);
                let p = c.group_prepared(&g).map(|o| o.request_digest);
                (g, p)
            }
            _ => (Vec::new(), None),
        };
        if let Some(r) = &input.owner_request {
            logic::check_owner_window(r, input.now_ms)?;
            logic::check_open_replay(c.owner_requests.get(&r.digest), c.open_session())?;
        }
        let plan = logic::plan_open(
            &c.state,
            &input,
            c.open_session(),
            &c.unresolved(),
            &group,
            prepared,
            &self.cfg,
        )?;
        if !plan.existing && logic::open_counts_against_quota(&input.kind) {
            quota?;
        }
        if let (Some(r), Some(request_id)) = (&input.owner_request, &input.request_id) {
            c.owner_requests
                .entry(r.digest)
                .or_insert_with(|| logic::OwnerRecord {
                    use_: logic::OwnerUse::Open(plan.session.session_id),
                    request_id: request_id.clone(),
                    valid_until_ms: r.valid_until_ms,
                });
        }
        if plan.existing {
            return Ok(plan.grant);
        }
        c.state.meta.lease_generation = plan.session.lease_generation;
        c.state.meta.fence = plan.session.fence.0;
        c.sessions.insert(plan.session.session_id, plan.session);
        Ok(plan.grant)
    }

    async fn get_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
    ) -> StoreResult<SessionRecord> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        c.session(session).cloned()
    }

    async fn renew_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        fence: FenceToken,
        ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<SessionRecord> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.expire_due(now_ms);
        let s = c.session(session)?;
        logic::check_live(s, fence, now_ms)?;
        let expires = logic::now_plus(now_ms, ttl_ms, self.cfg.max_session_ttl_ms)?;
        let s = c.sessions.get_mut(session).ok_or_else(SecError::internal)?;
        s.opened_at_ms = now_ms;
        s.expires_at_ms = expires;
        Ok(s.clone())
    }

    async fn record_read_window(&self, input: RecordWindowInput) -> StoreResult<WindowRecord> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        c.expire_due(input.now_ms);
        let s = c.session(&input.session_id)?.clone();
        let prior = match &s.kind {
            SessionKind::Recovery {
                original_session_id,
            } => logic::group_transcript(
                *original_session_id,
                c.group(original_session_id).iter(),
                Some(s.session_id),
            ),
            _ => Vec::new(),
        };
        let decision = logic::plan_window(&c.state, &s, &prior, &input)?;
        let lease = logic::progress_lease(&s, input.now_ms);
        let s = c
            .sessions
            .get_mut(&input.session_id)
            .ok_or_else(SecError::internal)?;
        if let Some((start, expires)) = lease {
            s.opened_at_ms = start;
            s.expires_at_ms = expires;
        }
        match decision {
            WindowDecision::Existing(r) => Ok(r),
            WindowDecision::Insert(stored, r) => {
                s.windows.push(stored);
                s.windows.sort_by_key(|w| w.window.seq);
                Ok(r)
            }
        }
    }

    async fn read_buckets(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        index: &IndexName,
        revision: u64,
        bucket_ids: &[u64],
    ) -> StoreResult<Vec<StoredBucket>> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        c.state.not_deleted()?;
        c.state.require_private()?;
        c.state.check_bucket_revision(revision)?;
        let ids: BTreeSet<u64> = bucket_ids.iter().copied().collect();
        ids.into_iter()
            .map(|id| {
                c.bucket_at(index, id, revision)
                    .ok_or_else(|| err::integrity("bucket version missing"))
            })
            .collect()
    }

    async fn node_hashes(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        index: &IndexName,
        revision: u64,
        bucket_ids: &[u64],
    ) -> StoreResult<Vec<(u64, Digest32)>> {
        let b = self
            .read_buckets(tenant, collection, index, revision, bucket_ids)
            .await?;
        Ok(b.into_iter().map(|b| (b.bucket_id, b.node_hash)).collect())
    }

    async fn load_window(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        seq: u32,
    ) -> StoreResult<ReadWindowResponse> {
        let (window, transcript, baseline, incarnation, layout) = {
            let st = self.lock()?;
            let c = st.coll(tenant, collection)?;
            c.state.not_deleted()?;
            let s = c.session(session)?;
            let w = s
                .windows
                .iter()
                .find(|w| w.window.seq == seq)
                .ok_or_else(|| err::not_found("window not recorded"))?;
            let layouts = index_layouts(&c.state.manifest.manifest)?;
            let layout = find_layout(&layouts, &w.window.index)?.clone();
            let group = match &s.kind {
                SessionKind::Recovery {
                    original_session_id,
                } => c.group(original_session_id),
                _ => Vec::new(),
            };
            (
                w.window.clone(),
                logic::session_transcript(s, &group),
                s.baseline_access_revision,
                c.state.head().incarnation_id,
                layout,
            )
        };
        build_window_response(
            self,
            tenant,
            collection,
            session,
            window,
            &transcript,
            baseline,
            incarnation,
            &layout,
        )
        .await
    }

    async fn prepare_commit(&self, input: PrepareCommitInput) -> StoreResult<OperationRecord> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        c.expire_due(input.now_ms);
        let s = c.session(&input.session_id)?.clone();
        let existing = c.ops.get(&input.binding.request_id).cloned();
        match logic::plan_prepare(&c.state, &s, existing.as_ref(), &input)? {
            None => existing.ok_or_else(SecError::internal),
            Some(op) => {
                c.put_op(op.clone(), input.now_ms)?;
                let s = c
                    .sessions
                    .get_mut(&input.session_id)
                    .ok_or_else(SecError::internal)?;
                s.prepared_request_id = Some(op.request_id.clone());
                s.prepared_request_digest = Some(op.request_digest);
                Ok(op)
            }
        }
    }

    async fn stage_buckets(&self, input: StageInput) -> StoreResult<StageBucketsResponse> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        c.expire_due(input.now_ms);
        let s = c.session(&input.session_id)?.clone();
        let group = c.group_of(&s);
        let transcript = logic::session_transcript(&s, &group);
        let chunk = c
            .chunks
            .get(&(input.session_id, input.index.clone(), input.chunk_seq))
            .copied();
        let staged = c.staged.get(&input.session_id);
        let staged_ids: BTreeSet<u64> = staged
            .map(|m| {
                m.keys()
                    .filter(|(i, _)| *i == input.index)
                    .map(|(_, id)| *id)
                    .collect()
            })
            .unwrap_or_default();
        let decision = logic::plan_stage(&c.state, &s, &transcript, chunk, &staged_ids, &input)?;
        if let Some((start, expires)) = logic::progress_lease(&s, input.now_ms) {
            let s = c
                .sessions
                .get_mut(&input.session_id)
                .ok_or_else(SecError::internal)?;
            s.opened_at_ms = start;
            s.expires_at_ms = expires;
        }
        if let StageDecision::Insert { digest } = decision {
            let m = c.staged.entry(input.session_id).or_default();
            for b in &input.buckets {
                m.insert((input.index.clone(), b.bucket_id), b.clone());
            }
            c.chunks.insert(
                (input.session_id, input.index.clone(), input.chunk_seq),
                digest,
            );
        }
        let total = c.staged.get(&input.session_id).map_or(0, |m| m.len()) as u64;
        Ok(StageBucketsResponse {
            chunk_seq: input.chunk_seq,
            staged_buckets: total,
        })
    }

    async fn commit_private(
        &self,
        input: CommitInput,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        // Exact retries of a committed request return the stored receipt, even after expiry.
        match logic::check_existing(c.ops.get(&input.binding.request_id), &input.request_digest)? {
            Existing::Committed(r) => return Ok(*r),
            Existing::Prepared | Existing::None => {}
        }
        c.expire_due(input.now_ms);
        let s = c.session(&input.binding.session_id)?.clone();
        let group = c.group_of(&s);
        let original_prepared = c.group_prepared(&group).and_then(|o| o.prepared_binding);
        let staged: Vec<IndexedBucket> = c
            .staged
            .get(&s.session_id)
            .map(|m| {
                m.iter()
                    .map(|((i, _), b)| IndexedBucket {
                        index: i.clone(),
                        bucket: b.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let head_rev = c.state.head().access_revision;
        let ctx = logic::CommitCtx {
            coll: &c.state,
            session: &s,
            group: &group,
            original_prepared: original_prepared.as_ref(),
            staged: &staged,
            input: &input,
        };
        let lookup = |i: &IndexName, id: u64| c.bucket_at(i, id, head_rev).map(|b| b.node_hash);
        let plan = logic::plan_commit(&ctx, &lookup, signer)?;
        logic::check_op_overwrite(c.ops.get(&plan.op.request_id), &plan.op)?;
        // Apply (step 8).
        for (index, b) in plan.buckets {
            c.buckets
                .entry(index)
                .or_default()
                .entry(b.bucket_id)
                .or_default()
                .insert(b.write_revision, (b.ciphertext, b.node_hash));
        }
        c.state.head = plan.new_head;
        if c.state.status == CollectionStatus::RecoveryRequired {
            c.state.status = CollectionStatus::Active;
        }
        // Prepared operations of the group that this commit supersedes.
        for g in &group {
            if let Some(r) = &g.prepared_request_id
                && let Some(op) = c.ops.get_mut(r)
                && op.status == OperationStatus::Prepared
            {
                op.status = OperationStatus::Aborted;
            }
            if g.session_id != s.session_id
                && logic::is_group_root_to_resolve(g)
                && let Some(gs) = c.sessions.get_mut(&g.session_id)
            {
                gs.status = SessionStatus::Recovered;
            }
        }
        c.put_op(plan.op, input.now_ms)?;
        if let Some(sess) = c.sessions.get_mut(&s.session_id) {
            sess.status = SessionStatus::Committed;
        }
        c.staged.remove(&s.session_id);
        c.chunks.retain(|(sid, _, _), _| *sid != s.session_id);
        Ok(plan.receipt)
    }

    async fn abort_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        fence: FenceToken,
        now_ms: u64,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<()> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.expire_due(now_ms);
        let s = c.session(session)?.clone();
        logic::plan_abort(&c.state, &s, fence, now_ms)?;
        let mut receipts = Vec::new();
        for op in c.ops.values() {
            if op.session_id == Some(*session) && op.status == OperationStatus::Prepared {
                receipts.push((
                    op.request_id.clone(),
                    logic::abort_receipt(&c.state, op, tenant, now_ms, signer)?,
                ));
            }
        }
        for (rid, receipt) in receipts {
            if let Some(op) = c.ops.get_mut(&rid) {
                op.status = OperationStatus::Aborted;
                op.receipt = Some(receipt);
            }
        }
        if let Some(s) = c.sessions.get_mut(session) {
            s.status = SessionStatus::Aborted;
        }
        c.staged.remove(session);
        c.chunks.retain(|(sid, _, _), _| sid != session);
        Ok(())
    }

    async fn expire_sessions(&self, now_ms: u64) -> StoreResult<u64> {
        let mut st = self.lock()?;
        Ok(st
            .collections
            .values_mut()
            .map(|c| {
                let n = c.expire_due(now_ms);
                c.lift_stale_export_freeze(now_ms);
                n
            })
            .sum())
    }

    async fn abandon_unresolved(&self, input: AbandonInput) -> StoreResult<AbandonOutcome> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        c.settle(input.now_ms);
        logic::check_owner_window(&input.owner_request, input.now_ms)?;
        let taken = c
            .owner_requests
            .values()
            .any(|r| r.use_ == logic::OwnerUse::Abandon && r.request_id == input.request_id);
        if logic::check_abandon_replay(
            c.owner_requests.get(&input.owner_request.digest),
            taken,
            &input,
        )? {
            c.state.not_deleted()?;
            return Ok(AbandonOutcome {
                abandoned: 0,
                status: c.state.status,
                revealed: c
                    .abandon_windows
                    .get(&input.owner_request.digest)
                    .cloned()
                    .unwrap_or_default(),
            });
        }
        let all = c.all_sessions();
        let (ids, status) = logic::plan_abandon(&c.state, &all, &input)?;
        let revealed = logic::abandoned_windows(&all, &ids);
        c.owner_requests.insert(
            input.owner_request.digest,
            logic::OwnerRecord {
                use_: logic::OwnerUse::Abandon,
                request_id: input.request_id.clone(),
                valid_until_ms: input.owner_request.valid_until_ms,
            },
        );
        c.abandon_windows
            .insert(input.owner_request.digest, revealed.clone());
        for id in &ids {
            if let Some(s) = c.sessions.get_mut(id) {
                s.status = SessionStatus::Aborted;
            }
            for op in c.ops.values_mut() {
                if op.session_id == Some(*id) && op.status == OperationStatus::Prepared {
                    op.status = OperationStatus::Aborted;
                }
            }
            c.staged.remove(id);
            c.chunks.retain(|(sid, _, _), _| sid != id);
        }
        c.state.status = status;
        Ok(AbandonOutcome {
            abandoned: ids.len() as u64,
            status,
            revealed,
        })
    }

    async fn set_session_grant_digest(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        grant_digest: Digest32,
    ) -> StoreResult<()> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let s = c
            .sessions
            .get_mut(session)
            .ok_or_else(|| err::not_found("session not found"))?;
        logic::check_grant_digest_update(s, &grant_digest)?;
        s.grant_digest = Some(grant_digest);
        Ok(())
    }

    async fn rotate_manifest(
        &self,
        input: RotateManifestInput,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt> {
        let mut st = self.lock()?;
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        match logic::check_existing(c.ops.get(&input.request_id), &input.request_digest)? {
            Existing::Committed(r) => return Ok(*r),
            Existing::Prepared => return Err(err::pending("operation outcome is pending")),
            Existing::None => {}
        }
        let plan = logic::plan_rotate(&c.state, &input, signer)?;
        c.put_op(plan.op, input.now_ms)?;
        c.state.manifest = plan.manifest;
        c.state.manifest_digest = plan.manifest_digest;
        c.state.policy_digest = plan.policy_digest;
        c.state.head = plan.new_head;
        let _ = plan.new_generation;
        Ok(plan.receipt)
    }

    async fn list_collections_for_gc(
        &self,
        after: Option<CollectionKey>,
        limit: u32,
    ) -> StoreResult<Vec<CollectionKey>> {
        let st = self.lock()?;
        let mut v: Vec<CollectionKey> = st
            .collections
            .iter()
            .filter(|(_, c)| c.state.status != CollectionStatus::Deleted)
            .map(|((t, id), _)| CollectionKey {
                tenant_id: t.clone(),
                collection_id: *id,
            })
            .filter(|k| after.as_ref().is_none_or(|a| k > a))
            .collect();
        v.sort();
        v.truncate(limit as usize);
        Ok(v)
    }

    async fn begin_drop_projection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        now_ms: u64,
    ) -> StoreResult<()> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let g = c
            .projections
            .get(&generation)
            .ok_or_else(|| err::not_found("projection generation not found"))?;
        if matches!(
            g.status,
            ProjectionStatus::Dropping | ProjectionStatus::Dropped
        ) {
            return Ok(());
        }
        let ok = c
            .droppable(now_ms)
            .iter()
            .any(|d| d.generation == generation);
        if !ok {
            return Err(err::unavailable("projection generation is still in use"));
        }
        if let Some(g) = c.projections.get_mut(&generation) {
            g.status = ProjectionStatus::Dropping;
        }
        Ok(())
    }

    async fn get_operation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_id: &RequestId,
    ) -> StoreResult<Option<OperationRecord>> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        Ok(c.ops.get(request_id).cloned())
    }

    async fn ack_operation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_digest: &Digest32,
        checkpoint_commitment: Option<Digest32>,
        _now_ms: u64,
    ) -> StoreResult<OperationRecord> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let op = c
            .ops
            .values()
            .find(|o| o.request_digest == *request_digest)
            .cloned()
            .ok_or_else(|| err::not_found("operation not found"))?;
        let acked_rev = logic::plan_ack(&op, checkpoint_commitment)?;
        let stored = c
            .ops
            .get_mut(&op.request_id)
            .ok_or_else(SecError::internal)?;
        stored.acked = true;
        stored.ack_checkpoint = checkpoint_commitment;
        let out = stored.clone();
        if let Some(r) = acked_rev {
            c.state.meta.acked_access_revision = c.state.meta.acked_access_revision.max(r);
        }
        Ok(out)
    }

    async fn register_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        source_revision: u64,
        now_ms: u64,
    ) -> StoreResult<ProjectionGeneration> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let max = c.projections.keys().next_back().copied();
        let g = logic::plan_register_projection(&c.state, max, source_revision, now_ms)?;
        c.projections.insert(g.generation, g.clone());
        Ok(g)
    }

    async fn mark_projection_ready(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        point_count: u64,
    ) -> StoreResult<ProjectionGeneration> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let g = c
            .projections
            .get(&generation)
            .ok_or_else(|| err::not_found("projection generation not found"))?;
        match logic::plan_ready(g, point_count)? {
            None => Ok(g.clone()),
            Some(new) => {
                c.projections.insert(generation, new.clone());
                Ok(new)
            }
        }
    }

    async fn activate_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        expected_active: Option<u64>,
        _now_ms: u64,
    ) -> StoreResult<ProjectionGeneration> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        if let Some(previous) =
            logic::plan_activate(&c.state, &c.gens(), generation, expected_active)?
        {
            if let Some(p) = previous.and_then(|p| c.projections.get_mut(&p)) {
                p.status = ProjectionStatus::Retired;
            }
            let g = c
                .projections
                .get_mut(&generation)
                .ok_or_else(SecError::internal)?;
            g.status = ProjectionStatus::Active;
            c.state.meta.active_projection_generation = Some(generation);
        }
        c.projections
            .get(&generation)
            .cloned()
            .ok_or_else(SecError::internal)
    }

    async fn list_projection_generations(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<Vec<ProjectionGeneration>> {
        let st = self.lock()?;
        Ok(st.coll(tenant, collection)?.gens())
    }

    async fn get_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
    ) -> StoreResult<Option<ProjectionGeneration>> {
        let st = self.lock()?;
        Ok(st
            .coll(tenant, collection)?
            .projections
            .get(&generation)
            .cloned())
    }

    async fn projection_generation_owner(
        &self,
        collection: &CollectionId,
        generation: u64,
    ) -> StoreResult<Option<GenerationOwner>> {
        let st = self.lock()?;
        Ok(st
            .collections
            .iter()
            .find(|((_, id), _)| id == collection)
            .map(|((t, _), c)| GenerationOwner {
                tenant_id: t.clone(),
                deleted: c.state.status == CollectionStatus::Deleted,
                active: c.state.meta.active_projection_generation,
                generation: c.projections.get(&generation).cloned(),
            }))
    }

    async fn droppable_projection_generations(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<Vec<ProjectionGeneration>> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        Ok(c.droppable(now_ms))
    }

    async fn mark_projection_dropped(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        now_ms: u64,
    ) -> StoreResult<()> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let g = c
            .projections
            .get(&generation)
            .ok_or_else(|| err::not_found("projection generation not found"))?;
        if g.status == ProjectionStatus::Dropped {
            return Ok(());
        }
        let ok = g.status == ProjectionStatus::Dropping
            || c.droppable(now_ms)
                .iter()
                .any(|d| d.generation == generation);
        if !ok {
            return Err(err::unavailable("projection generation is still in use"));
        }
        if let Some(g) = c.projections.get_mut(&generation) {
            g.status = ProjectionStatus::Dropped;
        }
        Ok(())
    }

    async fn claim_outbox(
        &self,
        limit: u32,
        claim_ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<Vec<OutboxItem>> {
        let until = logic::now_plus(now_ms, claim_ttl_ms, self.cfg.max_lease_ttl_ms)?;
        let mut st = self.lock()?;
        let mut out = Vec::new();
        for (id, row) in st.outbox.iter_mut() {
            if out.len() >= limit as usize {
                break;
            }
            let claimable = !row.done && row.claim.is_none_or(|(_, u)| now_ms >= u);
            if !claimable {
                continue;
            }
            let token = Uuid::new_v4();
            row.claim = Some((token, until));
            row.attempts += 1;
            out.push(OutboxItem {
                id: *id,
                tenant_id: row.tenant_id.clone(),
                collection_id: row.collection_id,
                kind: row.kind,
                attempts: row.attempts,
                claim_token: token,
                claimed_until_ms: until,
            });
        }
        Ok(out)
    }

    async fn complete_outbox(&self, id: u64, claim_token: Uuid, now_ms: u64) -> StoreResult<()> {
        let mut st = self.lock()?;
        let row = st
            .outbox
            .get_mut(&id)
            .ok_or_else(|| err::not_found("outbox item not found"))?;
        match row.claim {
            Some((t, _)) if t == claim_token => {
                if !row.done {
                    row.done = true;
                    row.completed_at_ms = Some(now_ms);
                }
                Ok(())
            }
            _ => Err(err::fenced("outbox claim superseded")),
        }
    }

    async fn gc_history(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        retention: Retention,
        now_ms: u64,
    ) -> StoreResult<HistoryGcReport> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        c.settle(now_ms);
        let cutoff = now_ms.saturating_sub(retention.history_ms);
        let mut report = HistoryGcReport::default();

        let before = c.leases.len();
        c.leases.retain(|_, l| l.is_live(now_ms));
        report.leases = (before - c.leases.len()) as u64;

        // Replay keys outlive their acceptance window by the retention: another instance
        // whose clock is behind this one's may still accept the signature.
        let before = c.owner_requests.len();
        c.owner_requests.retain(|_, r| r.valid_until_ms > cutoff);
        report.owner_requests = (before - c.owner_requests.len()) as u64;
        let kept = &c.owner_requests;
        c.abandon_windows.retain(|d, _| kept.contains_key(d));
        let before = c.single_use.len();
        c.single_use.retain(|_, (_, until)| *until > cutoff);
        report.single_use_keys = (before - c.single_use.len()) as u64;

        let head_revision = c.state.head().access_revision;
        for id in logic::collectable_sessions(&c.all_sessions(), cutoff, head_revision) {
            c.sessions.remove(&id);
            c.staged.remove(&id);
            c.chunks.retain(|(s, _, _), _| *s != id);
            report.sessions += 1;
        }

        let doomed: Vec<RequestId> = c
            .ops
            .iter()
            .filter(|(rid, op)| {
                let created = c.op_created.get(*rid).copied().unwrap_or(0);
                let session_exists = op.session_id.is_some_and(|s| c.sessions.contains_key(&s));
                logic::operation_collectable(op, created, session_exists, cutoff)
            })
            .map(|(rid, _)| rid.clone())
            .collect();
        for rid in doomed {
            c.ops.remove(&rid);
            c.op_created.remove(&rid);
            report.operations += 1;
        }

        let before = c.exports.len();
        c.exports
            .retain(|_, p| p.status == ExportStatus::Producing || p.created_at_ms > cutoff);
        report.exports = (before - c.exports.len()) as u64;

        let newest = c.projections.keys().next_back().copied();
        let before = c.projections.len();
        c.projections.retain(|g, p| {
            Some(*g) == newest || p.status != ProjectionStatus::Dropped || p.created_at_ms > cutoff
        });
        report.projection_generations = (before - c.projections.len()) as u64;
        Ok(report)
    }

    async fn gc_outbox(&self, before_ms: u64, limit: u32) -> StoreResult<u64> {
        let mut st = self.lock()?;
        let doomed: Vec<u64> = st
            .outbox
            .iter()
            .filter(|(_, r)| r.done && r.completed_at_ms.is_some_and(|t| t <= before_ms))
            .map(|(id, _)| *id)
            .take(limit as usize)
            .collect();
        for id in &doomed {
            st.outbox.remove(id);
        }
        Ok(doomed.len() as u64)
    }

    async fn create_export(&self, input: CreateExportInput) -> StoreResult<CreatedExport> {
        let mut st = self.lock()?;
        let producing = st
            .tenant(&input.tenant_id)
            .flat_map(|c| c.exports.values().map(move |p| (c, p)))
            .filter(|(c, p)| {
                !logic::export_freeze_is_stale(Some(p), c.leases.get(&p.lease_id), input.now_ms)
            })
            .count() as u64;
        let quota = logic::check_quota(
            producing,
            self.cfg.quotas.max_concurrent_exports,
            logic::EXPORT_QUOTA,
        );
        let c = st.coll_mut(&input.tenant_id, &input.collection_id)?;
        c.settle(input.now_ms);
        let earlier = input.request.as_ref().and_then(|k| {
            c.exports
                .values()
                .find(|p| p.request.as_ref().is_some_and(|(r, _)| *r == k.request_id))
                .cloned()
        });
        let (pin, lease) = match (&earlier, &input.request) {
            (Some(p), Some(k)) => {
                c.state.not_deleted()?;
                let lease = c.leases.get(&p.lease_id);
                match logic::plan_export_retry(&c.state, p, lease, k, input.now_ms)? {
                    logic::ExportRetry::Join => {
                        return Ok(CreatedExport {
                            pin: p.clone(),
                            joined: true,
                        });
                    }
                    logic::ExportRetry::Again => {
                        quota?;
                        logic::plan_export_again(
                            &c.state,
                            &input,
                            p,
                            c.open_exists(),
                            !c.unresolved().is_empty(),
                            &self.cfg,
                        )?
                    }
                }
            }
            _ => {
                if c.exports.contains_key(&input.export_id) {
                    return Err(err::exists("export already exists"));
                }
                quota?;
                logic::plan_export(
                    &c.state,
                    &input,
                    c.open_exists(),
                    !c.unresolved().is_empty(),
                    &self.cfg,
                )?
            }
        };
        if let Some(p) = &earlier {
            c.leases.remove(&p.lease_id);
        }
        if pin.freezes_sessions {
            c.state.status = CollectionStatus::Frozen;
            c.state.meta.frozen_by_export = Some(pin.export_id);
        }
        c.leases.insert(lease.lease_id, lease);
        c.exports.insert(pin.export_id, pin.clone());
        Ok(CreatedExport { pin, joined: false })
    }

    async fn get_export(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
    ) -> StoreResult<ExportPin> {
        let st = self.lock()?;
        st.coll(tenant, collection)?
            .exports
            .get(export_id)
            .cloned()
            .ok_or_else(|| err::not_found("export not found"))
    }

    async fn export_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        cursor: Option<ScanCursor>,
        limit: u32,
        now_ms: u64,
    ) -> StoreResult<ScanPage> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        let pin = c
            .exports
            .get(export_id)
            .ok_or_else(|| err::not_found("export not found"))?;
        logic::check_export_live(pin, c.leases.get(&pin.lease_id), now_ms)?;
        if let Some(cur) = &cursor
            && cur.data_generation != pin.data_generation
        {
            return Err(SecError::invalid("cursor belongs to another revision"));
        }
        if limit == 0 || limit > self.cfg.max_scan_limit {
            return Err(SecError::invalid("limit out of range"));
        }
        Ok(c.scan(pin.data_generation, cursor.as_ref(), limit))
    }

    async fn export_buckets(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        index: &IndexName,
        after: Option<u64>,
        limit: u32,
        now_ms: u64,
    ) -> StoreResult<Vec<StoredBucket>> {
        let st = self.lock()?;
        let c = st.coll(tenant, collection)?;
        let pin = c
            .exports
            .get(export_id)
            .ok_or_else(|| err::not_found("export not found"))?;
        logic::check_export_live(pin, c.leases.get(&pin.lease_id), now_ms)?;
        c.state.require_private()?;
        let layouts = index_layouts(&c.state.manifest.manifest)?;
        find_layout(&layouts, index)?;
        if limit == 0 || limit > self.cfg.max_scan_limit {
            return Err(SecError::invalid("limit out of range"));
        }
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        let Some(per_index) = c.buckets.get(index) else {
            return Ok(Vec::new());
        };
        Ok(per_index
            .range((start, Bound::Unbounded))
            .filter_map(|(id, _)| c.bucket_at(index, *id, pin.access_revision))
            .take(limit as usize)
            .collect())
    }

    async fn finish_export(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        status: ExportStatus,
        _now_ms: u64,
    ) -> StoreResult<ExportPin> {
        let mut st = self.lock()?;
        let c = st.coll_mut(tenant, collection)?;
        let pin = c
            .exports
            .get(export_id)
            .ok_or_else(|| err::not_found("export not found"))?;
        if logic::check_finish(pin, status)? {
            let lease_id = pin.lease_id;
            c.leases.remove(&lease_id);
            if c.state.meta.frozen_by_export == Some(*export_id) {
                c.state.meta.frozen_by_export = None;
                if c.state.status == CollectionStatus::Frozen {
                    c.state.status = CollectionStatus::Active;
                }
            }
            if let Some(p) = c.exports.get_mut(export_id) {
                p.status = status;
            }
        }
        c.exports
            .get(export_id)
            .cloned()
            .ok_or_else(SecError::internal)
    }
}

/// Shared by both stores: answer a recorded window from stored bucket versions.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_window_response<S: StateStore + ?Sized>(
    store: &S,
    tenant: &TenantId,
    collection: &CollectionId,
    session: &SessionId,
    window: RecordedWindow,
    transcript: &[RecordedWindow],
    baseline: u64,
    incarnation: sec_protocol::ids::IncarnationId,
    layout: &crate::layout::IndexLayout,
) -> StoreResult<ReadWindowResponse> {
    let h = layout.params.tree_height;
    let union = merkle::union_of_paths(&window.leaves, h).map_err(SecError::from)?;
    let frontier_ids = merkle::frontier(&union, h);
    // Buckets an earlier window of the same transcript and index already served are elided
    // (spec §14.1): the client keeps their verified ciphertext hashes for the Merkle check.
    // The set depends on the recorded leaves only, which the server already knows, so the
    // response shape still carries nothing beyond the leaves.
    let mut served = std::collections::BTreeSet::new();
    for w in transcript
        .iter()
        .filter(|w| w.seq < window.seq && w.index == window.index)
    {
        served.extend(merkle::union_of_paths(&w.leaves, h).map_err(SecError::from)?);
    }
    let send: Vec<u64> = union
        .iter()
        .copied()
        .filter(|b| !served.contains(b))
        .collect();
    let buckets = if send.is_empty() {
        Vec::new()
    } else {
        store
            .read_buckets(tenant, collection, &window.index, baseline, &send)
            .await?
    };
    let frontier = store
        .node_hashes(tenant, collection, &window.index, baseline, &frontier_ids)
        .await?;
    if buckets.len() != send.len() || frontier.len() != frontier_ids.len() {
        return Err(err::integrity("bucket version missing"));
    }
    Ok(ReadWindowResponse {
        collection_id: *collection,
        incarnation_id: incarnation,
        session_id: *session,
        seq: window.seq,
        index: window.index,
        baseline_revision: baseline,
        window_digest: window.window_digest,
        buckets: buckets.iter().map(StoredBucket::to_wire).collect(),
        frontier: frontier
            .into_iter()
            .map(|(bucket_id, hash)| FrontierHash { bucket_id, hash })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(digest: u8, status: OperationStatus) -> OperationRecord {
        OperationRecord {
            request_id: RequestId::new("r1").expect("id"),
            request_digest: Digest32([digest; 32]),
            operation: sec_protocol::profile::Operation::WriteRecords,
            status,
            session_id: None,
            receipt: None,
            prepared_binding: None,
            acked: false,
            ack_checkpoint: None,
        }
    }

    /// An operation row is only ever overwritten by the same request: another digest under the
    /// same request id is `ReplayConflict` and leaves the row as it was (the PostgreSQL store
    /// refuses the same way instead of silently skipping the update).
    #[test]
    fn put_op_refuses_another_digest() {
        let mut ops = BTreeMap::new();
        let a = op(1, OperationStatus::Prepared);
        assert!(logic::check_op_overwrite(ops.get(&a.request_id), &a).is_ok());
        ops.insert(a.request_id.clone(), a.clone());
        let same = op(1, OperationStatus::Committed);
        assert!(logic::check_op_overwrite(ops.get(&a.request_id), &same).is_ok());
        let other = op(2, OperationStatus::Committed);
        let e = logic::check_op_overwrite(ops.get(&a.request_id), &other).expect_err("refused");
        assert_eq!(e.code, sec_protocol::ErrorCode::ReplayConflict);
    }
}
