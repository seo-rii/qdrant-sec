//! Decision logic shared by [`crate::MemStore`] and [`crate::PgStore`].
//!
//! Each store loads the rows a decision needs (under its lock / inside its transaction), calls
//! a pure function here, and applies the returned plan. Keeping every rule in one place is what
//! makes the two implementations behave identically.

use std::collections::{BTreeMap, BTreeSet};

use sec_crypto::merkle;
use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::head::{RootEntry, SignedStateHead, StateHead};
use sec_protocol::ids::{IndexName, LogicalId, RequestId, SessionId};
use sec_protocol::manifest::{AuthorityRef, SignedManifest};
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::request::{OperationStatus, Receipt, SignedReceipt};
use sec_protocol::wire::{
    BucketWire, CollectionStatus, CollectionView, IndexedBucket, PrivateCommitBinding,
    RecordedWindow, SessionGrant, SessionKind, read_transcript_digest, window_digest,
    writeback_digest,
};
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};

use crate::layout::{IndexLayout, find_layout, index_layouts, window_shape};
use crate::types::*;

/// Everything about one collection that decisions read.
#[derive(Debug, Clone)]
pub(crate) struct CollState {
    pub manifest: SignedManifest,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
    pub status: CollectionStatus,
    pub head: SignedStateHead,
    pub meta: CollectionMeta,
}

impl CollState {
    pub fn view(&self) -> CollectionView {
        CollectionView {
            manifest: self.manifest.clone(),
            manifest_digest: self.manifest_digest,
            policy_digest: self.policy_digest,
            head: self.head.clone(),
            status: self.status,
        }
    }

    pub fn profile(&self) -> Profile {
        self.manifest.manifest.profile
    }

    pub fn is_private(&self) -> bool {
        self.profile().is_private()
    }

    pub fn head(&self) -> &StateHead {
        &self.head.head
    }

    pub fn not_deleted(&self) -> StoreResult<()> {
        if self.status == CollectionStatus::Deleted {
            return Err(err::not_found("collection not found"));
        }
        Ok(())
    }

    pub fn require_private(&self) -> StoreResult<()> {
        if !self.is_private() {
            return Err(err::unsupported("collection has no private index"));
        }
        Ok(())
    }

    /// Access revision at which `data_generation` became current. Non-private writes advance
    /// both counters together; private collections only pin their head generation.
    pub fn access_revision_at(&self, data_generation: u64) -> StoreResult<u64> {
        let h = self.head();
        if data_generation > h.data_generation {
            return Err(SecError::invalid("revision is newer than the head"));
        }
        if self.is_private() {
            if data_generation != h.data_generation {
                return Err(err::stale("private collections pin only the head revision"));
            }
            return Ok(h.access_revision);
        }
        Ok(h.access_revision - (h.data_generation - data_generation))
    }

    pub fn check_record_generation(&self, g: u64) -> StoreResult<()> {
        if g > self.head().data_generation {
            return Err(SecError::invalid("revision is newer than the head"));
        }
        if g < self.meta.record_gc_floor {
            return Err(err::stale("revision is no longer retained"));
        }
        Ok(())
    }

    pub fn check_bucket_revision(&self, r: u64) -> StoreResult<()> {
        if r > self.head().access_revision {
            return Err(SecError::invalid("revision is newer than the head"));
        }
        if r < self.meta.bucket_gc_floor {
            return Err(err::stale("revision is no longer retained"));
        }
        Ok(())
    }
}

pub(crate) fn now_plus(now_ms: u64, ttl_ms: u64, max_ttl_ms: u64) -> StoreResult<u64> {
    if ttl_ms == 0 || ttl_ms > max_ttl_ms {
        return Err(SecError::invalid("ttl out of range"));
    }
    now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| SecError::invalid("ttl out of range"))
}

pub(crate) fn to_i64(v: u64) -> StoreResult<i64> {
    i64::try_from(v).map_err(|_| SecError::invalid("value out of range"))
}

// ---------------------------------------------------------------------------------------------
// Collections
// ---------------------------------------------------------------------------------------------

/// Validate a new collection and build its initial state.
pub(crate) fn plan_create(input: &CreateCollectionInput) -> StoreResult<CollState> {
    let m = &input.manifest.manifest;
    m.validate()?;
    sec_crypto::sign::verify_signed_manifest(&input.manifest).map_err(SecError::from)?;
    let manifest_digest = m.manifest_digest();
    let h = &input.genesis_head.head;
    let genesis = StateHead::genesis(m.collection_id, m.incarnation_id, manifest_digest);
    if *h != genesis {
        return Err(SecError::invalid("initial head must be the genesis head"));
    }
    verify_head_authority(&input.manifest, &input.genesis_head)?;
    Ok(CollState {
        manifest: input.manifest.clone(),
        manifest_digest,
        policy_digest: m.policy_digest(),
        status: CollectionStatus::Active,
        head: input.genesis_head.clone(),
        meta: CollectionMeta {
            created_at_ms: input.now_ms,
            lease_generation: 0,
            fence: 0,
            frozen_by_export: None,
            active_projection_generation: None,
            record_gc_floor: 0,
            bucket_gc_floor: 0,
            acked_access_revision: 0,
            origin_request_id: input.origin_request_id.clone(),
            deleted_at_ms: None,
            delete_request_id: None,
            purged_at_ms: None,
        },
    })
}

/// Genesis head authority. Service-authority collections need the service signature. For
/// owner-authority collections the genesis head is fully determined by the owner-signed
/// manifest (checked above), so the store accepts an owner signature or the service's own
/// attestation (the service signs genesis heads it creates; the first owner-signed head comes
/// from the owner's genesis commit).
fn verify_head_authority(manifest: &SignedManifest, head: &SignedStateHead) -> StoreResult<()> {
    let m = &manifest.manifest;
    match &m.authority {
        AuthorityRef::Owner => Ok(()),
        AuthorityRef::Service { key } => {
            sec_crypto::sign::verify_signed_head(key, head).map_err(SecError::from)
        }
    }
}

/// Administrative status change. Unfreezing a collection that holds an unresolved private
/// session (a session expired after recording reads while the freeze was on) moves it to
/// `recovery_required` instead of `active`: the owner can then recover or abandon, which a
/// freeze refuses (RECOVERY.md §3). Clearing `recovery_required` itself while the session is
/// unresolved is refused.
pub(crate) fn plan_set_status(
    c: &CollState,
    target: CollectionStatus,
    has_unresolved: bool,
) -> StoreResult<CollectionStatus> {
    c.not_deleted()?;
    match target {
        CollectionStatus::Active => {
            if c.meta.frozen_by_export.is_some() {
                return Err(err::unavailable("an export holds the collection frozen"));
            }
            if has_unresolved {
                if c.status == CollectionStatus::Frozen {
                    return Ok(CollectionStatus::RecoveryRequired);
                }
                return Err(err::recovery(
                    "an interrupted private session needs recovery",
                ));
            }
        }
        CollectionStatus::Frozen
        | CollectionStatus::RecoveryRequired
        | CollectionStatus::Deleted => {}
    }
    Ok(target)
}

/// Delete a collection (`request_id`: the delete request, `None` for an administrative status
/// change). Returns `true` for an exact retry of the delete that already happened (same
/// request id): it is answered again, the collection stays deleted. Any other request on a
/// deleted collection is `NotFound`.
pub(crate) fn plan_delete(c: &CollState, request_id: Option<&RequestId>) -> StoreResult<bool> {
    if c.status == CollectionStatus::Deleted {
        if request_id.is_some() && c.meta.delete_request_id.as_ref() == request_id {
            return Ok(true);
        }
        return Err(err::not_found("collection not found"));
    }
    Ok(false)
}

/// Apply a delete to the collection state: `deleted` from `now_ms`, no active projection
/// (every live generation is claimed for dropping by the caller).
pub(crate) fn apply_delete(c: &mut CollState, request_id: Option<&RequestId>, now_ms: u64) {
    c.status = CollectionStatus::Deleted;
    c.meta.deleted_at_ms = Some(now_ms);
    c.meta.delete_request_id = request_id.cloned();
    c.meta.active_projection_generation = None;
}

/// A deleted collection may be purged once every projection generation is dropped and the
/// history retention has passed since the delete.
pub(crate) fn purge_due(
    c: &CollState,
    live_generations: usize,
    retention: &Retention,
    now_ms: u64,
) -> bool {
    c.status == CollectionStatus::Deleted
        && c.meta.purged_at_ms.is_none()
        && live_generations == 0
        && c.meta
            .deleted_at_ms
            .is_some_and(|d| d.saturating_add(retention.history_ms) <= now_ms)
}

// ---------------------------------------------------------------------------------------------
// Operations (idempotency)
// ---------------------------------------------------------------------------------------------

/// Outcome of looking up an existing operation with the same request id.
pub(crate) enum Existing {
    /// No row: execute.
    None,
    /// Exact retry of a committed request: return the stored receipt.
    Committed(Box<SignedReceipt>),
    /// Same request, prepared (private staging): continue executing.
    Prepared,
}

pub(crate) fn check_existing(
    existing: Option<&OperationRecord>,
    digest: &Digest32,
) -> StoreResult<Existing> {
    let Some(op) = existing else {
        return Ok(Existing::None);
    };
    if op.request_digest != *digest {
        return Err(err::replay("request id reused with a different request"));
    }
    match op.status {
        OperationStatus::Committed => op
            .receipt
            .clone()
            .map(|r| Existing::Committed(Box::new(r)))
            .ok_or_else(SecError::internal),
        OperationStatus::Prepared => Ok(Existing::Prepared),
        OperationStatus::Aborted => Err(SecError::new(
            ErrorCode::InvalidArgument,
            "operation was aborted",
        )),
    }
}

/// An operation row may only be overwritten by the same request (same digest): both stores
/// refuse anything else with `ReplayConflict` instead of dropping or clobbering the change.
pub(crate) fn check_op_overwrite(
    existing: Option<&OperationRecord>,
    op: &OperationRecord,
) -> StoreResult<()> {
    match existing {
        Some(e) if e.request_digest != op.request_digest => {
            Err(err::replay("request id reused with a different request"))
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

pub(crate) struct WritePlan {
    pub new_generation: u64,
    pub new_head: SignedStateHead,
    pub receipt: SignedReceipt,
    pub outbox: Option<OutboxKind>,
    pub op: OperationRecord,
}

/// Owner version marks of client_ckks_storage records (SECURITY_MODEL §2.3): every `Put` that
/// carries an owner record version must be above the highest version ever written for its
/// logical id, `marks`. The marks outlive deletes and record version GC, so an old
/// owner-signed record cannot be written back after its id was deleted (a head lookup reports a
/// deleted id as missing). Returns the marks to store, `STALE_REVISION` otherwise.
pub(crate) fn plan_owner_marks(
    marks: &BTreeMap<LogicalId, u64>,
    mutations: &[RecordMutation],
) -> StoreResult<Vec<(LogicalId, u64)>> {
    let mut out = Vec::new();
    for m in mutations {
        if let RecordMutation::Put {
            logical_id,
            content,
        } = m
            && let Some(v) = content.owner_version
        {
            if marks.get(logical_id).is_some_and(|old| v <= *old) {
                return Err(err::stale(
                    "owner record version must be above every version written for this id",
                ));
            }
            out.push((logical_id.clone(), v));
        }
    }
    Ok(out)
}

/// Order-preserving `bigint` form of an owner record version (top bit flipped).
pub(crate) fn owner_mark_to_i64(v: u64) -> i64 {
    (v ^ (1 << 63)) as i64
}

pub(crate) fn owner_mark_from_i64(v: i64) -> u64 {
    (v as u64) ^ (1 << 63)
}

pub(crate) fn plan_write(
    c: &CollState,
    op: &WriteOp,
    signer: &dyn ReceiptSigner,
) -> StoreResult<WritePlan> {
    if op.now_ms > op.expires_at_ms {
        return Err(SecError::invalid("request expired"));
    }
    c.not_deleted()?;
    match c.status {
        CollectionStatus::Frozen => return Err(err::unavailable("collection is frozen")),
        CollectionStatus::RecoveryRequired => {
            return Err(err::recovery("collection requires recovery"));
        }
        _ => {}
    }
    if c.is_private() {
        return Err(err::unsupported(
            "private collections accept bulk load only",
        ));
    }
    let tenant_ok = c.manifest.manifest.tenant_id == op.tenant_id
        && c.manifest.manifest.collection_id == op.collection_id;
    if !tenant_ok {
        return Err(err::not_found("collection not found"));
    }
    let puts = match op.operation {
        Operation::WriteRecords => true,
        Operation::DeleteRecords => false,
        _ => return Err(SecError::invalid("not a record operation")),
    };
    if op.mutations.is_empty() {
        return Err(SecError::invalid("empty batch"));
    }
    if op.mutations.len() > c.manifest.manifest.limits.max_batch_records as usize {
        return Err(err::limit("batch too large"));
    }
    let mut ids = BTreeSet::new();
    for m in &op.mutations {
        if matches!(m, RecordMutation::Put { .. }) != puts {
            return Err(SecError::invalid("mutation kind does not match operation"));
        }
        if !ids.insert(m.logical_id()) {
            return Err(SecError::invalid("duplicate logical id in batch"));
        }
    }
    let h = c.head();
    if let Some(expected) = op.expected_revision
        && expected != h.access_revision
    {
        return Err(err::stale("expected revision does not match the head"));
    }
    if let Some(planned) = op.manifest_digest
        && planned != h.manifest_digest
    {
        return Err(err::stale(
            "the collection's manifest changed since the write was planned",
        ));
    }
    let overflow = || SecError::invalid("revision overflow");
    let new_generation = h.data_generation.checked_add(1).ok_or_else(overflow)?;
    let new_access = h.access_revision.checked_add(1).ok_or_else(overflow)?;
    to_i64(new_access)?;
    let head = StateHead {
        data_generation: new_generation,
        access_revision: new_access,
        last_request_digest: Some(op.request_digest),
        ..h.clone()
    };
    let signature = signer.sign_head(&head)?;
    let receipt = signer.sign_receipt(Receipt {
        tenant_id: op.tenant_id.clone(),
        collection_id: op.collection_id,
        incarnation_id: h.incarnation_id,
        request_id: op.request_id.clone(),
        request_digest: op.request_digest,
        operation: op.operation,
        status: OperationStatus::Committed,
        data_generation: new_generation,
        access_revision: new_access,
        root_set: h.root_set.clone(),
        checkpoint_commitment: h.client_checkpoint_commitment,
        committed_at_unix_ms: op.now_ms,
    })?;
    let outbox =
        (c.profile() == Profile::ManagedPayload).then_some(OutboxKind::RebuildProjection {
            target_revision: new_generation,
        });
    Ok(WritePlan {
        new_generation,
        new_head: SignedStateHead { head, signature },
        op: OperationRecord {
            request_id: op.request_id.clone(),
            request_digest: op.request_digest,
            operation: op.operation,
            status: OperationStatus::Committed,
            session_id: None,
            receipt: Some(receipt.clone()),
            prepared_binding: None,
            acked: false,
            ack_checkpoint: None,
        },
        receipt,
        outbox,
    })
}

/// Managed key rotation: the new service-signed manifest differs from the current one only by a
/// higher `key_epoch`. The head moves to the new manifest digest; both revisions advance (the
/// record set is unchanged, the projection is rebuilt) like any committed write.
pub(crate) struct RotatePlan {
    pub new_generation: u64,
    pub manifest: SignedManifest,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
    pub new_head: SignedStateHead,
    pub receipt: SignedReceipt,
    pub op: OperationRecord,
}

pub(crate) fn plan_rotate(
    c: &CollState,
    input: &RotateManifestInput,
    signer: &dyn ReceiptSigner,
) -> StoreResult<RotatePlan> {
    c.not_deleted()?;
    match c.status {
        CollectionStatus::Frozen => return Err(err::unavailable("collection is frozen")),
        CollectionStatus::RecoveryRequired => {
            return Err(err::recovery("collection requires recovery"));
        }
        _ => {}
    }
    let old = &c.manifest.manifest;
    if old.tenant_id != input.tenant_id || old.collection_id != input.collection_id {
        return Err(err::not_found("collection not found"));
    }
    if old.profile != Profile::ManagedPayload {
        return Err(err::unsupported(
            "key rotation is only available for managed_payload",
        ));
    }
    let AuthorityRef::Service { .. } = &old.authority else {
        return Err(err::unsupported(
            "key rotation needs a service-authority manifest",
        ));
    };
    let new = &input.new_manifest.manifest;
    new.validate()?;
    sec_crypto::sign::verify_signed_manifest(&input.new_manifest).map_err(SecError::from)?;
    if new.key_epoch <= old.key_epoch {
        return Err(SecError::invalid("key epoch must increase"));
    }
    let mut same = new.clone();
    same.key_epoch = old.key_epoch;
    if same != *old || input.new_manifest.signature.key_id != c.manifest.signature.key_id {
        return Err(SecError::invalid(
            "a rotated manifest may only change the key epoch",
        ));
    }
    let h = c.head();
    let overflow = || SecError::invalid("revision overflow");
    let new_generation = h.data_generation.checked_add(1).ok_or_else(overflow)?;
    let new_access = h.access_revision.checked_add(1).ok_or_else(overflow)?;
    to_i64(new_access)?;
    let manifest_digest = new.manifest_digest();
    let head = StateHead {
        manifest_digest,
        data_generation: new_generation,
        access_revision: new_access,
        last_request_digest: Some(input.request_digest),
        ..h.clone()
    };
    let signature = signer.sign_head(&head)?;
    let receipt = signer.sign_receipt(Receipt {
        tenant_id: input.tenant_id.clone(),
        collection_id: input.collection_id,
        incarnation_id: h.incarnation_id,
        request_id: input.request_id.clone(),
        request_digest: input.request_digest,
        operation: Operation::RotateKey,
        status: OperationStatus::Committed,
        data_generation: new_generation,
        access_revision: new_access,
        root_set: h.root_set.clone(),
        checkpoint_commitment: h.client_checkpoint_commitment,
        committed_at_unix_ms: input.now_ms,
    })?;
    Ok(RotatePlan {
        new_generation,
        manifest: input.new_manifest.clone(),
        manifest_digest,
        policy_digest: new.policy_digest(),
        new_head: SignedStateHead { head, signature },
        op: OperationRecord {
            request_id: input.request_id.clone(),
            request_digest: input.request_digest,
            operation: Operation::RotateKey,
            status: OperationStatus::Committed,
            session_id: None,
            receipt: Some(receipt.clone()),
            prepared_binding: None,
            acked: false,
            ack_checkpoint: None,
        },
        receipt,
    })
}

pub(crate) fn check_scan_args(
    c: &CollState,
    g: u64,
    cursor: Option<&ScanCursor>,
    limit: u32,
    max: u32,
) -> StoreResult<()> {
    c.not_deleted()?;
    c.check_record_generation(g)?;
    if let Some(cur) = cursor
        && cur.data_generation != g
    {
        return Err(SecError::invalid("cursor belongs to another revision"));
    }
    if limit == 0 || limit > max {
        return Err(SecError::invalid("limit out of range"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// GC horizons
// ---------------------------------------------------------------------------------------------

pub(crate) fn record_horizon(c: &CollState, leases: &[ReadLease], now_ms: u64) -> u64 {
    leases
        .iter()
        .filter(|l| l.is_live(now_ms))
        .map(|l| l.data_generation)
        .fold(c.head().data_generation, u64::min)
}

pub(crate) fn bucket_horizon(
    c: &CollState,
    leases: &[ReadLease],
    pinned_sessions: &[SessionRecord],
    now_ms: u64,
) -> u64 {
    let base = c.head().access_revision.min(c.meta.acked_access_revision);
    let base = leases
        .iter()
        .filter(|l| l.is_live(now_ms))
        .map(|l| l.access_revision)
        .fold(base, u64::min);
    pinned_sessions
        .iter()
        .map(|s| s.baseline_access_revision)
        .fold(base, u64::min)
}

// ---------------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------------

/// Sessions that pin their baseline: open sessions and unresolved roots (`all` holds every
/// session of one collection).
pub(crate) fn pinning_sessions(all: &[SessionRecord]) -> Vec<SessionRecord> {
    let roots = unresolved_roots(all);
    all.iter()
        .filter(|s| {
            s.status == SessionStatus::Open || roots.iter().any(|r| r.session_id == s.session_id)
        })
        .cloned()
        .collect()
}

/// An expired non-recovery session whose group revealed reads without a commit (spec §15):
/// the session itself recorded a new window, or one of its recovery sessions did (a recovery
/// of an original that recorded no window replays the client's journaled windows as new
/// windows). `group` holds the session's recovery sessions (other sessions are ignored).
pub(crate) fn is_unresolved_root_in(s: &SessionRecord, group: &[SessionRecord]) -> bool {
    s.status == SessionStatus::Expired
        && !matches!(s.kind, SessionKind::Recovery { .. })
        && (s.new_window_count() > 0
            || group.iter().any(|m| {
                matches!(&m.kind, SessionKind::Recovery { original_session_id } if *original_session_id == s.session_id)
                    && m.new_window_count() > 0
            }))
}

/// A session that a recovery open may name as its original (`plan_open`; `group` holds the
/// root's recovery sessions, other sessions are ignored): an unresolved root, or an expired
/// search session whose group committed nothing and recorded no window (the client may have
/// journaled a window the server never recorded: its replay is recorded as new windows under
/// the recovery session).
pub(crate) fn is_recoverable_original(s: &SessionRecord, group: &[SessionRecord]) -> bool {
    is_unresolved_root_in(s, group)
        || (s.status == SessionStatus::Expired
            && s.kind == SessionKind::Search
            && !group.iter().any(|m| {
                m.status == SessionStatus::Committed
                    && (m.session_id == s.session_id
                        || matches!(&m.kind, SessionKind::Recovery { original_session_id } if *original_session_id == s.session_id))
            }))
}

/// A recovery commit resolves its group's root (status `expired`, not a recovery session),
/// whether or not the root itself recorded a window.
pub(crate) fn is_group_root_to_resolve(s: &SessionRecord) -> bool {
    s.status == SessionStatus::Expired && !matches!(s.kind, SessionKind::Recovery { .. })
}

/// Every unresolved root among the sessions of one collection.
pub(crate) fn unresolved_roots(all: &[SessionRecord]) -> Vec<SessionRecord> {
    all.iter()
        .filter(|s| is_unresolved_root_in(s, all))
        .cloned()
        .collect()
}

pub(crate) fn is_due(s: &SessionRecord, now_ms: u64) -> bool {
    s.status == SessionStatus::Open && now_ms >= s.expires_at_ms
}

/// Effects of expiring one session.
pub(crate) struct ExpiryEffect {
    /// The collection must become `recovery_required`.
    pub needs_recovery: bool,
    /// Prepared operations of the session can never commit: abort them.
    pub abort_prepared: bool,
}

pub(crate) fn expiry_effect(s: &SessionRecord) -> ExpiryEffect {
    match s.kind {
        // The group's original stays unresolved; this session's own commit can never happen.
        SessionKind::Recovery { .. } => ExpiryEffect {
            needs_recovery: true,
            abort_prepared: true,
        },
        _ => {
            let reads = s.new_window_count() > 0;
            ExpiryEffect {
                needs_recovery: reads,
                abort_prepared: !reads,
            }
        }
    }
}

/// Sessions of one recovery group: the root and every recovery session that references it.
pub(crate) fn group_transcript<'a>(
    root: SessionId,
    sessions: impl IntoIterator<Item = &'a SessionRecord>,
    exclude: Option<SessionId>,
) -> Vec<RecordedWindow> {
    let mut by_seq: BTreeMap<u32, RecordedWindow> = BTreeMap::new();
    for s in sessions {
        let member = s.session_id == root
            || matches!(&s.kind, SessionKind::Recovery { original_session_id } if *original_session_id == root);
        if !member || Some(s.session_id) == exclude {
            continue;
        }
        for w in s.windows.iter().filter(|w| !w.replay) {
            by_seq
                .entry(w.window.seq)
                .or_insert_with(|| w.window.clone());
        }
    }
    by_seq.into_values().collect()
}

pub(crate) struct OpenPlan {
    pub session: SessionRecord,
    pub grant: SessionGrant,
    /// The session already exists (idempotent re-open): nothing to insert.
    pub existing: bool,
}

/// `open`: the collection's open session, if any; `group`: for a recovery open, every session
/// of the original's group; `original_prepared`: the first prepared request digest of that
/// group.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_open(
    c: &CollState,
    input: &OpenSessionInput,
    open: Option<&SessionRecord>,
    unresolved_roots: &[SessionRecord],
    group: &[SessionRecord],
    original_prepared: Option<Digest32>,
    cfg: &StoreConfig,
) -> StoreResult<OpenPlan> {
    c.not_deleted()?;
    c.require_private()?;
    if c.status == CollectionStatus::Frozen || c.meta.frozen_by_export.is_some() {
        return Err(err::unavailable("collection is frozen"));
    }
    let expires_at_ms = now_plus(input.now_ms, input.ttl_ms, cfg.max_session_ttl_ms)?;
    if c.manifest.manifest.owner_key(&input.owner_key_id).is_none() {
        return Err(SecError::invalid("unknown owner key"));
    }
    let h = c.head();
    let original_commit_digest = match input.kind {
        SessionKind::Recovery { .. } => original_prepared,
        _ => None,
    };
    let recorded = |exclude: Option<SessionId>| match &input.kind {
        SessionKind::Recovery {
            original_session_id,
        } => group_transcript(*original_session_id, group, exclude),
        _ => Vec::new(),
    };
    if let Some(o) = open {
        // Idempotent re-open: the same request (same kind and owner) gets the same session.
        if input.request_id.is_some() && o.request_id == input.request_id {
            // A recovery shares the request id of its original operation: while a session of
            // that operation is still leased, the recovery waits (LEASE_FENCED, retryable).
            if matches!(input.kind, SessionKind::Recovery { .. }) && o.kind != input.kind {
                return Err(err::fenced("the original session is still leased"));
            }
            if o.kind != input.kind || o.owner_key_id != input.owner_key_id {
                return Err(err::replay("request id reused with a different request"));
            }
            if input.now_ms >= o.expires_at_ms {
                return Err(err::fenced("session is not active"));
            }
            let grant = grant_for(c, o, recorded(Some(o.session_id)), original_commit_digest);
            return Ok(OpenPlan {
                session: o.clone(),
                grant,
                existing: true,
            });
        }
        return Err(err::fenced("another session is active"));
    }
    if let Some(expected) = input.expected_baseline
        && expected != h.access_revision
    {
        return Err(err::stale("baseline revision does not match the head"));
    }
    match &input.kind {
        SessionKind::Genesis | SessionKind::Search => {
            if !unresolved_roots.is_empty() || c.status == CollectionStatus::RecoveryRequired {
                return Err(err::recovery(
                    "an interrupted private session needs recovery",
                ));
            }
            let at_genesis = h.access_revision == 0 && h.data_generation == 0;
            if input.kind == SessionKind::Genesis && !at_genesis {
                return Err(err::stale("head is not at genesis"));
            }
            if input.kind == SessionKind::Search && at_genesis {
                return Err(err::stale("index has not been loaded"));
            }
        }
        SessionKind::Recovery {
            original_session_id,
        } => {
            let Some(orig) = group.iter().find(|s| s.session_id == *original_session_id) else {
                return Err(err::not_found("session not found"));
            };
            if !is_recoverable_original(orig, group) {
                return Err(SecError::invalid("session does not need recovery"));
            }
            if let (Some(want), Some(got)) = (&orig.request_id, &input.request_id)
                && want != got
            {
                return Err(SecError::invalid(
                    "recovery must repeat the original request id",
                ));
            }
            if orig.baseline_access_revision != h.access_revision
                || orig.baseline_roots != h.root_set
            {
                return Err(err::integrity("head moved under an unresolved session"));
            }
        }
    }
    let lease_generation = c.meta.lease_generation + 1;
    let fence = c.meta.fence + 1;
    let session_id = SessionId::new_random();
    let session = SessionRecord {
        session_id,
        kind: input.kind.clone(),
        owner_key_id: input.owner_key_id.clone(),
        lease_generation,
        fence: sec_protocol::ids::FenceToken(fence),
        baseline_data_generation: h.data_generation,
        baseline_access_revision: h.access_revision,
        baseline_roots: h.root_set.clone(),
        opened_at_ms: input.now_ms,
        expires_at_ms,
        grant_expires_at_ms: expires_at_ms,
        status: SessionStatus::Open,
        windows: Vec::new(),
        prepared_request_id: None,
        prepared_request_digest: None,
        request_id: input.request_id.clone(),
        grant_digest: None,
    };
    let grant = grant_for(c, &session, recorded(None), original_commit_digest);
    Ok(OpenPlan {
        session,
        grant,
        existing: false,
    })
}

fn grant_for(
    c: &CollState,
    s: &SessionRecord,
    recorded_windows: Vec<RecordedWindow>,
    original_commit_digest: Option<Digest32>,
) -> SessionGrant {
    let h = c.head();
    SessionGrant {
        session_id: s.session_id,
        collection_id: h.collection_id,
        incarnation_id: h.incarnation_id,
        kind: s.kind.clone(),
        lease_generation: s.lease_generation,
        fence: s.fence,
        baseline_revision: s.baseline_access_revision,
        baseline_roots: s.baseline_roots.clone(),
        // Not the current lease end: renewal must not change the grant (its digest is
        // recorded once, and an idempotent re-open must re-sign the same grant).
        expires_at_unix_ms: s.grant_expires_at_ms,
        recorded_windows,
        original_commit_digest,
    }
}

/// The grant digest of a session is set once, right after the service signs its grant; an
/// idempotent re-open re-signs the same grant (Ed25519 is deterministic, and the grant carries
/// the session's `grant_expires_at_ms`, which lease renewal leaves alone), so the same digest
/// is accepted again.
pub(crate) fn check_grant_digest_update(s: &SessionRecord, d: &Digest32) -> StoreResult<()> {
    if s.status != SessionStatus::Open {
        return Err(err::fenced("session is not active"));
    }
    match s.grant_digest {
        Some(old) if old != *d => Err(err::replay("session grant already recorded")),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------
// Abandon
// ---------------------------------------------------------------------------------------------

/// Abandon every unresolved group at `baseline_revision` (owner-authorized by the caller):
/// returns the sessions to mark aborted (roots and their recovery sessions, including one that
/// is still open) and the collection's new status. Any other open session fences the abandon.
pub(crate) fn plan_abandon(
    c: &CollState,
    all: &[SessionRecord],
    input: &AbandonInput,
) -> StoreResult<(Vec<SessionId>, CollectionStatus)> {
    c.not_deleted()?;
    c.require_private()?;
    let roots = unresolved_roots(all);
    let recovers_a_root = |s: &SessionRecord| {
        matches!(&s.kind, SessionKind::Recovery { original_session_id }
            if roots.iter().any(|r| r.session_id == *original_session_id))
    };
    // An open session blocks the abandon, except a recovery of an operation being abandoned:
    // the owner gives that operation up, including the recovery still replaying it (a replay
    // that can never complete would otherwise fence every abandon until its lease ran out).
    if all
        .iter()
        .any(|s| s.status == SessionStatus::Open && !recovers_a_root(s))
    {
        return Err(err::fenced("another session is active"));
    }
    let h = c.head();
    if input.baseline_revision != h.access_revision {
        return Err(err::stale("baseline revision does not match the head"));
    }
    let mut ids = Vec::new();
    for r in &roots {
        ids.push(r.session_id);
        for m in all {
            if matches!(&m.kind, SessionKind::Recovery { original_session_id } if *original_session_id == r.session_id)
                && matches!(m.status, SessionStatus::Expired | SessionStatus::Open)
            {
                ids.push(m.session_id);
            }
        }
    }
    let status = if c.status == CollectionStatus::RecoveryRequired {
        CollectionStatus::Active
    } else {
        c.status
    };
    Ok((ids, status))
}

// ---------------------------------------------------------------------------------------------
// Owner request replay keys (private open / abandon)
// ---------------------------------------------------------------------------------------------

/// Windows recorded by the abandoned sessions `ids` (ascending session, then seq; recovery
/// replays included, since the owner only needs the set of revealed leaves).
pub(crate) fn abandoned_windows(all: &[SessionRecord], ids: &[SessionId]) -> Vec<RecordedWindow> {
    let mut out = Vec::new();
    for id in ids {
        if let Some(s) = all.iter().find(|s| s.session_id == *id) {
            let mut w: Vec<RecordedWindow> = s.windows.iter().map(|w| w.window.clone()).collect();
            w.sort_by_key(|w| w.seq);
            out.extend(w);
        }
    }
    out
}

/// What a consumed owner replay key authorized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnerUse {
    /// The open of this session.
    Open(SessionId),
    Abandon,
}

/// A consumed owner replay key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnerRecord {
    pub use_: OwnerUse,
    pub request_id: RequestId,
    pub valid_until_ms: u64,
}

/// The owner authorization must still be inside its acceptance window (the policy checks the
/// signed expiry with the same bound; the store re-checks it with its own clock reading).
pub(crate) fn check_owner_window(r: &OwnerRequest, now_ms: u64) -> StoreResult<()> {
    if now_ms >= r.valid_until_ms {
        return Err(SecError::invalid("owner authorization expired"));
    }
    Ok(())
}

/// A consumed open key is only accepted again as the idempotent re-open of the session it
/// opened, while that session is open; [`plan_open`] then returns its grant.
pub(crate) fn check_open_replay(
    consumed: Option<&OwnerRecord>,
    open: Option<&SessionRecord>,
) -> StoreResult<()> {
    match consumed {
        None => Ok(()),
        Some(OwnerRecord {
            use_: OwnerUse::Open(sid),
            ..
        }) if open.is_some_and(|o| o.session_id == *sid) => Ok(()),
        Some(_) => Err(err::replay("owner open authorization already used")),
    }
}

/// Outcome of looking up a signed abandon: `true` for an exact retry (answered with
/// `abandoned = 0` and the windows revealed originally, nothing changes); `REPLAY_CONFLICT`
/// when its request id was used by another signed abandon.
pub(crate) fn check_abandon_replay(
    consumed: Option<&OwnerRecord>,
    request_id_taken: bool,
    input: &AbandonInput,
) -> StoreResult<bool> {
    match consumed {
        Some(r) if r.use_ == OwnerUse::Abandon && r.request_id == input.request_id => Ok(true),
        Some(_) => Err(err::replay("owner authorization already used")),
        None if request_id_taken => Err(err::replay(
            "request id reused with a different abandon request",
        )),
        None => Ok(false),
    }
}

// ---------------------------------------------------------------------------------------------
// Single-use keys, query budget and tenant quotas
// ---------------------------------------------------------------------------------------------

/// Largest single-use key (the `single_use_keys.key` bound).
const MAX_SINGLE_USE_KEY: usize = 256;

/// Whether `key` may be consumed, given the row stored under it (its digest and acceptance
/// end). A stored key is free again once its own window ended: the authorization it belonged to
/// is refused as expired by then. `same_ok`: the same digest again is accepted (a request
/// nonce, whose exact retries the operations table has already answered).
pub(crate) fn check_single_use(
    stored: Option<(Digest32, u64)>,
    key: &SingleUseKey,
    same_ok: bool,
    now_ms: u64,
) -> StoreResult<()> {
    if key.key.is_empty() || key.key.len() > MAX_SINGLE_USE_KEY {
        return Err(SecError::invalid("single-use key out of range"));
    }
    match stored {
        Some((d, until)) if now_ms < until && !(same_ok && d == key.digest) => {
            Err(err::replay("single-use request key was already used"))
        }
        _ => Ok(()),
    }
}

/// The query window after charging `queries`: `(window start, used)`. Fixed windows; a clock
/// behind the stored window start keeps charging that window.
pub(crate) fn plan_query_charge(
    usage: Option<(u64, u64)>,
    queries: u32,
    budget: &QueryBudget,
    now_ms: u64,
) -> StoreResult<(u64, u64)> {
    if budget.window_ms == 0 {
        return Err(SecError::invalid("query budget window must be positive"));
    }
    let (start, used) = match usage {
        Some((start, used)) if now_ms < start.saturating_add(budget.window_ms) => (start, used),
        _ => (now_ms, 0),
    };
    let used = used.saturating_add(u64::from(queries));
    if used > budget.max_queries {
        return Err(err::budget(
            "the collection's CKKS query budget is exhausted",
        ));
    }
    Ok((start, used))
}

/// A tenant quota: `count` existing entries and one more must fit under `max`.
pub(crate) fn check_quota(count: u64, max: Option<u64>, what: &'static str) -> StoreResult<()> {
    match max {
        Some(m) if count >= m => Err(err::budget(what)),
        _ => Ok(()),
    }
}

pub(crate) const COLLECTION_QUOTA: &str = "tenant collection quota is exhausted";
pub(crate) const OPERATION_QUOTA: &str = "tenant quota of retained operations is exhausted";
pub(crate) const EXPORT_QUOTA: &str = "tenant quota of concurrent exports is exhausted";

/// Session opens subject to the operation quota: a recovery must always be able to finish.
pub(crate) fn open_counts_against_quota(kind: &SessionKind) -> bool {
    !matches!(kind, SessionKind::Recovery { .. })
}

// ---------------------------------------------------------------------------------------------
// History retention (gc_history)
// ---------------------------------------------------------------------------------------------

/// Sessions `gc_history` may delete (`all`: every session of one collection;
/// `head_access_revision`: the collection head's): every member of a group whose root no
/// recovery open can still name, when no member is open and every member expired at or before
/// `cutoff`. Kept until resolved (a recovery commit or an owner abandon): unresolved roots and
/// their recovery sessions, and an expired windowless search root whose group committed nothing
/// while the head is still at its baseline (`is_recoverable_original`: the client may hold
/// journaled windows the server never recorded; once the head moved, a recovery open of it is
/// refused anyway).
pub(crate) fn collectable_sessions(
    all: &[SessionRecord],
    cutoff: u64,
    head_access_revision: u64,
) -> Vec<SessionId> {
    let mut out = Vec::new();
    for root in all
        .iter()
        .filter(|s| !matches!(s.kind, SessionKind::Recovery { .. }))
    {
        let members: Vec<&SessionRecord> = all
            .iter()
            .filter(|m| {
                m.session_id == root.session_id
                    || matches!(&m.kind, SessionKind::Recovery { original_session_id } if *original_session_id == root.session_id)
            })
            .collect();
        let done = members
            .iter()
            .all(|m| m.status != SessionStatus::Open && m.expires_at_ms <= cutoff);
        let recoverable = is_unresolved_root_in(root, all)
            || (is_recoverable_original(root, all)
                && root.baseline_access_revision == head_access_revision);
        if done && !recoverable {
            out.extend(members.iter().map(|m| m.session_id));
        }
    }
    out
}

/// A committed private operation: its receipt promotes the owner's checkpoint (`plan_ack`).
pub(crate) fn is_private_commit(op: Operation) -> bool {
    matches!(
        op,
        Operation::PrivateBulkLoad | Operation::PrivateCommit | Operation::PrivateRecover
    )
}

/// An operation `gc_history` may delete: created at or before `cutoff`, its session (if any)
/// already deleted, and aborted or a committed operation outside private sessions. Prepared
/// operations are never deleted, and committed private operations (with their compact
/// receipt and request digest) are kept for the collection incarnation's lifetime, acknowledged
/// or not (spec §15): an owner whose ACK response was lost repeats the ACK, and an exact retry
/// of the commit still finds its receipt.
pub(crate) fn operation_collectable(
    op: &OperationRecord,
    created_at_ms: u64,
    session_exists: bool,
    cutoff: u64,
) -> bool {
    created_at_ms <= cutoff
        && !session_exists
        && match op.status {
            OperationStatus::Prepared => false,
            OperationStatus::Aborted => true,
            OperationStatus::Committed => {
                op.session_id.is_none() && !is_private_commit(op.operation)
            }
        }
}

/// The session must be open, unexpired and held with the current fence.
pub(crate) fn check_live(
    s: &SessionRecord,
    fence: sec_protocol::ids::FenceToken,
    now_ms: u64,
) -> StoreResult<()> {
    if s.status != SessionStatus::Open || now_ms >= s.expires_at_ms {
        return Err(err::fenced("session is not active"));
    }
    if s.fence != fence {
        return Err(err::fenced("stale fence"));
    }
    Ok(())
}

/// Lease renewal by progress (spec §15; RECOVERY §3): every read window and stage chunk a
/// live session sends (exact retries included) restarts the session's lease for its own TTL,
/// the one the owner signed into the open (at most `max_session_ttl_ms`). A large search or a
/// long recovery replay therefore never outlives its lease while it makes progress, and a
/// session still dies one TTL after its last request. `opened_at_ms` is the start of the
/// current lease. Returns the new `(opened_at_ms, expires_at_ms)` when the lease moves.
pub(crate) fn progress_lease(s: &SessionRecord, now_ms: u64) -> Option<(u64, u64)> {
    let ttl = s.expires_at_ms.saturating_sub(s.opened_at_ms);
    let expires = now_ms.saturating_add(ttl);
    (s.status == SessionStatus::Open && now_ms < s.expires_at_ms && expires > s.expires_at_ms)
        .then_some((now_ms, expires))
}

pub(crate) enum WindowDecision {
    /// Exact retry of an already recorded window.
    Existing(WindowRecord),
    /// New row to insert.
    Insert(StoredWindow, WindowRecord),
}

/// `prior`: for recovery sessions, the group transcript recorded before this session.
pub(crate) fn plan_window(
    c: &CollState,
    s: &SessionRecord,
    prior: &[RecordedWindow],
    input: &RecordWindowInput,
) -> StoreResult<WindowDecision> {
    c.not_deleted()?;
    c.require_private()?;
    check_live(s, input.fence, input.now_ms)?;
    let h = c.head();
    let record = |window: RecordedWindow, repeated: bool| WindowRecord {
        window,
        incarnation_id: h.incarnation_id,
        baseline_revision: s.baseline_access_revision,
        repeated,
    };
    if s.kind == SessionKind::Genesis {
        return Err(err::budget("genesis sessions read no windows"));
    }
    // Window digests bind the session that started the operation: a recovery session re-reads
    // (and continues) the original operation's transcript, so its windows carry the original
    // session id exactly like the client journal (sec-private-index) computes them.
    let digest_session = match &s.kind {
        SessionKind::Recovery {
            original_session_id,
        } => *original_session_id,
        _ => s.session_id,
    };
    let digest = window_digest(
        &input.collection_id,
        &digest_session,
        input.seq,
        &input.index,
        &input.leaves,
    );
    if let Some(w) = s.windows.iter().find(|w| w.window.seq == input.seq) {
        if w.window.window_digest == digest {
            return Ok(WindowDecision::Existing(record(w.window.clone(), true)));
        }
        return Err(err::replay("window sequence already recorded differently"));
    }
    let window = RecordedWindow {
        seq: input.seq,
        index: input.index.clone(),
        leaves: input.leaves.clone(),
        window_digest: digest,
    };
    let is_recovery = matches!(s.kind, SessionKind::Recovery { .. });
    if is_recovery && (input.seq as usize) < prior.len() {
        let orig = &prior[input.seq as usize];
        if orig.seq != input.seq || orig.index != input.index || orig.leaves != input.leaves {
            return Err(err::replay(
                "recovery window differs from the recorded window",
            ));
        }
        let stored = StoredWindow {
            window: window.clone(),
            replay: true,
            recorded_at_ms: input.now_ms,
        };
        return Ok(WindowDecision::Insert(stored, record(window, true)));
    }
    let base = if is_recovery { prior.len() } else { 0 };
    let next = base + s.new_window_count();
    if input.seq as usize != next {
        return Err(SecError::invalid("read window out of order"));
    }
    let budget = &c
        .manifest
        .manifest
        .private_index
        .as_ref()
        .ok_or_else(SecError::internal)?
        .budget;
    let (index, count) = window_shape(budget, input.seq)?;
    if input.index.as_str() != index {
        return Err(SecError::invalid("unexpected index for this window"));
    }
    if input.leaves.len() != count as usize {
        return Err(SecError::invalid("unexpected number of leaves"));
    }
    let layouts = index_layouts(&c.manifest.manifest)?;
    let layout = find_layout(&layouts, &input.index)?;
    if input
        .leaves
        .iter()
        .any(|l| *l >= layout.params.leaf_count())
    {
        return Err(SecError::invalid("leaf out of range"));
    }
    let stored = StoredWindow {
        window: window.clone(),
        replay: false,
        recorded_at_ms: input.now_ms,
    };
    Ok(WindowDecision::Insert(stored, record(window, false)))
}

/// The full transcript a session would commit: own windows (search) or the group's (recovery).
pub(crate) fn session_transcript(
    s: &SessionRecord,
    group: &[SessionRecord],
) -> Vec<RecordedWindow> {
    match &s.kind {
        SessionKind::Recovery {
            original_session_id,
        } => {
            let mut all: Vec<SessionRecord> = group
                .iter()
                .filter(|g| g.session_id != s.session_id)
                .cloned()
                .collect();
            all.push(s.clone());
            group_transcript(*original_session_id, &all, None)
        }
        _ => {
            let mut v: Vec<RecordedWindow> = s
                .windows
                .iter()
                .filter(|w| !w.replay)
                .map(|w| w.window.clone())
                .collect();
            v.sort_by_key(|w| w.seq);
            v
        }
    }
}

/// Bucket ids a session may write, per index (`None` = every bucket, genesis).
fn allowed_ids(
    kind: &SessionKind,
    layouts: &[IndexLayout],
    transcript: &[RecordedWindow],
) -> StoreResult<BTreeMap<IndexName, Option<BTreeSet<u64>>>> {
    let mut out = BTreeMap::new();
    for l in layouts {
        if *kind == SessionKind::Genesis {
            out.insert(l.index.clone(), None);
            continue;
        }
        let leaves: Vec<u64> = transcript
            .iter()
            .filter(|w| w.index == l.index)
            .flat_map(|w| w.leaves.iter().copied())
            .collect();
        let union =
            merkle::union_of_paths(&leaves, l.params.tree_height).map_err(SecError::from)?;
        out.insert(l.index.clone(), Some(union.into_iter().collect()));
    }
    Ok(out)
}

pub(crate) fn chunk_digest(index: &IndexName, buckets: &[BucketWire]) -> Digest32 {
    let mut w = CanonicalWriter::nested();
    w.str(index.as_str()).list(buckets.iter(), |w, b| {
        w.u64(b.bucket_id)
            .u64(b.write_revision)
            .digest(&sha256(&b.ciphertext));
    });
    w.digest_sha256()
}

pub(crate) enum StageDecision {
    Existing,
    Insert { digest: Digest32 },
}

/// `chunk`: digest already recorded for `(index, chunk_seq)`; `staged_ids`: bucket ids of this
/// index already staged by the session.
pub(crate) fn plan_stage(
    c: &CollState,
    s: &SessionRecord,
    transcript: &[RecordedWindow],
    chunk: Option<Digest32>,
    staged_ids: &BTreeSet<u64>,
    input: &StageInput,
) -> StoreResult<StageDecision> {
    c.not_deleted()?;
    c.require_private()?;
    check_live(s, input.fence, input.now_ms)?;
    let digest = chunk_digest(&input.index, &input.buckets);
    if let Some(d) = chunk {
        if d == digest {
            return Ok(StageDecision::Existing);
        }
        return Err(err::replay("chunk already staged differently"));
    }
    if input.buckets.is_empty() {
        return Err(SecError::invalid("empty chunk"));
    }
    let layouts = index_layouts(&c.manifest.manifest)?;
    let layout = find_layout(&layouts, &input.index)?;
    let allowed = allowed_ids(&s.kind, &layouts, transcript)?;
    let allowed = allowed.get(&input.index).ok_or_else(SecError::internal)?;
    let new_rev = s.baseline_access_revision + 1;
    let mut seen = BTreeSet::new();
    for b in &input.buckets {
        check_bucket_shape(layout, b, new_rev)?;
        if let Some(set) = allowed
            && !set.contains(&b.bucket_id)
        {
            return Err(err::integrity("bucket is outside the read paths"));
        }
        if !seen.insert(b.bucket_id) || staged_ids.contains(&b.bucket_id) {
            return Err(SecError::invalid("bucket staged twice"));
        }
    }
    Ok(StageDecision::Insert { digest })
}

fn check_bucket_shape(layout: &IndexLayout, b: &BucketWire, new_rev: u64) -> StoreResult<()> {
    if b.bucket_id >= layout.params.bucket_count() {
        return Err(SecError::invalid("bucket id out of range"));
    }
    if b.write_revision != new_rev {
        return Err(SecError::invalid(
            "bucket write revision must be the new revision",
        ));
    }
    if b.ciphertext.len() != layout.bucket_ciphertext_len {
        return Err(SecError::invalid("bucket ciphertext has the wrong size"));
    }
    Ok(())
}

pub(crate) fn op_for_kind(kind: &SessionKind) -> Operation {
    match kind {
        SessionKind::Genesis => Operation::PrivateBulkLoad,
        SessionKind::Search => Operation::PrivateCommit,
        SessionKind::Recovery { .. } => Operation::PrivateRecover,
    }
}

fn check_binding_session(
    c: &CollState,
    s: &SessionRecord,
    b: &PrivateCommitBinding,
    tenant: &sec_protocol::ids::TenantId,
    collection: &sec_protocol::ids::CollectionId,
) -> StoreResult<()> {
    let h = c.head();
    if b.tenant_id != *tenant
        || b.collection_id != *collection
        || c.manifest.manifest.tenant_id != *tenant
    {
        return Err(SecError::invalid("binding names another collection"));
    }
    if b.incarnation_id != h.incarnation_id {
        return Err(SecError::new(
            ErrorCode::ContextMismatch,
            "binding names another incarnation",
        ));
    }
    if b.session_id != s.session_id
        || b.lease_generation != s.lease_generation
        || b.fence != s.fence
    {
        return Err(err::fenced("binding does not match the session lease"));
    }
    if b.kind != s.kind {
        return Err(SecError::invalid("binding kind does not match the session"));
    }
    // The commit belongs to the request that opened the session (a recovery session carries
    // the request id of its group's original session).
    if let Some(rid) = &s.request_id
        && b.request_id != *rid
    {
        return Err(SecError::invalid(
            "binding request id does not match the session",
        ));
    }
    Ok(())
}

pub(crate) fn plan_prepare(
    c: &CollState,
    s: &SessionRecord,
    existing: Option<&OperationRecord>,
    input: &PrepareCommitInput,
) -> StoreResult<Option<OperationRecord>> {
    c.not_deleted()?;
    c.require_private()?;
    check_live(s, input.fence, input.now_ms)?;
    check_binding_session(c, s, &input.binding, &input.tenant_id, &input.collection_id)?;
    match check_existing(existing, &input.request_digest)? {
        Existing::None => {}
        // Already prepared (or committed) with these exact bytes.
        Existing::Prepared | Existing::Committed(_) => return Ok(None),
    }
    if let Some(d) = s.prepared_request_digest
        && d != input.request_digest
    {
        return Err(err::replay("session already prepared a different commit"));
    }
    Ok(Some(OperationRecord {
        request_id: input.binding.request_id.clone(),
        request_digest: input.request_digest,
        operation: op_for_kind(&s.kind),
        status: OperationStatus::Prepared,
        session_id: Some(s.session_id),
        receipt: None,
        prepared_binding: Some(input.binding.clone()),
        acked: false,
        ack_checkpoint: None,
    }))
}

/// Everything [`plan_commit`] reads.
pub(crate) struct CommitCtx<'a> {
    pub coll: &'a CollState,
    pub session: &'a SessionRecord,
    pub group: &'a [SessionRecord],
    /// Prepared binding of the recovery group's original operation (recovery only).
    pub original_prepared: Option<&'a PrivateCommitBinding>,
    pub staged: &'a [IndexedBucket],
    pub input: &'a CommitInput,
}

pub(crate) struct CommitPlan {
    pub buckets: Vec<(IndexName, StoredBucket)>,
    pub new_head: SignedStateHead,
    pub receipt: SignedReceipt,
    pub op: OperationRecord,
}

/// Bucket ids whose stored node hashes a commit needs: the frontier of each written set.
pub(crate) fn commit_frontier(
    c: &CollState,
    staged: &[IndexedBucket],
    inline: &[IndexedBucket],
) -> StoreResult<Vec<(IndexName, Vec<u64>)>> {
    let layouts = index_layouts(&c.manifest.manifest)?;
    let mut out = Vec::new();
    for l in &layouts {
        let ids: BTreeSet<u64> = staged
            .iter()
            .chain(inline)
            .filter(|b| b.index == l.index)
            .map(|b| b.bucket.bucket_id)
            .filter(|id| *id < l.params.bucket_count())
            .collect();
        let ids: Vec<u64> = ids.into_iter().collect();
        out.push((
            l.index.clone(),
            merkle::frontier(&ids, l.params.tree_height),
        ));
    }
    Ok(out)
}

/// Design §12.5 checks 1–7; returns what step 8 writes. `stored_hash` returns the node hash of
/// the latest bucket version at the head being replaced.
pub(crate) fn plan_commit(
    ctx: &CommitCtx<'_>,
    stored_hash: &dyn Fn(&IndexName, u64) -> Option<Digest32>,
    signer: &dyn ReceiptSigner,
) -> StoreResult<CommitPlan> {
    let c = ctx.coll;
    let s = ctx.session;
    let input = ctx.input;
    let b = &input.binding;
    c.not_deleted()?;
    c.require_private()?;
    // 1. Session active, fence current, not expired.
    check_live(s, b.fence, input.now_ms)?;
    // 2. Binding identity.
    check_binding_session(c, s, b, &input.tenant_id, &input.collection_id)?;
    if let Some(d) = s.prepared_request_digest
        && d != input.request_digest
    {
        return Err(err::replay("session prepared a different commit"));
    }
    // 7 (signatures first: cheap and rejects forgeries before any other work).
    let m = &c.manifest.manifest;
    let key = m
        .owner_key(&s.owner_key_id)
        .ok_or_else(|| SecError::new(ErrorCode::SignatureInvalid, "signature invalid"))?;
    sec_crypto::sign::verify_private_commit(key, b, &input.binding_signature)
        .map_err(SecError::from)?;
    sec_crypto::sign::verify_signed_head(key, &input.new_head).map_err(SecError::from)?;
    // 3. Revisions and roots.
    let h = c.head();
    if b.old_access_revision != h.access_revision || b.old_root_set != h.root_set {
        return Err(err::stale("commit is based on another head"));
    }
    let new_ar = h
        .access_revision
        .checked_add(1)
        .ok_or_else(|| SecError::invalid("revision overflow"))?;
    if b.new_access_revision != new_ar {
        return Err(SecError::invalid("new access revision must be old + 1"));
    }
    match s.kind {
        SessionKind::Genesis => {
            if h.access_revision != 0 || h.data_generation != 0 {
                return Err(err::stale("head is not at genesis"));
            }
            if b.new_data_generation != 1 {
                return Err(SecError::invalid("bulk load must create data generation 1"));
            }
        }
        _ => {
            if b.new_data_generation != h.data_generation {
                return Err(SecError::invalid("search commits keep the data generation"));
            }
        }
    }
    // 4. Transcript.
    let budget = &m
        .private_index
        .as_ref()
        .ok_or_else(SecError::internal)?
        .budget;
    let transcript = session_transcript(s, ctx.group);
    match s.kind {
        SessionKind::Genesis => {
            if !transcript.is_empty() {
                return Err(SecError::invalid("genesis sessions read no windows"));
            }
        }
        _ => {
            if transcript.len() != budget.total_windows() as usize {
                return Err(SecError::invalid("read transcript is incomplete"));
            }
            for (i, w) in transcript.iter().enumerate() {
                let (index, count) = window_shape(budget, i as u32)?;
                if w.seq as usize != i
                    || w.index.as_str() != index
                    || w.leaves.len() != count as usize
                {
                    return Err(err::integrity("read transcript has the wrong shape"));
                }
            }
        }
    }
    let digests: Vec<Digest32> = transcript.iter().map(|w| w.window_digest).collect();
    if read_transcript_digest(&digests) != b.read_transcript_digest {
        return Err(err::integrity("read transcript digest mismatch"));
    }
    match (&s.kind, b.recovery_grant_digest) {
        (SessionKind::Recovery { .. }, None) => {
            return Err(SecError::invalid(
                "recovery commit must reference its grant",
            ));
        }
        (SessionKind::Recovery { .. }, Some(g)) => {
            // The commit must reference the grant this service signed for the session. The
            // service records the digest before it hands the grant out, so a session without
            // one never gave a grant to anybody (a crash between the two steps): refuse until
            // the owner's idempotent re-open records it.
            match s.grant_digest {
                Some(expected) if expected == g => {}
                Some(_) => {
                    return Err(err::integrity("recovery commit references another grant"));
                }
                None => {
                    return Err(err::fenced("recovery session grant was never issued"));
                }
            }
            if let Some(p) = ctx.original_prepared
                && (p.writeback_digest != b.writeback_digest
                    || p.new_root_set != b.new_root_set
                    || p.checkpoint_commitment != b.checkpoint_commitment
                    || p.read_transcript_digest != b.read_transcript_digest)
            {
                return Err(err::replay(
                    "recovery commit differs from the prepared commit",
                ));
            }
        }
        (_, Some(_)) => return Err(SecError::invalid("unexpected recovery grant")),
        (_, None) => {}
    }
    // 5. Writeback set == read paths (genesis: every bucket), fixed sizes, new revision.
    let layouts = index_layouts(m)?;
    let allowed = allowed_ids(&s.kind, &layouts, &transcript)?;
    let mut by_index: BTreeMap<IndexName, BTreeMap<u64, &BucketWire>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    for ib in ctx.staged.iter().chain(&input.inline_buckets) {
        let layout = find_layout(&layouts, &ib.index)?;
        check_bucket_shape(layout, &ib.bucket, new_ar)?;
        total_bytes += ib.bucket.ciphertext.len() as u64;
        let entry = by_index.entry(ib.index.clone()).or_default();
        if entry.insert(ib.bucket.bucket_id, &ib.bucket).is_some() {
            return Err(SecError::invalid("bucket written twice"));
        }
    }
    if s.kind != SessionKind::Genesis && total_bytes > u64::from(m.limits.private_writeback_bytes) {
        return Err(err::limit("writeback too large"));
    }
    for l in &layouts {
        let got: BTreeSet<u64> = by_index
            .get(&l.index)
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default();
        let ok = match allowed.get(&l.index).ok_or_else(SecError::internal)? {
            None => got.len() as u64 == l.params.bucket_count(),
            Some(expected) => got == *expected,
        };
        if !ok {
            return Err(err::integrity(
                "writeback set does not match the read paths",
            ));
        }
    }
    // 6. Writeback digest and server-side root recomputation from stored node hashes.
    let entries: Vec<(IndexName, u64, Digest32)> = by_index
        .iter()
        .flat_map(|(i, m)| {
            m.values()
                .map(move |b| (i.clone(), b.bucket_id, sha256(&b.ciphertext)))
        })
        .collect();
    if writeback_digest(&entries) != b.writeback_digest {
        return Err(err::integrity("writeback digest mismatch"));
    }
    let mut new_roots = Vec::new();
    let mut out_buckets = Vec::new();
    for l in &layouts {
        let written: Vec<&BucketWire> = by_index
            .get(&l.index)
            .map(|m| m.values().copied().collect())
            .unwrap_or_default();
        let update = if s.kind == SessionKind::Genesis {
            merkle::full_tree(&l.index, l.params.tree_height, &written)
        } else {
            merkle::recompute_root_with_updates(&l.index, l.params.tree_height, &written, |id| {
                stored_hash(&l.index, id)
            })
        }
        .map_err(SecError::from)?;
        let hashes: BTreeMap<u64, Digest32> = update.node_hashes.iter().copied().collect();
        for bw in &written {
            out_buckets.push((
                l.index.clone(),
                StoredBucket {
                    bucket_id: bw.bucket_id,
                    write_revision: bw.write_revision,
                    ciphertext: bw.ciphertext.clone(),
                    node_hash: *hashes.get(&bw.bucket_id).ok_or_else(SecError::internal)?,
                },
            ));
        }
        new_roots.push(RootEntry {
            index: l.index.clone(),
            root: update.root,
        });
    }
    if new_roots != b.new_root_set {
        return Err(err::integrity("new root set does not match the writeback"));
    }
    // 7. New head fields.
    let expected_head = StateHead {
        collection_id: h.collection_id,
        incarnation_id: h.incarnation_id,
        manifest_digest: h.manifest_digest,
        data_generation: b.new_data_generation,
        access_revision: new_ar,
        root_set: new_roots.clone(),
        client_checkpoint_commitment: Some(b.checkpoint_commitment),
        last_request_digest: Some(input.request_digest),
    };
    if input.new_head.head != expected_head {
        return Err(err::integrity("new head does not match the commit"));
    }
    let operation = op_for_kind(&s.kind);
    let receipt = signer.sign_receipt(Receipt {
        tenant_id: input.tenant_id.clone(),
        collection_id: input.collection_id,
        incarnation_id: h.incarnation_id,
        request_id: b.request_id.clone(),
        request_digest: input.request_digest,
        operation,
        status: OperationStatus::Committed,
        data_generation: b.new_data_generation,
        access_revision: new_ar,
        root_set: new_roots,
        checkpoint_commitment: Some(b.checkpoint_commitment),
        committed_at_unix_ms: input.now_ms,
    })?;
    Ok(CommitPlan {
        buckets: out_buckets,
        new_head: input.new_head.clone(),
        op: OperationRecord {
            request_id: b.request_id.clone(),
            request_digest: input.request_digest,
            operation,
            status: OperationStatus::Committed,
            session_id: Some(s.session_id),
            receipt: Some(receipt.clone()),
            prepared_binding: Some(b.clone()),
            acked: false,
            ack_checkpoint: None,
        },
        receipt,
    })
}

/// Aborted receipt for a prepared operation of an aborted session (abort evidence, spec §15).
pub(crate) fn abort_receipt(
    c: &CollState,
    op: &OperationRecord,
    tenant: &sec_protocol::ids::TenantId,
    now_ms: u64,
    signer: &dyn ReceiptSigner,
) -> StoreResult<SignedReceipt> {
    let h = c.head();
    signer.sign_receipt(Receipt {
        tenant_id: tenant.clone(),
        collection_id: h.collection_id,
        incarnation_id: h.incarnation_id,
        request_id: op.request_id.clone(),
        request_digest: op.request_digest,
        operation: op.operation,
        status: OperationStatus::Aborted,
        data_generation: h.data_generation,
        access_revision: h.access_revision,
        root_set: h.root_set.clone(),
        checkpoint_commitment: h.client_checkpoint_commitment,
        committed_at_unix_ms: now_ms,
    })
}

pub(crate) fn plan_abort(
    c: &CollState,
    s: &SessionRecord,
    fence: sec_protocol::ids::FenceToken,
    now_ms: u64,
) -> StoreResult<()> {
    c.not_deleted()?;
    c.require_private()?;
    check_live(s, fence, now_ms)?;
    if s.new_window_count() > 0 {
        return Err(err::recovery(
            "reads were revealed; the operation must be completed",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Ack
// ---------------------------------------------------------------------------------------------

/// Returns the access revision to record as acknowledged (private commits only).
pub(crate) fn plan_ack(
    op: &OperationRecord,
    checkpoint: Option<Digest32>,
) -> StoreResult<Option<u64>> {
    match op.status {
        OperationStatus::Prepared => return Err(err::pending("operation outcome is pending")),
        OperationStatus::Aborted => return Err(SecError::invalid("operation was aborted")),
        OperationStatus::Committed => {}
    }
    let receipt = op.receipt.as_ref().ok_or_else(SecError::internal)?;
    match (receipt.receipt.checkpoint_commitment, checkpoint) {
        (Some(a), Some(b)) if a == b => {}
        (Some(_), Some(_)) => {
            return Err(err::integrity(
                "checkpoint does not match the committed receipt",
            ));
        }
        (Some(_), None) => return Err(SecError::invalid("checkpoint commitment required")),
        (None, Some(_)) => return Err(SecError::invalid("operation has no checkpoint")),
        (None, None) => {}
    }
    if op.acked && op.ack_checkpoint != checkpoint {
        return Err(err::integrity(
            "operation acknowledged with another checkpoint",
        ));
    }
    Ok(is_private_commit(op.operation).then_some(receipt.receipt.access_revision))
}

// ---------------------------------------------------------------------------------------------
// Projections
// ---------------------------------------------------------------------------------------------

pub(crate) fn plan_register_projection(
    c: &CollState,
    max_generation: Option<u64>,
    source_revision: u64,
    now_ms: u64,
) -> StoreResult<ProjectionGeneration> {
    c.not_deleted()?;
    if c.profile() == Profile::PrivateAnnIdsHidden {
        return Err(err::unsupported(
            "ids_hidden collections have no projection",
        ));
    }
    if source_revision > c.head().data_generation {
        return Err(SecError::invalid("source revision is newer than the head"));
    }
    let generation = max_generation.unwrap_or(0) + 1;
    to_i64(generation)?;
    Ok(ProjectionGeneration {
        generation,
        source_revision,
        status: ProjectionStatus::Building,
        point_count: None,
        created_at_ms: now_ms,
    })
}

pub(crate) fn plan_ready(
    g: &ProjectionGeneration,
    point_count: u64,
) -> StoreResult<Option<ProjectionGeneration>> {
    to_i64(point_count)?;
    match g.status {
        ProjectionStatus::Building => Ok(Some(ProjectionGeneration {
            status: ProjectionStatus::Ready,
            point_count: Some(point_count),
            ..g.clone()
        })),
        ProjectionStatus::Ready | ProjectionStatus::Active
            if g.point_count == Some(point_count) =>
        {
            Ok(None)
        }
        _ => Err(SecError::invalid("projection generation is not building")),
    }
}

/// Returns `(new active, previous active to retire)` or `None` when already active.
pub(crate) fn plan_activate(
    c: &CollState,
    gens: &[ProjectionGeneration],
    generation: u64,
    expected_active: Option<u64>,
) -> StoreResult<Option<Option<u64>>> {
    c.not_deleted()?;
    let g = gens
        .iter()
        .find(|g| g.generation == generation)
        .ok_or_else(|| err::not_found("projection generation not found"))?;
    let current = c.meta.active_projection_generation;
    if g.status == ProjectionStatus::Active && current == Some(generation) {
        return Ok(None);
    }
    if current != expected_active {
        return Err(err::stale("active projection generation changed"));
    }
    if g.status != ProjectionStatus::Ready {
        return Err(SecError::invalid("projection generation is not ready"));
    }
    if let Some(a) = current {
        let active = gens
            .iter()
            .find(|x| x.generation == a)
            .ok_or_else(SecError::internal)?;
        if generation <= a || g.source_revision < active.source_revision {
            return Err(err::stale("cannot activate an older projection generation"));
        }
    }
    Ok(Some(current))
}

/// Generations that may be claimed for deletion from Qdrant: retired ones, and losers (a
/// `building`/`ready` generation older than the active one can never be activated: its build
/// lost, or its builder died before activation), unless a live projection lease holds them.
pub(crate) fn droppable(
    gens: &[ProjectionGeneration],
    active: Option<u64>,
    leases: &[ReadLease],
    now_ms: u64,
) -> Vec<ProjectionGeneration> {
    gens.iter()
        .filter(|g| match g.status {
            ProjectionStatus::Retired => true,
            ProjectionStatus::Building | ProjectionStatus::Ready => {
                active.is_some_and(|a| g.generation < a)
            }
            _ => false,
        })
        .filter(|g| {
            !leases.iter().any(|l| {
                l.is_live(now_ms)
                    && l.purpose
                        == LeasePurpose::Projection {
                            generation: g.generation,
                        }
            })
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Leases
// ---------------------------------------------------------------------------------------------

/// A projection lease needs a generation that is still queryable: building, ready, active or
/// retired. A generation claimed for deletion (`dropping`) or dropped is gone.
pub(crate) fn check_projection_leasable(status: Option<ProjectionStatus>) -> StoreResult<()> {
    match status {
        None => Err(err::not_found("projection generation not found")),
        Some(ProjectionStatus::Dropping | ProjectionStatus::Dropped) => {
            Err(err::unavailable("projection generation is being dropped"))
        }
        Some(_) => Ok(()),
    }
}

/// The export that freezes a collection no longer runs: its pin is finished, or its lease is
/// gone or expired (the producing process died). The freeze is then lifted and the export
/// aborted.
pub(crate) fn export_freeze_is_stale(
    pin: Option<&ExportPin>,
    lease: Option<&ReadLease>,
    now_ms: u64,
) -> bool {
    match pin {
        None => true,
        Some(p) if p.status != ExportStatus::Producing => true,
        Some(_) => !lease.is_some_and(|l| l.is_live(now_ms)),
    }
}

pub(crate) fn plan_lease(
    c: &CollState,
    input: &AcquireLeaseInput,
    cfg: &StoreConfig,
) -> StoreResult<ReadLease> {
    c.not_deleted()?;
    let g = input.data_generation.unwrap_or(c.head().data_generation);
    c.check_record_generation(g)?;
    let access_revision = c.access_revision_at(g)?;
    if access_revision < c.meta.bucket_gc_floor {
        return Err(err::stale("revision is no longer retained"));
    }
    let expires_at_ms = now_plus(input.now_ms, input.ttl_ms, cfg.max_lease_ttl_ms)?;
    Ok(ReadLease {
        lease_id: uuid::Uuid::new_v4(),
        tenant_id: input.tenant_id.clone(),
        collection_id: input.collection_id,
        purpose: input.purpose,
        data_generation: g,
        access_revision,
        expires_at_ms,
        released: false,
    })
}

pub(crate) fn plan_renew(
    l: &ReadLease,
    ttl_ms: u64,
    now_ms: u64,
    cfg: &StoreConfig,
) -> StoreResult<ReadLease> {
    if !l.is_live(now_ms) {
        return Err(err::fenced("read lease expired"));
    }
    Ok(ReadLease {
        expires_at_ms: now_plus(now_ms, ttl_ms, cfg.max_lease_ttl_ms)?,
        ..l.clone()
    })
}

// ---------------------------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------------------------

/// What an export request with an idempotency key does, given the export stored under its
/// request id and that export's lease.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ExportRetry {
    /// Still being produced: answer with it.
    Join,
    /// Finished, or its producer is gone: pin it again ([`plan_export_again`]).
    Again,
}

pub(crate) fn plan_export_retry(
    c: &CollState,
    existing: &ExportPin,
    lease: Option<&ReadLease>,
    key: &ExportRequestKey,
    now_ms: u64,
) -> StoreResult<ExportRetry> {
    if existing.request.as_ref().map(|(_, d)| d) != Some(&key.request_digest) {
        return Err(err::replay("request id reused with a different request"));
    }
    // The answer is signed over the manifest the export was pinned under.
    if existing.manifest_digest != Some(c.manifest_digest) {
        return Err(export_moved_on());
    }
    if export_freeze_is_stale(Some(existing), lease, now_ms) {
        return Ok(ExportRetry::Again);
    }
    if key.join {
        Ok(ExportRetry::Join)
    } else {
        Err(err::pending("the export is still being produced"))
    }
}

fn export_moved_on() -> SecError {
    err::stale("the collection has moved past this export; request a new one")
}

/// Pin `existing` again for an exact retry: same id, creation time, revision and roots, so the
/// retry is answered with the same content. `StaleRevision` when that is no longer possible.
pub(crate) fn plan_export_again(
    c: &CollState,
    input: &CreateExportInput,
    existing: &ExportPin,
    open_exists: bool,
    has_unresolved: bool,
    cfg: &StoreConfig,
) -> StoreResult<(ExportPin, ReadLease)> {
    let input = CreateExportInput {
        export_id: existing.export_id,
        data_generation: Some(existing.data_generation),
        ..input.clone()
    };
    let (pin, lease) = plan_export(c, &input, open_exists, has_unresolved, cfg)?;
    if pin.access_revision != existing.access_revision
        || pin.root_set != existing.root_set
        || pin.checkpoint_commitment != existing.checkpoint_commitment
        || pin.manifest_digest != existing.manifest_digest
    {
        return Err(export_moved_on());
    }
    Ok((
        ExportPin {
            created_at_ms: existing.created_at_ms,
            ..pin
        },
        lease,
    ))
}

pub(crate) fn plan_export(
    c: &CollState,
    input: &CreateExportInput,
    open_exists: bool,
    has_unresolved: bool,
    cfg: &StoreConfig,
) -> StoreResult<(ExportPin, ReadLease)> {
    c.not_deleted()?;
    let h = c.head();
    let freezes = c.is_private();
    if freezes {
        if open_exists {
            return Err(err::fenced("a private session is active"));
        }
        if has_unresolved || c.status == CollectionStatus::RecoveryRequired {
            return Err(err::recovery(
                "an interrupted private session needs recovery",
            ));
        }
        if c.status != CollectionStatus::Active || c.meta.frozen_by_export.is_some() {
            return Err(err::unavailable("collection is frozen"));
        }
    }
    let g = input.data_generation.unwrap_or(h.data_generation);
    let lease = plan_lease(
        c,
        &AcquireLeaseInput {
            tenant_id: input.tenant_id.clone(),
            collection_id: input.collection_id,
            purpose: LeasePurpose::Export {
                export_id: input.export_id,
            },
            data_generation: Some(g),
            ttl_ms: input.ttl_ms,
            now_ms: input.now_ms,
        },
        cfg,
    )?;
    let pin = ExportPin {
        export_id: input.export_id,
        tenant_id: input.tenant_id.clone(),
        collection_id: input.collection_id,
        incarnation_id: h.incarnation_id,
        manifest: c.manifest.clone(),
        data_generation: g,
        access_revision: lease.access_revision,
        root_set: if freezes {
            h.root_set.clone()
        } else {
            Vec::new()
        },
        checkpoint_commitment: if freezes {
            h.client_checkpoint_commitment
        } else {
            None
        },
        lease_id: lease.lease_id,
        freezes_sessions: freezes,
        status: ExportStatus::Producing,
        created_at_ms: input.now_ms,
        request: input
            .request
            .as_ref()
            .map(|r| (r.request_id.clone(), r.request_digest)),
        manifest_digest: Some(c.manifest_digest),
    };
    Ok((pin, lease))
}

pub(crate) fn check_export_live(
    pin: &ExportPin,
    lease: Option<&ReadLease>,
    now_ms: u64,
) -> StoreResult<()> {
    // Like an expired lease: the export's request pins it again.
    if pin.status != ExportStatus::Producing {
        return Err(err::fenced("the export has ended"));
    }
    match lease {
        Some(l) if l.is_live(now_ms) => Ok(()),
        _ => Err(err::fenced("export lease expired")),
    }
}

pub(crate) fn check_finish(pin: &ExportPin, status: ExportStatus) -> StoreResult<bool> {
    if status == ExportStatus::Producing {
        return Err(SecError::invalid("invalid export status"));
    }
    if pin.status == status {
        return Ok(false);
    }
    if pin.status != ExportStatus::Producing {
        return Err(SecError::invalid("export is finished"));
    }
    Ok(true)
}

// ---------------------------------------------------------------------------------------------
// Nonces
// ---------------------------------------------------------------------------------------------

pub(crate) fn check_reserve(
    used: u64,
    count: u64,
    next: u64,
    cfg: &StoreConfig,
) -> StoreResult<u64> {
    if count == 0 || count > cfg.max_nonce_reservation {
        return Err(SecError::invalid("nonce reservation size out of range"));
    }
    if count > cfg.nonce_limit_per_key.saturating_sub(used) {
        return Err(err::budget("managed key usage budget exhausted"));
    }
    let end = next
        .checked_add(count)
        .filter(|e| *e <= i64::MAX as u64)
        .ok_or_else(|| err::budget("nonce counter exhausted"))?;
    Ok(end)
}
