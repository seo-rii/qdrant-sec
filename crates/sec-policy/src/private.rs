//! Private ORAM session commands (spec §13–§15, design doc §12).
//!
//! The policy checks everything that follows from the request and the manifest. What depends
//! on live session state — session existence and kind, lease/fence freshness, recorded windows,
//! staged buckets, `writeback_digest`, the transcript digest, recomputed node hashes and the
//! CAS against the current head — is re-checked by the executor in one transaction
//! (design doc §12.5).

use sec_crypto::envelope::bucket_ciphertext_len;
use sec_crypto::sign::{
    verify_private_abandon, verify_private_commit, verify_private_open, verify_signed_head,
};
use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::head::{RootEntry, validate_root_set};
use sec_protocol::ids::{CollectionId, IndexName, SessionId};
use sec_protocol::manifest::{
    OramParams, PrivateIndexParams, SecurityManifest, Signature, SigningKeyRef,
};
use sec_protocol::wire::{
    AbandonSessionRequest, BucketWire, OpenSessionRequest, PrivateCommitRequest, ReadWindowRequest,
    SessionKind, StageBucketsRequest, private_abandon_request_digest, private_open_request_digest,
};
use sec_protocol::{ErrorCode, SecError};

use crate::checks::{check_expiry, fail};
use crate::context::{CollectionContext, PolicyConfig};
use crate::plan::{
    OwnerRequestStamp, PrivateAbandonPlan, PrivateCommitPlan, PrivateOpenPlan, PrivateReadPlan,
    PrivateStagePlan,
};

/// Name of the private HNSW ORAM index.
pub const HNSW_INDEX: &str = "hnsw";
/// Name of the result ORAM index.
pub const RESULT_INDEX: &str = "result";

fn params(manifest: &SecurityManifest) -> Result<&PrivateIndexParams, SecError> {
    manifest
        .private_index
        .as_ref()
        .ok_or_else(|| SecError::new(ErrorCode::PolicyMismatch, "collection has no private index"))
}

/// ORAM parameters of a named index; only `hnsw` and `result` exist.
pub fn oram_for<'p>(
    params: &'p PrivateIndexParams,
    index: &IndexName,
) -> Result<&'p OramParams, SecError> {
    match index.as_str() {
        HNSW_INDEX => Ok(&params.hnsw_oram),
        RESULT_INDEX => Ok(&params.result_oram),
        _ => fail(ErrorCode::InvalidArgument, "unknown private index"),
    }
}

/// Fixed transcript shape (design doc §12.2): window `seq` reads `index` with exactly
/// `paths` leaves. `None` past the end of the budget.
pub fn window_shape(params: &PrivateIndexParams, seq: u32) -> Option<(&'static str, u32)> {
    let b = &params.budget;
    if seq < b.hnsw_rounds() {
        Some((HNSW_INDEX, b.paths_per_round))
    } else if seq < b.total_windows() {
        Some((RESULT_INDEX, b.result_paths_per_round))
    } else {
        None
    }
}

fn owner_key<'m>(
    manifest: &'m SecurityManifest,
    sig: &Signature,
) -> Result<&'m SigningKeyRef, SecError> {
    manifest
        .owner_key(&sig.key_id)
        .ok_or_else(|| SecError::new(ErrorCode::SignatureInvalid, "unknown owner key"))
}

fn check_session_path(path: &SessionId, body: &SessionId) -> Result<(), SecError> {
    if path != body {
        return fail(
            ErrorCode::InvalidArgument,
            "request is bound to a different session",
        );
    }
    Ok(())
}

fn is_genesis_head(ctx: &CollectionContext) -> bool {
    let h = &ctx.head().head;
    h.data_generation == 0 && h.access_revision == 0 && h.root_set.is_empty()
}

pub(crate) fn plan_open(
    collection_id: CollectionId,
    request: OpenSessionRequest,
    ctx: &CollectionContext,
    cfg: &PolicyConfig,
) -> Result<PrivateOpenPlan, SecError> {
    let manifest = ctx.manifest();
    let params = params(manifest)?;
    let Some(owner_key) = manifest.owner_key(&request.owner_key_id) else {
        return fail(ErrorCode::SignatureInvalid, "unknown owner key");
    };
    if request.ttl_ms < cfg.min_session_ttl_ms {
        return fail(ErrorCode::InvalidArgument, "session ttl too short");
    }
    if request.ttl_ms > cfg.max_session_ttl_ms {
        return fail(ErrorCode::LimitExceeded, "session ttl too long");
    }
    check_expiry(request.expires_at_unix_ms, cfg)?;
    // Only the owner opens sessions: a session reveals read paths and can leave the
    // collection `recovery_required`, so an unsigned open could block the owner's index.
    verify_private_open(
        owner_key,
        &collection_id,
        &manifest.incarnation_id,
        &request,
    )
    .map_err(SecError::from)?;
    if request.baseline_revision != ctx.head().head.access_revision {
        return fail(
            ErrorCode::StaleRevision,
            "signed baseline revision is not the head",
        );
    }
    // Heads only move forward, so a non-genesis hint is definitive. The opposite case (a
    // genesis hint for a search session) may be stale and is left to the executor.
    if request.kind == SessionKind::Genesis && !is_genesis_head(ctx) {
        return fail(
            ErrorCode::StaleRevision,
            "collection is already bulk-loaded",
        );
    }
    let owner_request = OwnerRequestStamp {
        digest: private_open_request_digest(&collection_id, &manifest.incarnation_id, &request),
        valid_until_ms: owner_valid_until(request.expires_at_unix_ms, cfg),
    };
    Ok(PrivateOpenPlan {
        owner_request,
        collection_id,
        incarnation_id: manifest.incarnation_id,
        request_id: request.request_id,
        kind: request.kind,
        ttl_ms: request.ttl_ms,
        baseline_revision: request.baseline_revision,
        expires_at_unix_ms: cfg.now_ms.saturating_add(request.ttl_ms),
        owner_key: owner_key.clone(),
        budget: params.budget.clone(),
    })
}

pub(crate) fn plan_read(
    collection_id: CollectionId,
    session_id: SessionId,
    request: ReadWindowRequest,
    ctx: &CollectionContext,
    require_recovery_session: bool,
) -> Result<PrivateReadPlan, SecError> {
    check_session_path(&session_id, &request.session_id)?;
    let params = params(ctx.manifest())?;
    let oram = oram_for(params, &request.index)?;
    let Some((expected_index, paths)) = window_shape(params, request.seq) else {
        return fail(
            ErrorCode::BudgetExceeded,
            "read window beyond the fixed transcript budget",
        );
    };
    if request.index.as_str() != expected_index {
        return fail(
            ErrorCode::InvalidArgument,
            "window index does not match the fixed transcript",
        );
    }
    if request.leaves.len() != paths as usize {
        return fail(
            ErrorCode::InvalidArgument,
            "window leaf count does not match the fixed budget",
        );
    }
    if request.leaves.iter().any(|l| *l >= oram.leaf_count()) {
        return fail(ErrorCode::InvalidArgument, "leaf out of range");
    }
    // The normative window digest (bound to the original session for recovery) is computed
    // by the state store.
    Ok(PrivateReadPlan {
        collection_id,
        session_id,
        fence: request.fence,
        seq: request.seq,
        index: request.index,
        leaves: request.leaves,
        require_recovery_session,
    })
}

/// Bucket shape: id in the tree, exact framed ciphertext size, write revision not behind
/// the head hint. Returns the ciphertext bytes counted.
fn check_bucket(
    oram: &OramParams,
    bucket: &BucketWire,
    min_write_revision: u64,
) -> Result<u64, SecError> {
    if bucket.bucket_id >= oram.bucket_count() {
        return fail(ErrorCode::InvalidArgument, "bucket id out of range");
    }
    let expected = bucket_ciphertext_len(oram.bucket_size, oram.block_size_bytes)?;
    if bucket.ciphertext.len() != expected {
        return fail(
            ErrorCode::InvalidArgument,
            "bucket ciphertext has the wrong size",
        );
    }
    if bucket.write_revision < min_write_revision {
        return fail(ErrorCode::StaleRevision, "bucket write revision is stale");
    }
    Ok(bucket.ciphertext.len() as u64)
}

pub(crate) fn plan_stage(
    collection_id: CollectionId,
    session_id: SessionId,
    request: StageBucketsRequest,
    ctx: &CollectionContext,
    require_recovery_session: bool,
) -> Result<PrivateStagePlan, SecError> {
    check_session_path(&session_id, &request.session_id)?;
    let manifest = ctx.manifest();
    let params = params(manifest)?;
    let oram = oram_for(params, &request.index)?;
    if request.buckets.is_empty() {
        return fail(ErrorCode::InvalidArgument, "empty bucket chunk");
    }
    if request
        .buckets
        .windows(2)
        .any(|w| w[0].bucket_id >= w[1].bucket_id)
    {
        return fail(
            ErrorCode::InvalidArgument,
            "buckets must be strictly ascending",
        );
    }
    // Every write in a session lands at head.access_revision + 1 or later.
    let min_rev = ctx.head().head.access_revision + 1;
    let mut bytes = 0u64;
    for b in &request.buckets {
        bytes += check_bucket(oram, b, min_rev)?;
    }
    // Genesis rewrites every bucket and is exempt (like the state store's commit check).
    if !is_genesis_head(ctx) && bytes > u64::from(manifest.limits.private_writeback_bytes) {
        return fail(
            ErrorCode::LimitExceeded,
            "writeback exceeds private_writeback_bytes",
        );
    }
    Ok(PrivateStagePlan {
        collection_id,
        session_id,
        fence: request.fence,
        index: request.index,
        chunk_seq: request.chunk_seq,
        buckets: request.buckets,
        require_recovery_session,
    })
}

fn root_indexes(roots: &[RootEntry]) -> Vec<&str> {
    roots.iter().map(|r| r.index.as_str()).collect()
}

pub(crate) fn plan_commit(
    collection_id: CollectionId,
    session_id: SessionId,
    request: PrivateCommitRequest,
    ctx: &CollectionContext,
) -> Result<PrivateCommitPlan, SecError> {
    let manifest = ctx.manifest();
    let params = params(manifest)?;
    let b = &request.binding;
    check_session_path(&session_id, &b.session_id)?;
    if b.collection_id != collection_id {
        return fail(
            ErrorCode::InvalidArgument,
            "request is bound to a different collection",
        );
    }
    if b.incarnation_id != manifest.incarnation_id {
        return fail(
            ErrorCode::ContextMismatch,
            "commit is bound to a different incarnation",
        );
    }
    // Structural rules of the binding (design doc §12.5 (3)).
    if b.new_access_revision != b.old_access_revision.saturating_add(1)
        || b.old_access_revision == u64::MAX
    {
        return fail(
            ErrorCode::InvalidArgument,
            "new access revision must be old + 1",
        );
    }
    validate_root_set(&b.old_root_set)?;
    validate_root_set(&b.new_root_set)?;
    let both = [HNSW_INDEX, RESULT_INDEX];
    if root_indexes(&b.new_root_set) != both {
        return fail(
            ErrorCode::InvalidArgument,
            "new root set must cover exactly the hnsw and result indexes",
        );
    }
    let recovery = matches!(b.kind, SessionKind::Recovery { .. });
    match b.kind {
        SessionKind::Genesis => {
            if b.old_access_revision != 0
                || !b.old_root_set.is_empty()
                || b.new_data_generation != 1
            {
                return fail(
                    ErrorCode::InvalidArgument,
                    "genesis commit must start from the empty head",
                );
            }
            if !is_genesis_head(ctx) {
                return fail(
                    ErrorCode::StaleRevision,
                    "collection is already bulk-loaded",
                );
            }
        }
        SessionKind::Search | SessionKind::Recovery { .. } => {
            if root_indexes(&b.old_root_set) != both || b.new_data_generation == 0 {
                return fail(
                    ErrorCode::InvalidArgument,
                    "search commit must build on a loaded head",
                );
            }
            if b.old_access_revision < ctx.head().head.access_revision {
                return fail(
                    ErrorCode::StaleRevision,
                    "commit builds on a stale revision",
                );
            }
        }
    }
    if recovery != b.recovery_grant_digest.is_some() {
        return fail(
            ErrorCode::InvalidArgument,
            "recovery grant digest must be present exactly for recovery commits",
        );
    }

    // Owner signatures: binding and new head (SIGNATURE_INVALID).
    verify_private_commit(
        owner_key(manifest, &request.signature)?,
        b,
        &request.signature,
    )?;
    verify_signed_head(
        owner_key(manifest, &request.new_head.signature)?,
        &request.new_head,
    )?;

    // New head must be exactly what the binding commits to.
    let request_digest = b.canonical_digest();
    let h = &request.new_head.head;
    if h.collection_id != collection_id || h.incarnation_id != manifest.incarnation_id {
        return fail(
            ErrorCode::ContextMismatch,
            "new head is bound to a different collection",
        );
    }
    if &h.manifest_digest != ctx.manifest_digest() {
        return fail(
            ErrorCode::PolicyMismatch,
            "new head references a different manifest",
        );
    }
    if h.access_revision != b.new_access_revision
        || h.data_generation != b.new_data_generation
        || h.root_set != b.new_root_set
        || h.client_checkpoint_commitment != Some(b.checkpoint_commitment)
        || h.last_request_digest != Some(request_digest)
    {
        return fail(
            ErrorCode::InvalidArgument,
            "new head does not match the commit binding",
        );
    }

    // Inline writeback buckets.
    let mut seen: Vec<(&str, u64)> = Vec::with_capacity(request.buckets.len());
    let mut bytes = 0u64;
    for ib in &request.buckets {
        let oram = oram_for(params, &ib.index)?;
        if ib.bucket.write_revision != b.new_access_revision {
            return fail(
                ErrorCode::InvalidArgument,
                "bucket write revision must equal the new access revision",
            );
        }
        bytes += check_bucket(oram, &ib.bucket, b.new_access_revision)?;
        seen.push((ib.index.as_str(), ib.bucket.bucket_id));
    }
    seen.sort_unstable();
    if seen.windows(2).any(|w| w[0] == w[1]) {
        return fail(ErrorCode::InvalidArgument, "duplicate writeback bucket");
    }
    if b.kind != SessionKind::Genesis && bytes > u64::from(manifest.limits.private_writeback_bytes)
    {
        return fail(
            ErrorCode::LimitExceeded,
            "writeback exceeds private_writeback_bytes",
        );
    }

    Ok(PrivateCommitPlan {
        collection_id,
        session_id,
        request_digest,
        binding: request.binding,
        binding_signature: request.signature,
        new_head: request.new_head,
        buckets: request.buckets,
        recovery,
    })
}

/// Owner-signed abandon of the unresolved private operations at the head (RECOVERY.md): the
/// state store refuses it while a session is open or when the baseline is not the head.
pub(crate) fn plan_abandon(
    collection_id: CollectionId,
    request: AbandonSessionRequest,
    ctx: &CollectionContext,
    cfg: &PolicyConfig,
) -> Result<PrivateAbandonPlan, SecError> {
    let manifest = ctx.manifest();
    params(manifest)?;
    check_expiry(request.expires_at_unix_ms, cfg)?;
    verify_private_abandon(
        &manifest.owner_signing_keys,
        &collection_id,
        &manifest.incarnation_id,
        &request,
    )
    .map_err(SecError::from)?;
    if request.baseline_revision != ctx.head().head.access_revision {
        return fail(
            ErrorCode::StaleRevision,
            "signed baseline revision is not the head",
        );
    }
    let owner_request = OwnerRequestStamp {
        digest: private_abandon_request_digest(&collection_id, &manifest.incarnation_id, &request),
        valid_until_ms: owner_valid_until(request.expires_at_unix_ms, cfg),
    };
    Ok(PrivateAbandonPlan {
        collection_id,
        request_id: request.request_id,
        baseline_revision: request.baseline_revision,
        owner_request,
    })
}

/// Last instant at which [`check_expiry`] still accepts an owner authorization expiring at
/// `expires_at_unix_ms`: the store keeps its replay key at least until then.
fn owner_valid_until(expires_at_unix_ms: u64, cfg: &PolicyConfig) -> u64 {
    expires_at_unix_ms.saturating_add(cfg.max_clock_skew_ms)
}
