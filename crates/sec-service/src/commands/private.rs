//! Private ORAM session plans (spec §13–§15, design §12).
//!
//! The policy layer has already checked everything that follows from the request and the
//! manifest (window shape, bucket sizes, owner signatures over the commit binding and the new
//! head, head/binding consistency). What depends on durable session state is checked by the
//! state store in one short transaction per step:
//!
//! - **open**: one active session per collection, monotonic lease generation and fence,
//!   `RECOVERY_REQUIRED` while an operation that revealed reads is unresolved; the grant is
//!   signed by the service authority.
//! - **read**: the window is recorded durably (session, fence, seq, digest, ordered leaves,
//!   baseline) *before* the answer is assembled from the bucket versions at the session
//!   baseline and the stored node hashes of the frontier. An exact retry of `(seq, digest)`
//!   returns the same response; another digest for the same seq is `REPLAY_CONFLICT`.
//! - **stage**: bounded, idempotent per chunk, invisible to serving.
//! - **commit**: design §12.5 steps 1–8 under the head row lock, including the server-side
//!   Merkle root recomputation from stored node hashes; the receipt is signed by the service
//!   authority.
//! - **abort**: only before any read (afterwards the operation must be recovered).
//! - **abandon**: owner-signed resolution of the unresolved operations at the head without a
//!   commit (the revealed transcript stays revealed; RECOVERY.md).
//!
//! Nothing here logs ids, leaves, bucket ids, roots or ciphertext (spec §17).

use sec_policy::{
    CollectionContext, ExecutionPlan, PrivateAbandonPlan, PrivateCommitPlan, PrivateOpenPlan,
    PrivateReadPlan, PrivateStagePlan,
};
use sec_protocol::ids::{CollectionId, FenceToken, SessionId};
use sec_protocol::wire::{
    AbandonSessionResponse, CollectionStatus, ReadWindowResponse, SessionKind, SignedSessionGrant,
    StageBucketsResponse, WriteResponse,
};
use sec_protocol::{ErrorCode, SecError};
use sec_state::{
    AbandonInput, CommitInput, OpenSessionInput, OwnerRequest, RecordWindowInput, StageInput,
};
use serde::Serialize;

use super::{CommandOutput, Exec};

/// Response of `POST .../private/sessions/{id}/abort`.
#[derive(Debug, Clone, Serialize)]
pub struct AbortView {
    pub session_id: SessionId,
    pub aborted: bool,
}

pub(super) async fn execute(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plan: ExecutionPlan,
) -> Result<CommandOutput, SecError> {
    match plan {
        ExecutionPlan::PrivateOpen(p) => open(x, ctx, p).await,
        ExecutionPlan::PrivateRead(p) => read(x, p).await,
        ExecutionPlan::PrivateStage(p) => stage(x, p).await,
        ExecutionPlan::PrivateCommit(p) => commit(x, ctx, p).await,
        ExecutionPlan::PrivateAbort {
            collection_id,
            session_id,
            fence,
        } => abort(x, collection_id, session_id, fence).await,
        ExecutionPlan::PrivateAbandon(p) => abandon(x, p).await,
        _ => Err(SecError::internal()),
    }
}

async fn open(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    p: PrivateOpenPlan,
) -> Result<CommandOutput, SecError> {
    // A freeze blocks every open, recovery included (the store refuses it as well).
    if ctx.status() == CollectionStatus::Frozen {
        return Err(SecError::new(
            ErrorCode::Unavailable,
            "collection is frozen",
        ));
    }
    let tenant = x.principal.tenant_id.clone();
    let grant = x
        .state
        .store
        .open_session(OpenSessionInput {
            tenant_id: tenant.clone(),
            collection_id: p.collection_id,
            kind: p.kind,
            owner_key_id: p.owner_key.key_id,
            ttl_ms: p.ttl_ms,
            now_ms: x.now_ms,
            request_id: Some(p.request_id),
            expected_baseline: Some(p.baseline_revision),
            owner_request: Some(owner_request(&p.owner_request)),
        })
        .await?;
    if grant.collection_id != p.collection_id || grant.incarnation_id != p.incarnation_id {
        return Err(SecError::internal());
    }
    let session_id = grant.session_id;
    let signed: SignedSessionGrant = x.state.authority.sign_grant(grant);
    // Recovery commits must reference exactly this grant (an idempotent re-open re-signs the
    // same grant, so the digest is the same).
    x.state
        .store
        .set_session_grant_digest(
            &tenant,
            &p.collection_id,
            &session_id,
            sec_crypto::sign::signed_session_grant_digest(&signed),
        )
        .await?;
    Ok(CommandOutput::SessionGrant(signed))
}

async fn abandon(x: &mut Exec<'_>, p: PrivateAbandonPlan) -> Result<CommandOutput, SecError> {
    x.detail = Some("private_abandon");
    let out = x
        .state
        .store
        .abandon_unresolved(AbandonInput {
            tenant_id: x.principal.tenant_id.clone(),
            collection_id: p.collection_id,
            request_id: p.request_id,
            baseline_revision: p.baseline_revision,
            owner_request: owner_request(&p.owner_request),
            now_ms: x.now_ms,
        })
        .await?;
    Ok(CommandOutput::Abandon(AbandonSessionResponse {
        abandoned: out.abandoned,
        status: out.status,
        revealed_windows: out.revealed,
    }))
}

fn owner_request(s: &sec_policy::OwnerRequestStamp) -> OwnerRequest {
    OwnerRequest {
        digest: s.digest,
        valid_until_ms: s.valid_until_ms,
    }
}

/// While the collection is `recovery_required`, reads and stages are only served to the
/// recovery session (the policy flags the plan; the session kind is durable state).
async fn require_recovery(
    x: &Exec<'_>,
    collection: &CollectionId,
    session: &SessionId,
) -> Result<(), SecError> {
    let s = x
        .state
        .store
        .get_session(&x.principal.tenant_id, collection, session)
        .await?;
    if matches!(s.kind, SessionKind::Recovery { .. }) {
        Ok(())
    } else {
        Err(SecError::new(
            ErrorCode::RecoveryRequired,
            "collection requires owner recovery",
        ))
    }
}

async fn read(x: &mut Exec<'_>, p: PrivateReadPlan) -> Result<CommandOutput, SecError> {
    if p.require_recovery_session {
        require_recovery(x, &p.collection_id, &p.session_id).await?;
    }
    let tenant = x.principal.tenant_id.clone();
    // Durable record first (spec §14.1): the answer is only assembled after the window, its
    // digest and the ordered leaves are committed.
    let record = x
        .state
        .store
        .record_read_window(RecordWindowInput {
            tenant_id: tenant.clone(),
            collection_id: p.collection_id,
            session_id: p.session_id,
            fence: p.fence,
            seq: p.seq,
            index: p.index,
            leaves: p.leaves,
            now_ms: x.now_ms,
        })
        .await?;
    let resp: ReadWindowResponse = x
        .state
        .store
        .load_window(&tenant, &p.collection_id, &p.session_id, p.seq)
        .await?;
    if resp.window_digest != record.window.window_digest
        || resp.baseline_revision != record.baseline_revision
        || resp.incarnation_id != record.incarnation_id
    {
        return Err(SecError::internal());
    }
    Ok(CommandOutput::ReadWindow(resp))
}

async fn stage(x: &mut Exec<'_>, p: PrivateStagePlan) -> Result<CommandOutput, SecError> {
    if p.require_recovery_session {
        require_recovery(x, &p.collection_id, &p.session_id).await?;
    }
    let resp: StageBucketsResponse = x
        .state
        .store
        .stage_buckets(StageInput {
            tenant_id: x.principal.tenant_id.clone(),
            collection_id: p.collection_id,
            session_id: p.session_id,
            fence: p.fence,
            index: p.index,
            chunk_seq: p.chunk_seq,
            buckets: p.buckets,
            now_ms: x.now_ms,
        })
        .await?;
    Ok(CommandOutput::Staged(resp))
}

async fn commit(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    p: PrivateCommitPlan,
) -> Result<CommandOutput, SecError> {
    // The policy verified both owner signatures and the head/binding consistency; the store
    // re-verifies them against the session's owner key inside the commit transaction, together
    // with the fence, the transcript, the writeback set and the recomputed roots.
    if p.binding.tenant_id != x.principal.tenant_id
        || p.binding.collection_id != ctx.collection_id()
        || p.request_digest != sec_protocol::wire::private_commit_request_digest(&p.binding)
    {
        return Err(SecError::invalid(
            "commit binding does not match the request",
        ));
    }
    let receipt = x
        .state
        .store
        .commit_private(
            CommitInput {
                tenant_id: x.principal.tenant_id.clone(),
                collection_id: p.collection_id,
                binding: p.binding,
                binding_signature: p.binding_signature,
                request_digest: p.request_digest,
                new_head: p.new_head,
                inline_buckets: p.buckets,
                now_ms: x.now_ms,
            },
            &*x.state.authority,
        )
        .await?;
    Ok(CommandOutput::Write(WriteResponse { receipt }))
}

async fn abort(
    x: &mut Exec<'_>,
    collection_id: CollectionId,
    session_id: SessionId,
    fence: FenceToken,
) -> Result<CommandOutput, SecError> {
    x.state
        .store
        .abort_session(
            &x.principal.tenant_id,
            &collection_id,
            &session_id,
            fence,
            x.now_ms,
            &*x.state.authority,
        )
        .await?;
    Ok(CommandOutput::Aborted(AbortView {
        session_id,
        aborted: true,
    }))
}
