//! Create, read and delete collections.

use sec_policy::{CreateCollectionPlan, ManifestToStore};
use sec_protocol::capability;
use sec_protocol::head::{SignedStateHead, StateHead};
use sec_protocol::ids::{CollectionId, RequestId, TenantId};
use sec_protocol::manifest::SignedManifest;
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::wire::CollectionView;
use sec_protocol::{ErrorCode, SecError};
use sec_qdrant_adapter::GenerationName;
use sec_state::CreateCollectionInput;

use super::{CommandOutput, DeletedView, Exec};
use crate::app::AppState;

/// Sign a service-authority manifest, or take the owner-signed one as is.
pub(crate) fn signed_manifest(
    state: &AppState,
    manifest: ManifestToStore,
) -> Result<SignedManifest, SecError> {
    let signed = match manifest {
        ManifestToStore::OwnerSigned(s) => s,
        ManifestToStore::ServiceToSign(m) => {
            if m.profile == Profile::ManagedPayload
                && !state.keyring.contains(&m.key_id, m.key_epoch)
            {
                return Err(SecError::new(
                    ErrorCode::PolicyMismatch,
                    "managed key id and epoch are not configured on this service",
                ));
            }
            state.authority.sign_manifest(m)
        }
    };
    Ok(signed)
}

/// Store a new collection with its genesis head.
///
/// The service signs every genesis head. For service-authority profiles this is the
/// authoritative head signature; for owner-authority profiles the genesis head is fully
/// determined by the owner-signed manifest and the first owner-signed head comes from the
/// owner's first commit (private genesis commit) — the service signature is an attestation only.
pub(crate) async fn store_collection(
    state: &AppState,
    signed: SignedManifest,
    origin_request_id: Option<sec_protocol::ids::RequestId>,
    now_ms: u64,
) -> Result<CollectionView, SecError> {
    let m = &signed.manifest;
    if let Some(ckks) = &m.ckks {
        state
            .ckks
            .check_manifest_limits(&ckks.context_digest, &m.limits)?;
    }
    let head = StateHead::genesis(m.collection_id, m.incarnation_id, m.manifest_digest());
    let signature = state.authority.sign_state_head(&head);
    state
        .store
        .create_collection(CreateCollectionInput {
            manifest: signed,
            genesis_head: SignedStateHead { head, signature },
            now_ms,
            origin_request_id,
        })
        .await
}

pub(super) async fn create(
    x: &mut Exec<'_>,
    plan: CreateCollectionPlan,
) -> Result<CommandOutput, SecError> {
    let signed = signed_manifest(x.state, plan.manifest)?;
    let view = store_collection(x.state, signed, None, x.now_ms).await?;
    Ok(CommandOutput::Collection(view))
}

pub(super) async fn get_manifest(
    x: &mut Exec<'_>,
    collection_id: CollectionId,
) -> Result<CommandOutput, SecError> {
    let view = x
        .state
        .store
        .get_collection(&x.principal.tenant_id, &collection_id)
        .await?;
    Ok(CommandOutput::Collection(view))
}

/// Delete a collection: the store marks it deleted and claims every projection generation for
/// dropping in one transaction, then the generations are dropped from Qdrant. A generation
/// that cannot be dropped now (Qdrant unavailable) stays claimed; the GC pass retries it and
/// purges the collection's rows only once every generation is gone (RECOVERY.md §11.3).
pub(super) async fn delete(
    x: &mut Exec<'_>,
    collection_id: CollectionId,
    request_id: &RequestId,
) -> Result<CommandOutput, SecError> {
    let tenant = &x.principal.tenant_id;
    let out = x
        .state
        .store
        .delete_collection(tenant, &collection_id, request_id, x.now_ms)
        .await?;
    let dropped = drop_pending(
        x.state,
        tenant,
        &collection_id,
        &out.pending_generations,
        x.now_ms,
    )
    .await;
    Ok(CommandOutput::Deleted(DeletedView {
        collection_id,
        status: out.status,
        dropped_projections: dropped,
    }))
}

/// An exact retry (same request id) of a delete that already happened: answered again, and
/// generations still pending are retried. Any other request on a deleted collection is
/// `NOT_FOUND`.
pub(super) async fn delete_retry(
    x: &mut Exec<'_>,
    collection_id: CollectionId,
    request_id: &RequestId,
) -> Result<CommandOutput, SecError> {
    if let Some(p) = capability::permission(Operation::DeleteCollection)
        && !x.principal.has(p)
    {
        return Err(SecError::new(
            ErrorCode::PermissionDenied,
            "missing permission",
        ));
    }
    delete(x, collection_id, request_id).await
}

/// Drop claimed (`dropping`) generations from Qdrant and record them as dropped. Failures are
/// logged and left to the GC pass (`sweeper::gc_deleted`). Returns how many existed in Qdrant.
pub(crate) async fn drop_pending(
    state: &AppState,
    tenant: &TenantId,
    collection_id: &CollectionId,
    generations: &[u64],
    now_ms: u64,
) -> u64 {
    let mut dropped = 0;
    for g in generations {
        if let Some(q) = &state.qdrant {
            match q
                .drop_generation(&GenerationName::new(tenant, *collection_id, *g))
                .await
            {
                Ok(true) => dropped += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(
                        code = e.code.as_str(),
                        "projection drop failed; the gc pass retries it"
                    );
                    continue;
                }
            }
        }
        if let Err(e) = state
            .store
            .mark_projection_dropped(tenant, collection_id, *g, now_ms)
            .await
        {
            tracing::warn!(code = e.code.as_str(), "projection drop not recorded");
        }
    }
    dropped
}
