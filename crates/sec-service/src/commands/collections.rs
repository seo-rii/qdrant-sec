//! Create, read and delete collections.

use sec_policy::{CollectionContext, CreateCollectionPlan, ManifestToStore};
use sec_protocol::head::{SignedStateHead, StateHead};
use sec_protocol::ids::CollectionId;
use sec_protocol::manifest::SignedManifest;
use sec_protocol::profile::Profile;
use sec_protocol::wire::{CollectionStatus, CollectionView};
use sec_protocol::{ErrorCode, SecError};
use sec_qdrant_adapter::GenerationName;
use sec_state::{CreateCollectionInput, ProjectionStatus};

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

pub(super) async fn delete(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    collection_id: CollectionId,
) -> Result<CommandOutput, SecError> {
    let tenant = &x.principal.tenant_id;
    let view = x
        .state
        .store
        .set_collection_status(tenant, &collection_id, CollectionStatus::Deleted, x.now_ms)
        .await?;
    let dropped = if ctx.profile() == Profile::ManagedPayload {
        drop_projections(x.state, tenant, &collection_id, x.now_ms).await?
    } else {
        0
    };
    Ok(CommandOutput::Deleted(DeletedView {
        collection_id,
        status: view.status,
        dropped_projections: dropped,
    }))
}

/// Remove every Qdrant generation of a deleted collection. Generations the store still lists
/// as active are removed from Qdrant too (the collection no longer serves searches).
pub(crate) async fn drop_projections(
    state: &AppState,
    tenant: &sec_protocol::ids::TenantId,
    collection_id: &CollectionId,
    now_ms: u64,
) -> Result<u64, SecError> {
    let gens = state
        .store
        .list_projection_generations(tenant, collection_id)
        .await?;
    let Some(q) = &state.qdrant else {
        return Ok(0);
    };
    let mut dropped = 0;
    for g in gens {
        if g.status == ProjectionStatus::Dropped {
            continue;
        }
        if q.drop_generation(&GenerationName::new(tenant, *collection_id, g.generation))
            .await?
        {
            dropped += 1;
        }
        if g.status == ProjectionStatus::Retired {
            // Best effort: a live lease keeps the bookkeeping row; the points are gone.
            let _ = state
                .store
                .mark_projection_dropped(tenant, collection_id, g.generation, now_ms)
                .await;
        }
    }
    Ok(dropped)
}
