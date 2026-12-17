//! The whole migration of one collection (spec §21.2): freeze check → inventory → verify →
//! extract (owner side) → import → validate → owner-signed certificate.
//!
//! On a failure after the destination was created, the destination collection is deleted
//! (a half-imported collection is never left looking like a migration result) and the error
//! says so.
//!
//! The source freeze is the operator's assertion (`source_frozen` in the descriptor). With a
//! [`SourceRecheck`], the source is read again after the validation and the certificate is
//! only issued when its digest did not change (`source_rechecked`).

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use sec_client::{ClientCkksContext, OwnerKeys, SecClient};
use sec_protocol::{Digest32, ErrorCode, SecError};

use crate::certificate::{MigrationCertificate, certificate_body, sign_certificate};
use crate::classify::classify;
use crate::descriptor::LegacyCollectionDescriptor;
use crate::error::{Result, fail};
use crate::extract::{ExtractInputs, extract};
use crate::import::{
    ImportContext, Imported, drop_validation_replica, import, import_validation_replica,
};
use crate::inventory::{CollectionInventory, Verdict, inventory};
use crate::keys::LegacyTrust;
use crate::owner::CkksEncrypt;
use crate::plan::DestinationPlan;
use crate::scroll::LegacySnapshot;
use crate::validate::{ValidationContext, ValidationReport, require_ok, validate};
use crate::verify::{VerificationReport, verify_collection};

/// Inputs of [`migrate`].
pub struct MigrationRequest<'a> {
    pub snapshot: &'a LegacySnapshot,
    pub descriptor: &'a LegacyCollectionDescriptor,
    pub plan: &'a DestinationPlan,
    pub legacy: ExtractInputs<'a>,
    pub client: &'a SecClient,
    /// The owner's new v2 keys; they also sign the certificate.
    pub owner: Arc<OwnerKeys>,
    pub ckks_encryptor: Option<&'a dyn CkksEncrypt>,
    /// client_ckks_storage: the owner's own CKKS context (public material).
    pub client_ckks_context: Option<&'a ClientCkksContext>,
    /// Reads the legacy source again after the validation (live sources).
    pub source_recheck: Option<&'a dyn SourceRecheck>,
    /// Unix time of the certificate (milliseconds).
    pub now_unix_ms: u64,
}

/// Read the legacy source again and return its digest
/// ([`LegacySnapshot::source_digest`]).
#[async_trait]
pub trait SourceRecheck: Send + Sync {
    async fn source_digest(&self) -> Result<Digest32>;
}

pub struct MigrationOutcome {
    pub inventory: CollectionInventory,
    pub verification: VerificationReport,
    pub validation: ValidationReport,
    pub certificate: MigrationCertificate,
    pub imported: Imported,
}

impl fmt::Debug for MigrationOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrationOutcome")
            .field("collection", &self.inventory.name)
            .field(
                "destination",
                &self.imported.manifest.manifest.collection_id,
            )
            .finish_non_exhaustive()
    }
}

/// Verify every legacy envelope; the migration only proceeds when all were checked.
pub fn verify_source(
    snapshot: &LegacySnapshot,
    descriptor: &LegacyCollectionDescriptor,
    legacy: &ExtractInputs<'_>,
) -> Result<VerificationReport> {
    let points = snapshot
        .points
        .iter()
        .map(classify)
        .collect::<Result<Vec<_>>>()?;
    let empty = LegacyTrust::empty();
    let trust = legacy.trust.unwrap_or(&empty);
    let rep = verify_collection(descriptor, &points, trust, legacy.worker);
    if !rep.ok() {
        let first = rep
            .failures
            .first()
            .map(|f| format!("point {} {}: {}", f.point, f.path, f.message))
            .unwrap_or_default();
        return fail(
            rep.failures
                .first()
                .map(|f| f.code)
                .unwrap_or(ErrorCode::SignatureInvalid),
            format!(
                "{} legacy envelopes failed verification; first: {first}",
                rep.failure_count
            ),
        );
    }
    if !rep.complete() {
        return fail(
            ErrorCode::PermissionDenied,
            format!(
                "not every legacy envelope could be verified: {}",
                rep.not_verified.join("; ")
            ),
        );
    }
    Ok(rep)
}

/// Undo a failed migration after the import: delete the destination collection and, for a
/// private rebuild, the fresh state directory the import created (the handle, and with it the
/// directory lock, is dropped first), so a retry with the same plan is not refused.
async fn cleanup(
    client: &SecClient,
    plan: &DestinationPlan,
    imported: Imported,
    cause: SecError,
) -> SecError {
    let cid = imported.manifest.manifest.collection_id;
    let private = imported.private.is_some();
    drop(imported);
    let e = crate::import::abandon(client, &cid, "migration", cause).await;
    match &plan.private {
        Some(pp) if private => crate::import::remove_fresh_state_dir(&pp.state_dir, e),
        _ => e,
    }
}

/// Migrate one legacy collection.
pub async fn migrate(req: MigrationRequest<'_>) -> Result<MigrationOutcome> {
    if !req.descriptor.source_frozen {
        return fail(
            ErrorCode::StaleRevision,
            "freeze the legacy collection (no writes) before migrating it, and mark the descriptor source_frozen",
        );
    }
    if req.snapshot.collection != req.descriptor.name {
        return fail(
            ErrorCode::ContextMismatch,
            "the scroll snapshot belongs to another legacy collection",
        );
    }
    let inv = inventory(req.snapshot, req.descriptor)?;
    if let Verdict::StaysOnLegacy { reasons } = &inv.verdict {
        return fail(
            ErrorCode::UnsupportedCapability,
            format!(
                "collection stays on the legacy service: {}",
                reasons.join("; ")
            ),
        );
    }
    let verification = verify_source(req.snapshot, req.descriptor, &req.legacy)?;
    let ds = extract(req.snapshot, req.descriptor, &inv, req.plan, req.legacy)?;
    let ctx = ImportContext {
        client: req.client,
        owner: Some(req.owner.clone()),
        ckks_encryptor: req.ckks_encryptor,
        client_ckks_context: req.client_ckks_context,
    };
    let mut imported = import(&ctx, req.plan, &ds).await?;
    // Private rebuilds: validation searches run on a separate replica, never on the
    // production checkpoint.
    let mut replica = None;
    if ds.target.is_private() && req.plan.validation.sample > 0 {
        match import_validation_replica(&ctx, req.plan, &ds).await {
            Ok(r) => replica = Some(r),
            Err(e) => return Err(cleanup(req.client, req.plan, imported, e).await),
        }
    }
    let vctx = ValidationContext {
        client: req.client,
        owner: Some(&req.owner),
    };
    let validation = validate(
        vctx,
        &ds,
        &mut imported,
        replica.as_mut(),
        &req.plan.validation,
    )
    .await;
    if let Some(r) = replica {
        let dir = req.plan.private.as_ref().map(|p| p.state_dir.clone());
        let dropped = match &dir {
            Some(d) => drop_validation_replica(req.client, r, d).await,
            None => Ok(()),
        };
        if let Err(e) = dropped {
            return Err(cleanup(req.client, req.plan, imported, e).await);
        }
    }
    let validation = match validation {
        Ok(v) => v,
        Err(e) => return Err(cleanup(req.client, req.plan, imported, e).await),
    };
    if let Err(e) = require_ok(&validation) {
        return Err(cleanup(req.client, req.plan, imported, e).await);
    }
    let mut rechecked = false;
    if let Some(r) = req.source_recheck {
        match r.source_digest().await {
            Ok(d) if d == req.snapshot.source_digest() => rechecked = true,
            Ok(_) => {
                let e = SecError::new(
                    ErrorCode::StaleRevision,
                    "the legacy source changed during the migration (it was not frozen)",
                );
                return Err(cleanup(req.client, req.plan, imported, e).await);
            }
            Err(e) => return Err(cleanup(req.client, req.plan, imported, e).await),
        }
    }
    // The certificate names the state after validation.
    let view = match req
        .client
        .get_collection(&imported.manifest.manifest.collection_id)
        .await
    {
        Ok(v) => v,
        Err(e) => return Err(cleanup(req.client, req.plan, imported, e).await),
    };
    if let Some(pc) = &imported.private
        && let Err(e) = pc.check_head(Some(view.clone())).await
    {
        return Err(cleanup(req.client, req.plan, imported, e).await);
    }
    let body = certificate_body(
        req.snapshot,
        req.descriptor,
        &inv,
        &ds,
        &view,
        &validation,
        req.owner.signing_key_ref(),
        req.now_unix_ms,
    );
    let mut body = body;
    body.source.source_rechecked = rechecked;
    let certificate = match sign_certificate(&req.owner, body) {
        Ok(c) => c,
        Err(e) => return Err(cleanup(req.client, req.plan, imported, e).await),
    };
    imported.view = view;
    Ok(MigrationOutcome {
        inventory: inv,
        verification,
        validation,
        certificate,
        imported,
    })
}
