//! The whole migration of one collection (spec §21.2): freeze check → inventory → verify →
//! extract (owner side) → import → validate → owner-signed certificate.
//!
//! On a failure after the destination was created, the destination collection is deleted
//! (a half-imported collection is never left looking like a migration result) and the error
//! says so.

use std::fmt;
use std::sync::Arc;

use sec_client::{OwnerKeys, SecClient};
use sec_protocol::{ErrorCode, SecError};

use crate::certificate::{MigrationCertificate, certificate_body, sign_certificate};
use crate::classify::classify;
use crate::descriptor::LegacyCollectionDescriptor;
use crate::error::{Result, fail};
use crate::extract::{ExtractInputs, extract};
use crate::import::{ImportContext, Imported, import};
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
    /// Unix time of the certificate (milliseconds).
    pub now_unix_ms: u64,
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

async fn cleanup(client: &SecClient, imported: &Imported, cause: SecError) -> SecError {
    crate::import::abandon(
        client,
        &imported.manifest.manifest.collection_id,
        "migration",
        cause,
    )
    .await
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
    };
    let mut imported = import(&ctx, req.plan, &ds).await?;
    let vctx = ValidationContext {
        client: req.client,
        owner: Some(&req.owner),
    };
    let validation = match validate(vctx, &ds, &mut imported, &req.plan.validation).await {
        Ok(v) => v,
        Err(e) => return Err(cleanup(req.client, &imported, e).await),
    };
    if let Err(e) = require_ok(&validation) {
        return Err(cleanup(req.client, &imported, e).await);
    }
    // The certificate names the state after validation (private searches advance the
    // access revision and roots).
    let view = match req
        .client
        .get_collection(&imported.manifest.manifest.collection_id)
        .await
    {
        Ok(v) => v,
        Err(e) => return Err(cleanup(req.client, &imported, e).await),
    };
    if let Some(pc) = &imported.private
        && let Err(e) = pc.check_head(Some(view.clone())).await
    {
        return Err(cleanup(req.client, &imported, e).await);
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
    let certificate = match sign_certificate(&req.owner, body) {
        Ok(c) => c,
        Err(e) => return Err(cleanup(req.client, &imported, e).await),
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
