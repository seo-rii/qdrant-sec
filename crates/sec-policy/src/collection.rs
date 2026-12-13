//! New manifests (`CreateCollection`, `Import`).

use sec_crypto::sign::{manifest_message, verify_export_manifest, verify_with_any};
use sec_protocol::manifest::{AuthorityRef, SecurityManifest, Signature, SignedManifest};
use sec_protocol::wire::SignedExportManifest;
use sec_protocol::{ErrorCode, SecError};

use crate::checks::{check_ckks_worker, fail};
use crate::context::PolicyConfig;
use crate::plan::ManifestToStore;

/// Validate a new manifest and decide who signs it.
///
/// - `SecurityManifest::validate()` (structure, limits, profile/authority/payload rules).
/// - CKKS profiles: the context digest and profile name must be those of a configured worker
///   (`CONTEXT_MISMATCH`), the fake backend only with `allow_fake_ckks`.
/// - Client-keyed profiles: an owner signature from a key listed in the manifest is required
///   and verified (`SIGNATURE_INVALID`).
/// - Managed profiles: no owner signature (`INVALID_ARGUMENT`); authority must be
///   `Service { cfg.service_authority }` (`POLICY_MISMATCH`); the executor signs.
pub(crate) fn plan_manifest(
    manifest: SecurityManifest,
    owner_signature: Option<Signature>,
    cfg: &PolicyConfig,
) -> Result<ManifestToStore, SecError> {
    manifest.validate()?;
    if manifest.ckks.is_some() {
        check_ckks_worker(&manifest, cfg)?;
    }
    if manifest.profile.is_client_keyed() {
        let Some(signature) = owner_signature else {
            return fail(ErrorCode::SignatureInvalid, "owner signature required");
        };
        verify_with_any(
            &manifest.owner_signing_keys,
            &manifest_message(&manifest),
            &signature,
        )?;
        Ok(ManifestToStore::OwnerSigned(SignedManifest {
            manifest,
            signature,
        }))
    } else {
        if owner_signature.is_some() {
            return fail(
                ErrorCode::InvalidArgument,
                "managed profiles are signed by the service, not the owner",
            );
        }
        match &manifest.authority {
            AuthorityRef::Service { key } if key == &cfg.service_authority => {}
            _ => {
                return fail(
                    ErrorCode::PolicyMismatch,
                    "authority key does not match the service authority",
                );
            }
        }
        Ok(ManifestToStore::ServiceToSign(manifest))
    }
}

/// Import lineage: signed by an accepted export authority, same tenant and profile, and the
/// import must create a new incarnation.
pub(crate) fn check_import_source(
    source: &SignedExportManifest,
    manifest: &SecurityManifest,
    cfg: &PolicyConfig,
) -> Result<(), SecError> {
    let authorities = cfg.export_authorities();
    let Some(key) = authorities
        .iter()
        .find(|k| k.key_id == source.signature.key_id)
    else {
        return fail(
            ErrorCode::SignatureInvalid,
            "export manifest signed by an unknown authority",
        );
    };
    verify_export_manifest(key, source)?;
    let s = &source.manifest;
    if s.tenant_id != manifest.tenant_id {
        return fail(
            ErrorCode::PermissionDenied,
            "export belongs to a different tenant",
        );
    }
    if s.profile != manifest.profile {
        return fail(
            ErrorCode::PolicyMismatch,
            "import profile differs from the exported profile",
        );
    }
    if s.incarnation_id == manifest.incarnation_id || s.collection_id == manifest.collection_id {
        return fail(
            ErrorCode::InvalidArgument,
            "import must create a new collection and incarnation",
        );
    }
    Ok(())
}
