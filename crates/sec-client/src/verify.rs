//! Verification against a pinned service authority (spec §10, §15).
//!
//! The service authority key is learned from `GET /capabilities` but is **never** trusted
//! because the server says so: the caller pins the expected key ([`AuthorityTrust::Pinned`]),
//! or explicitly opts into trust on first use ([`AuthorityTrust::TrustOnFirstUse`], off by
//! default). A [`Verifier`] holds the accepted key and checks every signed object the service
//! returns.

use sec_crypto::sign::{
    verify_export_manifest, verify_message, verify_receipt, verify_session_grant,
    verify_signed_head, verify_signed_manifest,
};
use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::head::{SignedStateHead, StateHead, head_signing_message};
use sec_protocol::ids::{CollectionId, RequestId, TenantId};
use sec_protocol::manifest::{
    AuthorityRef, SecurityManifest, SignedManifest, SigningKeyRef, manifest_signing_message,
};
use sec_protocol::profile::Operation;
use sec_protocol::request::{OperationStatus, SignedReceipt};
use sec_protocol::wire::{CollectionView, SignedExportManifest, SignedSessionGrant};
use sec_protocol::{Digest32, ErrorCode, SecError};

use crate::error::{Result, err, integrity};

/// How the client decides which service authority key to trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityTrust {
    /// The expected authority key, distributed out of band (recommended).
    Pinned(SigningKeyRef),
    /// Accept whatever key `GET /capabilities` returns first. Only for bootstrapping or
    /// development: an attacker in the network path on first contact wins.
    TrustOnFirstUse,
}

/// Verifies service-signed objects against one accepted authority key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verifier {
    authority: SigningKeyRef,
}

fn sig_invalid(message: &'static str) -> SecError {
    err(ErrorCode::SignatureInvalid, message)
}

/// Same key material and algorithm (key ids must match as well).
pub fn same_key(a: &SigningKeyRef, b: &SigningKeyRef) -> bool {
    a.key_id == b.key_id && a.alg == b.alg && a.public_key == b.public_key
}

impl Verifier {
    pub fn new(authority: SigningKeyRef) -> Self {
        Verifier { authority }
    }

    /// Accept `served` (from `GET /capabilities`) under `trust`.
    pub fn accept(trust: &AuthorityTrust, served: &SigningKeyRef) -> Result<Self> {
        match trust {
            AuthorityTrust::Pinned(pin) => {
                if !same_key(pin, served) {
                    return Err(sig_invalid(
                        "service authority key does not match the pinned key",
                    ));
                }
                Ok(Verifier::new(pin.clone()))
            }
            AuthorityTrust::TrustOnFirstUse => {
                tracing::warn!("service authority key accepted on first use (not pinned)");
                Ok(Verifier::new(served.clone()))
            }
        }
    }

    pub fn authority(&self) -> &SigningKeyRef {
        &self.authority
    }

    /// Signature, structure and authority of a manifest. A service-authority manifest must
    /// name and be signed by the pinned authority; an owner manifest must be signed by one of
    /// its listed owner keys (use [`Self::verify_owner_manifest`] to pin the owner too).
    pub fn verify_manifest(&self, signed: &SignedManifest) -> Result<()> {
        signed.manifest.validate()?;
        if let AuthorityRef::Service { key } = &signed.manifest.authority
            && !same_key(key, &self.authority)
        {
            return Err(sig_invalid(
                "manifest names a service authority other than the pinned key",
            ));
        }
        verify_signed_manifest(signed)?;
        Ok(())
    }

    /// [`Self::verify_manifest`] plus: signed by exactly `owner` (which must be listed).
    pub fn verify_owner_manifest(
        &self,
        signed: &SignedManifest,
        owner: &SigningKeyRef,
    ) -> Result<()> {
        self.verify_manifest(signed)?;
        let m = &signed.manifest;
        if m.authority != AuthorityRef::Owner {
            return Err(err(
                ErrorCode::PolicyMismatch,
                "collection is not owner-authorized",
            ));
        }
        if m.owner_key(&owner.key_id)
            .is_none_or(|k| !same_key(k, owner))
        {
            return Err(sig_invalid("owner key is not listed in the manifest"));
        }
        if signed.signature.key_id != owner.key_id {
            return Err(sig_invalid("manifest is not signed by the owner key"));
        }
        verify_message(
            owner,
            &manifest_signing_message(&m.manifest_digest()),
            &signed.signature,
        )?;
        Ok(())
    }

    /// A state head of `manifest`: identity, manifest digest, root set shape and signature.
    ///
    /// - service-authority collections: signed by the pinned authority;
    /// - private collections: signed by a listed owner key, or (genesis only, before the
    ///   owner's first commit) by the pinned authority;
    /// - other owner-authority collections (client_ckks_storage): by a listed owner key or the
    ///   pinned authority.
    pub fn verify_head(&self, signed: &SignedStateHead, manifest: &SecurityManifest) -> Result<()> {
        let h = &signed.head;
        h.validate()?;
        if h.collection_id != manifest.collection_id
            || h.incarnation_id != manifest.incarnation_id
            || h.manifest_digest != manifest.manifest_digest()
        {
            return Err(integrity("state head does not belong to this manifest"));
        }
        match &manifest.authority {
            AuthorityRef::Service { .. } => {
                verify_signed_head(&self.authority, signed)?;
            }
            AuthorityRef::Owner => {
                if let Some(owner) = manifest.owner_key(&signed.signature.key_id) {
                    verify_signed_head(owner, signed)?;
                } else {
                    // Private collections: only the genesis head is service-signed; every later
                    // head is signed by the owner with its commit. Other owner-authorized
                    // profiles (client_ckks_storage) have service-signed heads.
                    let genesis =
                        StateHead::genesis(h.collection_id, h.incarnation_id, h.manifest_digest);
                    if manifest.profile.is_private() && *h != genesis {
                        return Err(sig_invalid("state head is not signed by an owner key"));
                    }
                    verify_message(
                        &self.authority,
                        &head_signing_message(&h.canonical_digest()),
                        &signed.signature,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Manifest, head and the digests a collection view claims.
    pub fn verify_collection_view(&self, v: &CollectionView) -> Result<()> {
        self.verify_manifest(&v.manifest)?;
        let m = &v.manifest.manifest;
        if v.manifest_digest != m.manifest_digest() || v.policy_digest != m.policy_digest() {
            return Err(integrity(
                "collection view digests do not match its manifest",
            ));
        }
        self.verify_head(&v.head, m)
    }

    /// Authority signature of a receipt.
    pub fn verify_receipt(&self, r: &SignedReceipt) -> Result<()> {
        verify_receipt(&self.authority, r)?;
        Ok(())
    }

    /// Authority signature of a receipt plus the binding the caller expects.
    pub fn verify_receipt_for(
        &self,
        r: &SignedReceipt,
        expected: &ExpectedReceipt<'_>,
    ) -> Result<()> {
        self.verify_receipt(r)?;
        let rc = &r.receipt;
        if &rc.tenant_id != expected.tenant
            || &rc.collection_id != expected.collection
            || &rc.request_id != expected.request_id
            || &rc.request_digest != expected.request_digest
            || rc.operation != expected.operation
            || rc.status != OperationStatus::Committed
        {
            return Err(integrity("receipt does not match the request"));
        }
        Ok(())
    }

    /// Authority signature of a private session grant.
    pub fn verify_session_grant(&self, g: &SignedSessionGrant) -> Result<()> {
        verify_session_grant(&self.authority, g)?;
        Ok(())
    }

    /// Authority signature of an export manifest.
    pub fn verify_export_manifest(&self, e: &SignedExportManifest) -> Result<()> {
        verify_export_manifest(&self.authority, e)?;
        Ok(())
    }
}

/// The items of an export match its (already signature-checked) manifest: the item count and
/// the content digest over every item's canonical digest (CRYPTO_PROFILES, export items).
pub fn verify_export_content(e: &sec_protocol::wire::ExportResponse) -> Result<()> {
    let m = &e.manifest.manifest;
    if m.item_count != e.items.len() as u64 {
        return Err(integrity("export item count does not match its manifest"));
    }
    let digests: Vec<_> = e
        .items
        .iter()
        .map(sec_protocol::wire::export_item_digest)
        .collect();
    if sec_protocol::wire::export_content_digest(&digests) != m.content_digest {
        return Err(integrity(
            "export items do not match the signed content digest",
        ));
    }
    Ok(())
}

/// What a receipt must bind for a request the client sent.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedReceipt<'a> {
    pub tenant: &'a TenantId,
    pub collection: &'a CollectionId,
    pub request_id: &'a RequestId,
    pub request_digest: &'a Digest32,
    pub operation: Operation,
}
