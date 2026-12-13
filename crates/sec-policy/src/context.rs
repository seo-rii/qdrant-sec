//! Inputs of [`crate::validate`] besides the command: who is asking ([`Principal`]), the
//! verified state of the target collection ([`CollectionContext`]) and deployment settings
//! ([`PolicyConfig`]).

use std::collections::{BTreeMap, BTreeSet};

use sec_protocol::head::SignedStateHead;
use sec_protocol::ids::{CollectionId, FieldPath, TenantId};
use sec_protocol::manifest::{AuthorityRef, SecurityManifest, SignedManifest, SigningKeyRef};
use sec_protocol::profile::{Permission, Profile};
use sec_protocol::wire::{CkksProfileInfo, CollectionStatus};
use sec_protocol::{Digest32, ErrorCode, SecError};

/// An authenticated caller. Built by `sec-service` from the bearer token; the private owner
/// signature never replaces it (spec §11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Audit-safe name of the caller (e.g. the token label). Never a secret.
    pub subject: String,
    /// Tenant the caller is bound to. Every collection access is scoped to it.
    pub tenant_id: TenantId,
    pub permissions: BTreeSet<Permission>,
}

impl Principal {
    pub fn new(
        subject: impl Into<String>,
        tenant_id: TenantId,
        permissions: impl IntoIterator<Item = Permission>,
    ) -> Self {
        Principal {
            subject: subject.into(),
            tenant_id,
            permissions: permissions.into_iter().collect(),
        }
    }

    pub fn has(&self, permission: Permission) -> bool {
        self.permissions.contains(&permission)
    }
}

/// Deployment settings the policy needs. Constructed once per request (`now_ms` changes).
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    /// Current time (Unix ms) used for request expiry and session deadlines.
    pub now_ms: u64,
    /// Tolerated clock difference between client and service for `expires_at_unix_ms`.
    pub max_clock_skew_ms: u64,
    /// Longest accepted request lifetime: `expires_at_unix_ms <= now + ttl + skew`. Bounds how
    /// long replay nonces must be retained.
    pub max_request_ttl_ms: u64,
    /// Accepted private session TTL range (`OpenSessionRequest::ttl_ms`).
    pub min_session_ttl_ms: u64,
    pub max_session_ttl_ms: u64,
    /// Accept CKKS profiles whose worker is the test-only fake backend. **false in production**.
    pub allow_fake_ckks: bool,
    /// The service authority key. Managed manifests must name exactly this key.
    pub service_authority: SigningKeyRef,
    /// Earlier service authority keys still accepted on *stored* manifests (key rotation).
    /// New collections always use `service_authority`.
    pub retired_service_authorities: Vec<SigningKeyRef>,
    /// Additional authorities whose signed export manifests may be imported (cross-deployment
    /// migration). The service's own keys are always accepted.
    pub trusted_export_authorities: Vec<SigningKeyRef>,
    /// CKKS contexts actually loaded by the configured worker(s), as reported by the worker
    /// pool after recomputing the context digest from the exported public material.
    pub ckks_profiles: Vec<CkksProfileInfo>,
    /// Tenants allowed to use a CKKS context (by context digest). A context missing from the
    /// map is shared by every tenant. All tenants of one context share one worker key, so any
    /// principal of any of them holding create, write_data and search can recover the vector
    /// of any ciphertext made under it (SECURITY_MODEL §2.6): dedicate a context per tenant.
    pub ckks_context_tenants: BTreeMap<Digest32, BTreeSet<TenantId>>,
}

impl PolicyConfig {
    /// Production defaults: 30 s skew, 15 min request TTL, sessions 1 s ..= 10 min, no fake
    /// CKKS, no configured CKKS profiles.
    pub fn new(now_ms: u64, service_authority: SigningKeyRef) -> Self {
        PolicyConfig {
            now_ms,
            max_clock_skew_ms: 30_000,
            max_request_ttl_ms: 15 * 60_000,
            min_session_ttl_ms: 1_000,
            max_session_ttl_ms: 10 * 60_000,
            allow_fake_ckks: false,
            service_authority,
            retired_service_authorities: Vec::new(),
            trusted_export_authorities: Vec::new(),
            ckks_profiles: Vec::new(),
            ckks_context_tenants: BTreeMap::new(),
        }
    }

    /// Whether `tenant` may use the CKKS context `context_digest`.
    pub fn ckks_context_allows(&self, context_digest: &Digest32, tenant: &TenantId) -> bool {
        self.ckks_context_tenants
            .get(context_digest)
            .is_none_or(|t| t.contains(tenant))
    }

    pub(crate) fn is_service_key(&self, key: &SigningKeyRef) -> bool {
        &self.service_authority == key || self.retired_service_authorities.contains(key)
    }

    pub(crate) fn export_authorities(&self) -> Vec<SigningKeyRef> {
        let mut keys = vec![self.service_authority.clone()];
        keys.extend(self.retired_service_authorities.iter().cloned());
        keys.extend(self.trusted_export_authorities.iter().cloned());
        keys
    }
}

/// Verified state of an existing collection, loaded by the executor from the state store.
///
/// **The manifest signature is verified here**, in [`CollectionContext::verify`], not by the
/// caller: the fields are private, so a context that did not pass verification cannot reach
/// [`crate::validate`]. The executor may cache a verified context per
/// `(collection_id, manifest_digest)`.
#[derive(Debug, Clone)]
pub struct CollectionContext {
    manifest: SignedManifest,
    manifest_digest: Digest32,
    policy_digest: Digest32,
    head: SignedStateHead,
    status: CollectionStatus,
    protected_paths: Vec<FieldPath>,
}

fn corrupt(message: &'static str) -> SecError {
    SecError::new(ErrorCode::IntegrityViolation, message)
}

impl CollectionContext {
    /// Verify stored collection state:
    ///
    /// - the manifest is structurally valid (`SecurityManifest::validate`);
    /// - its signature verifies against the authority it declares, and a `Service` authority
    ///   is one of this deployment's service keys (current or retired);
    /// - the head references this manifest (collection, incarnation, manifest digest) and has a
    ///   sorted, duplicate-free root set.
    ///
    /// The head *signature* is not verified here: genesis heads of client-keyed collections are
    /// produced by the service before any owner commit, and the policy uses the head only as a
    /// monotonic hint (never as a CAS value; the executor re-checks revisions in its
    /// transaction).
    ///
    /// `protected_paths` are the protected (encrypted) field paths the store has recorded for
    /// this collection; filters and public fields that overlap any of them are rejected.
    ///
    /// Failures mean the stored state is corrupt or was produced under a different authority:
    /// `INTEGRITY_VIOLATION`.
    pub fn verify(
        manifest: SignedManifest,
        head: SignedStateHead,
        status: CollectionStatus,
        protected_paths: Vec<FieldPath>,
        cfg: &PolicyConfig,
    ) -> Result<Self, SecError> {
        manifest
            .manifest
            .validate()
            .map_err(|_| corrupt("stored manifest is invalid"))?;
        if let AuthorityRef::Service { key } = &manifest.manifest.authority
            && !cfg.is_service_key(key)
        {
            return Err(corrupt(
                "stored manifest names an unknown service authority",
            ));
        }
        sec_crypto::sign::verify_signed_manifest(&manifest)
            .map_err(|_| corrupt("stored manifest signature does not verify"))?;
        let manifest_digest = manifest.manifest.manifest_digest();
        let policy_digest = manifest.manifest.policy_digest();
        let h = &head.head;
        if h.collection_id != manifest.manifest.collection_id
            || h.incarnation_id != manifest.manifest.incarnation_id
            || h.manifest_digest != manifest_digest
        {
            return Err(corrupt("state head does not reference the manifest"));
        }
        h.validate()
            .map_err(|_| corrupt("state head root set is malformed"))?;
        Ok(CollectionContext {
            manifest,
            manifest_digest,
            policy_digest,
            head,
            status,
            protected_paths,
        })
    }

    pub fn signed_manifest(&self) -> &SignedManifest {
        &self.manifest
    }

    pub fn manifest(&self) -> &SecurityManifest {
        &self.manifest.manifest
    }

    pub fn manifest_digest(&self) -> &Digest32 {
        &self.manifest_digest
    }

    pub fn policy_digest(&self) -> &Digest32 {
        &self.policy_digest
    }

    pub fn head(&self) -> &SignedStateHead {
        &self.head
    }

    pub fn status(&self) -> CollectionStatus {
        self.status
    }

    pub fn protected_paths(&self) -> &[FieldPath] {
        &self.protected_paths
    }

    pub fn collection_id(&self) -> CollectionId {
        self.manifest.manifest.collection_id
    }

    pub fn profile(&self) -> Profile {
        self.manifest.manifest.profile
    }
}
