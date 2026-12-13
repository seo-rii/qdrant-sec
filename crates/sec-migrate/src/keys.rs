//! Legacy key material and trust.
//!
//! - [`LegacyTrust`]: public verification keys and the acceptance policy the legacy server
//!   enforced (client payload / client CKKS signing keys, expected rk ids and epochs, the CKKS
//!   context, private manifest signing keys).
//! - [`LegacyKeyring`]: legacy **resource keys** of server-managed providers (raw, or wrapped
//!   under a legacy master key and unwrapped here). Lookup is by exact envelope metadata
//!   `(key_id, material_fingerprint, rk_id, rk_epoch)`; there is no trial decryption (legacy
//!   `AeadKeyring` rule).
//! - [`TrustedMigrationWorker`]: the only holder of a keyring that may open server-managed
//!   envelopes (spec §21.1). It must be explicitly authorized for one source collection.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use sec_crypto::SecretKey32;
use sec_crypto::legacy::managed::{
    LegacyEncryptedEnvelope, LegacyStoredPayload, open_ckks_vector, open_stored_payload,
};
use sec_crypto::legacy::resource_key::{LegacyWrapContext, LegacyWrappedKeyBlob, unwrap_blob};
use sec_protocol::{ErrorCode, SecError};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::classify::LegacyVerifiedCkksVector;
use crate::error::{Result, err, fail, io, json};

pub const KEYRING_FORMAT: &str = "qdrant-sec-legacy-keyring/v1";
pub const TRUST_FORMAT: &str = "qdrant-sec-legacy-trust/v1";
/// Acknowledgement an operator must give to run the trusted migration worker: it decrypts
/// server-managed legacy data in this process (spec §21.1).
pub const TRUSTED_WORKER_ACK: &str = "qdrant-sec-migrate-trusted-worker-decrypts-managed-data-v1";
const MAX_KEY_FILE: u64 = 1 << 20;

// ---------------------------------------------------------------------------------------------
// Trust (public)
// ---------------------------------------------------------------------------------------------

/// Legacy `payload/client-aead@v1` options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientPayloadPolicy {
    pub expected_rk_id: String,
    pub min_rk_epoch: u64,
    pub max_rk_epoch: u64,
    /// `signature_public_keys`: key id -> base64url Ed25519 public key (at most 8).
    pub signature_public_keys: BTreeMap<String, String>,
}

/// Legacy `vector/client-ckks@v1` options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCkksPolicy {
    pub key_id: String,
    pub expected_rk_id: String,
    pub min_rk_epoch: u64,
    pub max_rk_epoch: u64,
    /// Digest of the active public material (`CkksPublicMaterial::digest_for`).
    pub context_digest: String,
    pub security_profile: String,
    pub max_slots: u64,
    pub signature_public_keys: BTreeMap<String, String>,
}

/// Public trust configuration of one legacy collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyTrust {
    pub format: String,
    #[serde(default)]
    pub client_payload: Option<ClientPayloadPolicy>,
    #[serde(default)]
    pub client_ckks: Option<ClientCkksPolicy>,
    /// Private ORAM manifest signing keys: key id -> base64url Ed25519 public key.
    #[serde(default)]
    pub private_signing_keys: BTreeMap<String, String>,
    /// Expected context digest of trusted-bridge CKKS sidecars (checked after opening).
    #[serde(default)]
    pub trusted_ckks_context_digest: Option<String>,
}

impl LegacyTrust {
    pub fn empty() -> Self {
        LegacyTrust {
            format: TRUST_FORMAT.to_owned(),
            client_payload: None,
            client_ckks: None,
            private_signing_keys: BTreeMap::new(),
            trusted_ckks_context_digest: None,
        }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let t: Self = serde_json::from_slice(bytes).map_err(json("legacy trust file"))?;
        if t.format != TRUST_FORMAT {
            return fail(
                ErrorCode::InvalidArgument,
                "unsupported legacy trust format",
            );
        }
        let too_many = |m: &BTreeMap<String, String>| m.len() > 8;
        if t.client_payload
            .as_ref()
            .is_some_and(|p| too_many(&p.signature_public_keys) || p.min_rk_epoch > p.max_rk_epoch)
            || t.client_ckks.as_ref().is_some_and(|p| {
                too_many(&p.signature_public_keys) || p.min_rk_epoch > p.max_rk_epoch
            })
        {
            return fail(ErrorCode::InvalidArgument, "invalid legacy trust policy");
        }
        Ok(t)
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::from_json(&fs_err::read(path).map_err(io)?)
    }
}

// ---------------------------------------------------------------------------------------------
// Keyring (secret)
// ---------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct MasterKeyEntry {
    name: String,
    key_b64: String,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct WrappedEntry {
    #[zeroize(skip)]
    blob: LegacyWrappedKeyBlob,
    material_name: String,
    #[serde(default)]
    scope: Option<String>,
    wrap_algorithm: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct ResourceKeyEntry {
    key_id: String,
    material_fingerprint: String,
    #[serde(default)]
    rk_id: String,
    #[serde(default)]
    rk_epoch: Option<u64>,
    #[serde(default)]
    key_b64: Option<String>,
    #[serde(default)]
    wrapped: Option<WrappedEntry>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct KeyringFile {
    format: String,
    #[serde(default)]
    master_keys: Vec<MasterKeyEntry>,
    resource_keys: Vec<ResourceKeyEntry>,
}

/// Envelope metadata a resource key is registered under.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceKeyRef {
    pub key_id: String,
    pub material_fingerprint: String,
    pub rk_id: String,
    pub rk_epoch: Option<u64>,
}

impl ResourceKeyRef {
    pub fn of(env: &LegacyEncryptedEnvelope) -> Self {
        ResourceKeyRef {
            key_id: env.key_id.clone(),
            material_fingerprint: env.material_fingerprint.clone(),
            rk_id: env.rk_id.clone(),
            rk_epoch: env.rk_epoch,
        }
    }
}

/// Legacy resource keys (secret). `Debug` prints only the references.
pub struct LegacyKeyring {
    keys: BTreeMap<ResourceKeyRef, SecretKey32>,
}

impl fmt::Debug for LegacyKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyKeyring")
            .field("keys", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

fn secret_b64(text: &str) -> Result<SecretKey32> {
    let bytes = Zeroizing::new(
        sec_crypto::legacy::encoding::b64_decode_exact(text, 32)
            .map_err(|_| SecError::invalid("malformed legacy key"))?,
    );
    SecretKey32::from_slice(&bytes).map_err(|_| SecError::invalid("malformed legacy key"))
}

impl LegacyKeyring {
    pub fn new() -> Self {
        LegacyKeyring {
            keys: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, r: ResourceKeyRef, key: SecretKey32) -> Result<()> {
        if r.rk_id.is_empty() != r.rk_epoch.is_none() || r.material_fingerprint.is_empty() {
            return fail(
                ErrorCode::InvalidArgument,
                "legacy resource key reference is incomplete",
            );
        }
        if self.keys.insert(r, key).is_some() {
            return fail(
                ErrorCode::InvalidArgument,
                "duplicate legacy resource key reference",
            );
        }
        Ok(())
    }

    /// Parse a keyring file. Wrapped keys are unwrapped with the listed master keys.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let file: KeyringFile =
            serde_json::from_slice(bytes).map_err(json("legacy keyring file"))?;
        if file.format != KEYRING_FORMAT {
            return fail(
                ErrorCode::InvalidArgument,
                "unsupported legacy keyring format",
            );
        }
        let mut masters = BTreeMap::new();
        for m in &file.master_keys {
            masters.insert(m.name.clone(), secret_b64(&m.key_b64)?);
        }
        let mut ring = LegacyKeyring::new();
        for e in &file.resource_keys {
            let key = match (&e.key_b64, &e.wrapped) {
                (Some(k), None) => secret_b64(k)?,
                (None, Some(w)) => {
                    let master = masters.get(&w.blob.mk_id).ok_or_else(|| {
                        SecError::invalid("wrapped resource key names an unknown master key")
                    })?;
                    let ctx = LegacyWrapContext {
                        material_name: &w.material_name,
                        rk_epoch: e.rk_epoch,
                        scope: w.scope.as_deref(),
                        wrapped_by: &w.blob.mk_id,
                        wrap_algorithm: &w.wrap_algorithm,
                    };
                    unwrap_blob(master, &w.blob, &ctx).map_err(SecError::from)?
                }
                _ => {
                    return fail(
                        ErrorCode::InvalidArgument,
                        "a resource key needs exactly one of key_b64 or wrapped",
                    );
                }
            };
            ring.insert(
                ResourceKeyRef {
                    key_id: e.key_id.clone(),
                    material_fingerprint: e.material_fingerprint.clone(),
                    rk_id: e.rk_id.clone(),
                    rk_epoch: e.rk_epoch,
                },
                key,
            )?;
        }
        Ok(ring)
    }

    /// Load a keyring file; refuses files that group/other can access.
    pub fn load(path: &Path) -> Result<Self> {
        check_private_file(path)?;
        let meta = fs_err::metadata(path).map_err(io)?;
        if meta.len() > MAX_KEY_FILE {
            return fail(ErrorCode::LimitExceeded, "legacy keyring file too large");
        }
        let bytes = Zeroizing::new(fs_err::read(path).map_err(io)?);
        Self::from_json(&bytes)
    }

    pub fn refs(&self) -> impl Iterator<Item = &ResourceKeyRef> {
        self.keys.keys()
    }

    fn lookup(&self, env: &LegacyEncryptedEnvelope) -> Result<&SecretKey32> {
        self.keys.get(&ResourceKeyRef::of(env)).ok_or_else(|| {
            err(
                ErrorCode::NotFound,
                "no legacy resource key matches the envelope metadata",
            )
        })
    }
}

impl Default for LegacyKeyring {
    fn default() -> Self {
        Self::new()
    }
}

/// Refuse anything but a regular file without group/other permissions.
pub fn check_private_file(path: &Path) -> Result<()> {
    let md = fs_err::symlink_metadata(path).map_err(io)?;
    if !md.file_type().is_file() {
        return fail(
            ErrorCode::PermissionDenied,
            "key file must be a regular file",
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if md.permissions().mode() & 0o077 != 0 {
            return fail(
                ErrorCode::PermissionDenied,
                "key file must not be accessible by group or others (use mode 0600)",
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Trusted migration worker
// ---------------------------------------------------------------------------------------------

/// Explicit authorization of the trusted migration worker for one source collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerAuthorization {
    /// The legacy crypto collection id this worker may decrypt.
    pub crypto_collection_id: String,
    /// Who authorized it (recorded in reports).
    pub operator: String,
    /// Must equal [`TRUSTED_WORKER_ACK`].
    pub ack: String,
}

/// Decrypts server-managed legacy envelopes of exactly one collection.
pub struct TrustedMigrationWorker {
    keyring: LegacyKeyring,
    auth: WorkerAuthorization,
}

impl fmt::Debug for TrustedMigrationWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedMigrationWorker")
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl TrustedMigrationWorker {
    pub fn authorize(keyring: LegacyKeyring, auth: WorkerAuthorization) -> Result<Self> {
        if auth.ack != TRUSTED_WORKER_ACK {
            return fail(
                ErrorCode::PermissionDenied,
                "trusted migration worker is not acknowledged",
            );
        }
        if auth.crypto_collection_id.is_empty() || auth.operator.is_empty() {
            return fail(
                ErrorCode::InvalidArgument,
                "worker authorization needs a collection and an operator",
            );
        }
        Ok(TrustedMigrationWorker { keyring, auth })
    }

    pub fn authorization(&self) -> &WorkerAuthorization {
        &self.auth
    }

    fn check_collection(&self, collection: &str) -> Result<()> {
        if collection != self.auth.crypto_collection_id {
            return fail(
                ErrorCode::PermissionDenied,
                "trusted migration worker is not authorized for this collection",
            );
        }
        Ok(())
    }

    /// Open a `$qdrant_sec` payload/metadata value (any historical encryption epoch).
    pub fn open_payload(
        &self,
        collection: &str,
        point_id: &str,
        field_path: &str,
        stored: &LegacyStoredPayload,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check_collection(collection)?;
        let rk = self.keyring.lookup(&stored.envelope)?;
        let pt = open_stored_payload(rk, stored, collection, point_id, field_path, None, None)
            .map_err(SecError::from)?;
        Ok(Zeroizing::new(pt.expose().to_vec()))
    }

    /// Open a trusted-bridge CKKS sidecar and check the bound metadata.
    pub fn open_trusted_ckks(
        &self,
        collection: &str,
        point_id: &str,
        vector_name: &str,
        env: &LegacyEncryptedEnvelope,
    ) -> Result<LegacyVerifiedCkksVector> {
        self.check_collection(collection)?;
        let rk = self.keyring.lookup(env)?;
        let pt =
            open_ckks_vector(rk, env, collection, point_id, vector_name).map_err(SecError::from)?;
        let v: LegacyVerifiedCkksVector = serde_json::from_slice(pt.expose()).map_err(|_| {
            err(
                ErrorCode::IntegrityViolation,
                "malformed trusted CKKS plaintext",
            )
        })?;
        if v.key_id != env.key_id || v.vector_name != vector_name || v.slots == 0 {
            return fail(
                ErrorCode::ContextMismatch,
                "trusted CKKS plaintext does not match its envelope",
            );
        }
        Ok(v)
    }
}
