//! Fixed collection policy: `SecurityManifest` (spec §10).

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalEncode, CanonicalWriter};
use crate::ids::{CollectionId, DisplayName, FieldPath, IncarnationId, KeyEpoch, KeyId, TenantId};
use crate::profile::{
    Distance, PayloadProtection, Profile, PublicFieldKind, ResultPrivacy, SignatureAlgorithm,
};
use crate::{Digest32, SecError, domains};

/// Hard upper bounds that no manifest may exceed, independent of configuration.
/// Top-level public field names reserved for the projection's own payload keys
/// (`_sec_lid`, `_sec_rev`, ...).
pub const RESERVED_FIELD_PREFIX: &str = "_sec_";

pub mod hard_limits {
    pub const MAX_DIMENSION: u32 = 4096;
    pub const MAX_PUBLIC_FIELDS: usize = 64;
    pub const MAX_OWNER_KEYS: usize = 8;
    pub const MAX_TREE_HEIGHT: u32 = 24;
    pub const MAX_BUCKET_SIZE: u32 = 16;
    pub const MAX_BLOCK_BYTES: u32 = 1 << 16;
    pub const MAX_TOP_K: u32 = 1000;
    pub const MAX_ROUNDS: u32 = 4096;
    pub const MAX_PATHS_PER_ROUND: u32 = 64;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKeyRef {
    pub key_id: KeyId,
    pub alg: SignatureAlgorithm,
    #[serde(with = "crate::b64::serde_bytes")]
    pub public_key: Vec<u8>,
}

impl SigningKeyRef {
    fn encode(&self, w: &mut CanonicalWriter) {
        w.str(self.key_id.as_str())
            .u8(self.alg.tag())
            .bytes(&self.public_key);
    }
}

/// Who authenticates manifests and state heads for this collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthorityRef {
    /// Client-keyed profiles: the owner's signing keys listed in the manifest.
    Owner,
    /// Managed profiles: the service authority key.
    Service { key: SigningKeyRef },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub key_id: KeyId,
    pub alg: SignatureAlgorithm,
    #[serde(with = "crate::b64::serde_bytes")]
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicField {
    pub path: FieldPath,
    pub kind: PublicFieldKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_record_bytes: u32,
    pub max_batch_records: u32,
    pub max_request_bytes: u32,
    pub max_response_bytes: u32,
    pub max_ciphertext_bytes: u32,
    pub max_public_context_bytes: u32,
    pub max_eval_key_bytes: u32,
    pub max_top_k: u32,
    pub ckks_scan_batch: u32,
    pub private_window_paths: u32,
    pub private_rounds: u32,
    pub private_writeback_bytes: u32,
    pub max_stash_blocks: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_record_bytes: 1 << 20,
            max_batch_records: 256,
            max_request_bytes: 32 << 20,
            max_response_bytes: 32 << 20,
            max_ciphertext_bytes: 4 << 20,
            max_public_context_bytes: 8 << 20,
            max_eval_key_bytes: 256 << 20,
            max_top_k: 100,
            ckks_scan_batch: 64,
            private_window_paths: 16,
            private_rounds: 256,
            private_writeback_bytes: 64 << 20,
            max_stash_blocks: 256,
        }
    }
}

impl Limits {
    fn encode(&self, w: &mut CanonicalWriter) {
        w.u32(self.max_record_bytes)
            .u32(self.max_batch_records)
            .u32(self.max_request_bytes)
            .u32(self.max_response_bytes)
            .u32(self.max_ciphertext_bytes)
            .u32(self.max_public_context_bytes)
            .u32(self.max_eval_key_bytes)
            .u32(self.max_top_k)
            .u32(self.ckks_scan_batch)
            .u32(self.private_window_paths)
            .u32(self.private_rounds)
            .u32(self.private_writeback_bytes)
            .u32(self.max_stash_blocks);
    }

    fn validate(&self) -> Result<(), SecError> {
        let all = [
            self.max_record_bytes,
            self.max_batch_records,
            self.max_request_bytes,
            self.max_response_bytes,
            self.max_ciphertext_bytes,
            self.max_public_context_bytes,
            self.max_eval_key_bytes,
            self.max_top_k,
            self.ckks_scan_batch,
            self.private_window_paths,
            self.private_rounds,
            self.private_writeback_bytes,
            self.max_stash_blocks,
        ];
        if all.contains(&0) {
            return Err(SecError::invalid("every limit must be positive"));
        }
        if self.max_top_k > hard_limits::MAX_TOP_K
            || self.private_rounds > hard_limits::MAX_ROUNDS
            || self.private_window_paths > hard_limits::MAX_PATHS_PER_ROUND
        {
            return Err(SecError::invalid("limit exceeds hard upper bound"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CkksPacking {
    /// Slots `[0, dimension)` of one ciphertext hold one vector; the rest are zero.
    OneVectorPerCiphertext,
}

/// CKKS profiles of `docs/CRYPTO_PROFILES.md` as `(name, slots)`; the slot count is the
/// largest vector dimension (one vector per ciphertext). `sec_ckks::profile::PROFILES` holds
/// the full parameters; a test keeps both tables in step.
pub const CKKS_PROFILE_SLOTS: &[(&str, u32)] = &[
    ("ckks-v2-n16384-d2-s50", 8192),
    ("ckks-v2-n8192-d2-s50", 4096),
];

/// Slot count of the CKKS profile `name`, if it is one of [`CKKS_PROFILE_SLOTS`].
pub fn ckks_profile_slots(name: &str) -> Option<u32> {
    CKKS_PROFILE_SLOTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, s)| *s)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CkksProfileRef {
    /// Name of a profile in `docs/CRYPTO_PROFILES.md`, e.g. `ckks-v2-n16384-d2-s50`.
    pub profile_name: String,
    /// Digest of the serialized public crypto context actually deserialized by the worker.
    pub context_digest: Digest32,
    pub packing: CkksPacking,
    /// Multiply the inner product by a one-hot mask before decryption so that non-result
    /// slots never reach the decryptor output (spec §12.3).
    pub result_mask: bool,
    /// Whether the trusted gateway may receive plaintext vectors for ingest/query.
    pub trusted_plaintext_ingest: bool,
}

impl CkksProfileRef {
    fn encode(&self, w: &mut CanonicalWriter) {
        w.str(&self.profile_name)
            .digest(&self.context_digest)
            .u8(match self.packing {
                CkksPacking::OneVectorPerCiphertext => 1,
            })
            .bool(self.result_mask)
            .bool(self.trusted_plaintext_ingest);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HnswParams {
    pub m: u32,
    pub ef_construction: u32,
    pub ef_search: u32,
    pub max_layers: u32,
    pub fixed_neighbor_slots: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OramParams {
    pub tree_height: u32,
    pub bucket_size: u32,
    pub block_size_bytes: u32,
}

impl OramParams {
    pub fn leaf_count(&self) -> u64 {
        1u64 << self.tree_height
    }

    pub fn bucket_count(&self) -> u64 {
        (1u64 << (self.tree_height + 1)) - 1
    }

    fn encode(&self, w: &mut CanonicalWriter) {
        w.u32(self.tree_height)
            .u32(self.bucket_size)
            .u32(self.block_size_bytes);
    }

    fn validate(&self) -> Result<(), SecError> {
        if self.tree_height == 0
            || self.tree_height > hard_limits::MAX_TREE_HEIGHT
            || self.bucket_size == 0
            || self.bucket_size > hard_limits::MAX_BUCKET_SIZE
            || self.block_size_bytes < 16
            || self.block_size_bytes > hard_limits::MAX_BLOCK_BYTES
        {
            return Err(SecError::invalid("invalid ORAM parameters"));
        }
        Ok(())
    }
}

/// Fixed per-query transcript budget (spec §13.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchBudget {
    /// Rounds spent on layers above 0 (greedy descent).
    pub upper_rounds: u32,
    /// Rounds spent on layer 0 (beam search).
    pub base_rounds: u32,
    /// Exact number of HNSW ORAM paths read in every round.
    pub paths_per_round: u32,
    /// Rounds spent fetching results from the result ORAM.
    pub result_rounds: u32,
    pub result_paths_per_round: u32,
    /// Exact number of result records fetched (padded with dummies).
    pub fixed_result_k: u32,
}

impl SearchBudget {
    pub fn hnsw_rounds(&self) -> u32 {
        self.upper_rounds + self.base_rounds
    }

    pub fn total_windows(&self) -> u32 {
        self.hnsw_rounds() + self.result_rounds
    }

    fn encode(&self, w: &mut CanonicalWriter) {
        w.u32(self.upper_rounds)
            .u32(self.base_rounds)
            .u32(self.paths_per_round)
            .u32(self.result_rounds)
            .u32(self.result_paths_per_round)
            .u32(self.fixed_result_k);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateIndexParams {
    pub hnsw: HnswParams,
    pub hnsw_oram: OramParams,
    pub result_oram: OramParams,
    /// Number of logical points the index was built for (fixed; no append in R2).
    pub capacity: u32,
    pub budget: SearchBudget,
}

impl PrivateIndexParams {
    fn encode(&self, w: &mut CanonicalWriter) {
        let h = &self.hnsw;
        w.u32(h.m)
            .u32(h.ef_construction)
            .u32(h.ef_search)
            .u32(h.max_layers)
            .u32(h.fixed_neighbor_slots);
        self.hnsw_oram.encode(w);
        self.result_oram.encode(w);
        w.u32(self.capacity);
        self.budget.encode(w);
    }

    pub fn validate(&self, limits: &Limits) -> Result<(), SecError> {
        self.hnsw_oram.validate()?;
        self.result_oram.validate()?;
        let h = &self.hnsw;
        if h.m < 2
            || h.ef_construction < h.m
            || h.ef_search == 0
            || h.max_layers == 0
            || h.fixed_neighbor_slots < h.m
        {
            return Err(SecError::invalid("invalid HNSW parameters"));
        }
        if self.capacity == 0
            || u64::from(self.capacity)
                > self.hnsw_oram.leaf_count() * u64::from(self.hnsw_oram.bucket_size)
            || u64::from(self.capacity)
                > self.result_oram.leaf_count() * u64::from(self.result_oram.bucket_size)
        {
            return Err(SecError::invalid("capacity does not fit the ORAM trees"));
        }
        let b = &self.budget;
        if b.paths_per_round == 0
            || b.result_paths_per_round == 0
            || b.base_rounds == 0
            || b.result_rounds == 0
            || b.fixed_result_k == 0
            || b.fixed_result_k > limits.max_top_k
            || b.paths_per_round > limits.private_window_paths
            || b.result_paths_per_round > limits.private_window_paths
            || b.total_windows() > limits.private_rounds
            || u64::from(b.result_rounds) * u64::from(b.result_paths_per_round)
                < u64::from(b.fixed_result_k)
        {
            return Err(SecError::invalid("invalid fixed search budget"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityManifest {
    pub schema_version: u32,
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub display_name: DisplayName,
    pub profile: Profile,
    pub dimension: u32,
    pub distance: Distance,
    pub context_digest: Option<Digest32>,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub owner_signing_keys: Vec<SigningKeyRef>,
    pub authority: AuthorityRef,
    pub limits: Limits,
    pub result_privacy: ResultPrivacy,
    pub payload_protection: PayloadProtection,
    pub public_fields: Vec<PublicField>,
    pub ckks: Option<CkksProfileRef>,
    pub private_index: Option<PrivateIndexParams>,
}

impl SecurityManifest {
    /// Digest of the policy-relevant part (allowed operations, exposure, limits).
    pub fn policy_digest(&self) -> Digest32 {
        let mut w = CanonicalWriter::new(domains::POLICY);
        self.encode_policy(&mut w);
        w.digest_sha256()
    }

    fn encode_policy(&self, w: &mut CanonicalWriter) {
        w.u8(self.profile.tag())
            .u32(self.dimension)
            .u8(self.distance.tag())
            .opt(self.context_digest.as_ref(), |w, d| {
                w.digest(d);
            })
            .str(self.key_id.as_str())
            .u64(self.key_epoch.0);
        self.limits.encode(w);
        w.u8(self.result_privacy.tag())
            .u8(self.payload_protection.tag())
            .list(self.public_fields.iter(), |w, f| {
                w.str(f.path.as_str()).u8(f.kind.tag());
            })
            .opt(self.ckks.as_ref(), |w, c| c.encode(w))
            .opt(self.private_index.as_ref(), |w, p| p.encode(w));
    }

    pub fn manifest_digest(&self) -> Digest32 {
        self.canonical_digest()
    }

    pub fn owner_key(&self, key_id: &KeyId) -> Option<&SigningKeyRef> {
        self.owner_signing_keys.iter().find(|k| &k.key_id == key_id)
    }

    pub fn is_public_field(&self, path: &FieldPath) -> Option<PublicFieldKind> {
        self.public_fields
            .iter()
            .find(|f| &f.path == path)
            .map(|f| f.kind)
    }

    /// Structural validation shared by client and server. Cryptographic checks (signature,
    /// context digest of real material) happen in `sec-crypto`/`sec-policy`.
    pub fn validate(&self) -> Result<(), SecError> {
        if self.schema_version != crate::SCHEMA_VERSION {
            return Err(SecError::new(
                crate::ErrorCode::PolicyMismatch,
                "unsupported schema version",
            ));
        }
        if self.dimension == 0 || self.dimension > hard_limits::MAX_DIMENSION {
            return Err(SecError::invalid("dimension out of range"));
        }
        self.limits.validate()?;
        if self.owner_signing_keys.len() > hard_limits::MAX_OWNER_KEYS {
            return Err(SecError::invalid("too many owner keys"));
        }
        for k in &self.owner_signing_keys {
            if k.public_key.len() != 32 {
                return Err(SecError::invalid("invalid owner public key"));
            }
        }
        let mut ids: Vec<_> = self.owner_signing_keys.iter().map(|k| &k.key_id).collect();
        ids.sort();
        ids.dedup();
        if ids.len() != self.owner_signing_keys.len() {
            return Err(SecError::invalid("duplicate owner key id"));
        }
        if self.public_fields.len() > hard_limits::MAX_PUBLIC_FIELDS {
            return Err(SecError::invalid("too many public fields"));
        }
        for (i, a) in self.public_fields.iter().enumerate() {
            // The projection stores its own bookkeeping under `_sec_*` top-level keys; a
            // public field there could never be projected.
            if a.path
                .as_str()
                .split('.')
                .next()
                .is_some_and(|first| first.starts_with(RESERVED_FIELD_PREFIX))
            {
                return Err(SecError::invalid(
                    "public field names starting with _sec_ are reserved",
                ));
            }
            for b in &self.public_fields[i + 1..] {
                if a.path.overlaps(&b.path) {
                    return Err(SecError::invalid("public field paths must not overlap"));
                }
            }
        }
        let p = self.profile;
        let policy = |m: &'static str| SecError::new(crate::ErrorCode::PolicyMismatch, m);
        // Authority must match the profile's trust model.
        match (&self.authority, p.is_client_keyed()) {
            (AuthorityRef::Owner, true) => {
                if self.owner_signing_keys.is_empty() {
                    return Err(policy("client-keyed profiles require an owner signing key"));
                }
            }
            (AuthorityRef::Service { key }, false) => {
                if key.public_key.len() != 32 {
                    return Err(SecError::invalid("invalid authority public key"));
                }
            }
            _ => return Err(policy("authority does not match profile")),
        }
        // Payload protection compatibility (spec §9: no managed payload in client profiles).
        match (p, self.payload_protection) {
            (Profile::ManagedPayload, PayloadProtection::ManagedAead) => {}
            (Profile::ManagedPayload, _) => {
                return Err(policy("managed_payload requires managed_aead"));
            }
            (_, PayloadProtection::ManagedAead) => {
                return Err(policy(
                    "managed payload AEAD is only allowed in managed_payload",
                ));
            }
            _ => {}
        }
        match p {
            Profile::TrustedCkks => {
                let Some(c) = &self.ckks else {
                    return Err(policy("trusted_ckks requires a CKKS profile"));
                };
                if self.context_digest != Some(c.context_digest) {
                    return Err(SecError::new(
                        crate::ErrorCode::ContextMismatch,
                        "context digest mismatch",
                    ));
                }
            }
            Profile::ClientCkksStorage => {
                let Some(c) = &self.ckks else {
                    return Err(policy("client_ckks_storage requires a CKKS profile"));
                };
                if c.trusted_plaintext_ingest {
                    return Err(policy("client_ckks_storage never accepts plaintext"));
                }
                if self.context_digest != Some(c.context_digest) {
                    return Err(SecError::new(
                        crate::ErrorCode::ContextMismatch,
                        "context digest mismatch",
                    ));
                }
            }
            _ => {
                if self.ckks.is_some() {
                    return Err(policy("CKKS profile not allowed here"));
                }
            }
        }
        if p.is_private() {
            let Some(pi) = &self.private_index else {
                return Err(policy("private profile requires private index parameters"));
            };
            pi.validate(&self.limits)?;
            let expected = if p == Profile::PrivateAnnIdsHidden {
                ResultPrivacy::IdsHidden
            } else {
                ResultPrivacy::IdsVisible
            };
            if self.result_privacy != expected {
                return Err(policy("result privacy does not match profile"));
            }
            if p == Profile::PrivateAnnIdsHidden && !self.public_fields.is_empty() {
                return Err(policy(
                    "ids_hidden collections cannot project public fields",
                ));
            }
        } else {
            if self.private_index.is_some() {
                return Err(policy(
                    "private index parameters only allowed in private profiles",
                ));
            }
            if self.result_privacy != ResultPrivacy::IdsVisible {
                return Err(policy("ids_hidden requires private_ann_ids_hidden"));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for SecurityManifest {
    const DOMAIN: &'static str = domains::MANIFEST;

    fn encode_fields(&self, w: &mut CanonicalWriter) {
        w.u32(self.schema_version)
            .str(self.tenant_id.as_str())
            .uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid())
            .str(self.display_name.as_str());
        self.encode_policy(w);
        w.list(self.owner_signing_keys.iter(), |w, k| k.encode(w));
        match &self.authority {
            AuthorityRef::Owner => {
                w.u8(1);
            }
            AuthorityRef::Service { key } => {
                w.u8(2);
                key.encode(w);
            }
        }
    }
}

/// Message signed for a manifest: domain-separated wrapper around the manifest digest.
pub fn manifest_signing_message(manifest_digest: &Digest32) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domains::MANIFEST_SIGNATURE);
    w.digest(manifest_digest);
    w.finish()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub manifest: SecurityManifest,
    pub signature: Signature,
}
