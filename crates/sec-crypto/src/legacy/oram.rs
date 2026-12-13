//! Legacy private HNSW ORAM v1 and private result ORAM v1 signature messages, and the append
//! client checkpoint digest v2 (family B; notes 01 §7, §8, §11).

#[cfg(feature = "legacy-vectors")]
use std::collections::HashSet;

use super::encoding::{LegacyWriter, b64_encode};
#[cfg(feature = "legacy-vectors")]
use crate::{CryptoError, Result};

pub const HNSW_MANIFEST_DOMAIN: &str = "qdrant-sec/private-hnsw-oram-manifest-signature/v1";
pub const HNSW_COMMIT_DOMAIN: &str = "qdrant-sec/private-hnsw-oram-commit-signature/v1";
pub const HNSW_READ_PATHS_DOMAIN: &str = "qdrant-sec/private-hnsw-oram-read-paths-signature/v1";
pub const RESULT_MANIFEST_DOMAIN: &str = "qdrant-sec/private-result-oram-manifest-signature/v1";
pub const RESULT_COMMIT_DOMAIN: &str = "qdrant-sec/private-result-oram-commit-signature/v1";
pub const RESULT_READ_BUCKETS_DOMAIN: &str =
    "qdrant-sec/private-result-oram-read-buckets-signature/v1";
pub const APPEND_CHECKPOINT_DIGEST_DOMAIN: &str =
    "qdrant-sec/private-oram-append-client-checkpoint-digest/v2";

/// Legacy path id: b64url of the u64be leaf index (11 chars).
pub fn path_id(leaf: u64) -> String {
    b64_encode(&leaf.to_be_bytes())
}

/// Signed fields of the HNSW ORAM v1 manifest (`owner_signing_key_id` and `created_at_unix`
/// exist in the legacy struct but are **not** signed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyHnswOramManifest {
    pub version: u16,
    pub provider: String,
    pub binding: String,
    pub collection_id: String,
    pub vector_name: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    pub dim: u32,
    /// `"cosine" | "dot" | "euclid" | "manhattan"`.
    pub distance: String,
    pub m: u32,
    pub ef_construction: u32,
    pub max_layers: u32,
    pub fixed_neighbor_slots: u32,
    /// `"path_oram"`.
    pub oram_kind: String,
    pub bucket_size: u32,
    pub block_size_bytes: u32,
    pub tree_height: u32,
    pub path_batch_size: u32,
    pub fixed_budget_enabled: bool,
    pub upper_layer_steps: u32,
    pub base_layer_steps: u32,
    pub paths_per_round: u32,
    pub fixed_result_k: u32,
    pub index_epoch: u64,
    pub root_hash: String,
    pub bucket_count: u64,
    pub logical_node_count: u64,
    pub dummy_node_count: u64,
    /// `"ids_visible" | "private_payload_oram_required"`.
    pub result_privacy: String,
}

impl LegacyHnswOramManifest {
    pub fn signature_message(&self) -> Vec<u8> {
        let mut w = LegacyWriter::family_b(HNSW_MANIFEST_DOMAIN);
        w.u16(self.version)
            .str(&self.provider)
            .str(&self.binding)
            .str(&self.collection_id)
            .str(&self.vector_name)
            .str(&self.key_id)
            .str(&self.rk_id)
            .u64(self.rk_epoch)
            .u32(self.dim)
            .str(&self.distance)
            .u32(self.m)
            .u32(self.ef_construction)
            .u32(self.max_layers)
            .u32(self.fixed_neighbor_slots)
            .str(&self.oram_kind)
            .u32(self.bucket_size)
            .u32(self.block_size_bytes)
            .u32(self.tree_height)
            .u32(self.path_batch_size)
            .bool(self.fixed_budget_enabled)
            .u32(self.upper_layer_steps)
            .u32(self.base_layer_steps)
            .u32(self.paths_per_round)
            .u32(self.fixed_result_k)
            .u64(self.index_epoch)
            .str(&self.root_hash)
            .u64(self.bucket_count)
            .u64(self.logical_node_count)
            .u64(self.dummy_node_count)
            .str(&self.result_privacy);
        w.finish()
    }
}

/// Signed fields of the result ORAM v1 manifest (signs `owner_signing_key_id`, not
/// `created_at_unix`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyResultOramManifest {
    pub version: u16,
    pub provider: String,
    pub binding: String,
    pub collection_id: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    pub oram_kind: String,
    pub bucket_size: u32,
    pub block_size_bytes: u32,
    pub tree_height: u32,
    pub path_batch_size: u32,
    pub index_epoch: u64,
    pub root_hash: String,
    pub bucket_count: u64,
    pub logical_result_count: u64,
    pub dummy_result_count: u64,
    pub owner_signing_key_id: String,
}

impl LegacyResultOramManifest {
    pub fn signature_message(&self) -> Vec<u8> {
        let mut w = LegacyWriter::family_b(RESULT_MANIFEST_DOMAIN);
        w.u16(self.version)
            .str(&self.provider)
            .str(&self.binding)
            .str(&self.collection_id)
            .str(&self.key_id)
            .str(&self.rk_id)
            .u64(self.rk_epoch)
            .str(&self.oram_kind)
            .u32(self.bucket_size)
            .u32(self.block_size_bytes)
            .u32(self.tree_height)
            .u32(self.path_batch_size)
            .u64(self.index_epoch)
            .str(&self.root_hash)
            .u64(self.bucket_count)
            .u64(self.logical_result_count)
            .u64(self.dummy_result_count)
            .str(&self.owner_signing_key_id);
        w.finish()
    }
}

/// Common identity of the v1 per-index messages. `vector_name` is `Some` for HNSW and `None`
/// for the result ORAM (which has no vector name in any message).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyOramIdentity {
    pub collection_id: String,
    pub vector_name: Option<String>,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyOramIdentity {
    fn write(&self, w: &mut LegacyWriter) {
        w.str(&self.collection_id);
        if let Some(v) = &self.vector_name {
            w.str(v);
        }
        w.str(&self.key_id).str(&self.rk_id).u64(self.rk_epoch);
    }
}

/// v1 commit (writeback) message for either index kind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyOramCommit {
    pub identity: LegacyOramIdentity,
    pub old_epoch: u64,
    pub new_epoch: u64,
    pub old_root_hash: String,
    pub new_root_hash: String,
    /// `(bucket_id, ciphertext_sha256 b64)`; ids must be unique.
    pub buckets: Vec<(u64, String)>,
    pub signature_alg: String,
    pub signature_key_id: String,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyOramCommit {
    pub fn signature_message(&self) -> Result<Vec<u8>> {
        if self.old_epoch.checked_add(1) != Some(self.new_epoch) {
            return Err(CryptoError::InvalidInput(
                "legacy commit epoch must advance by one",
            ));
        }
        let mut seen = HashSet::new();
        if !self.buckets.iter().all(|(id, _)| seen.insert(*id)) {
            return Err(CryptoError::InvalidInput(
                "legacy commit has duplicate buckets",
            ));
        }
        let domain = if self.identity.vector_name.is_some() {
            HNSW_COMMIT_DOMAIN
        } else {
            RESULT_COMMIT_DOMAIN
        };
        let mut w = LegacyWriter::family_b(domain);
        self.identity.write(&mut w);
        w.u64(self.old_epoch)
            .u64(self.new_epoch)
            .str(&self.old_root_hash)
            .str(&self.new_root_hash)
            .u32(
                u32::try_from(self.buckets.len())
                    .map_err(|_| CryptoError::LimitExceeded("too many buckets"))?,
            );
        for (id, sha) in &self.buckets {
            w.u64(*id).str(sha);
        }
        w.str(&self.signature_alg).str(&self.signature_key_id);
        Ok(w.finish())
    }

    /// `private_*_oram_writeback_digest` = b64url(SHA-256(commit message)).
    pub fn writeback_digest(&self) -> Result<String> {
        Ok(super::encoding::sha256_b64(&self.signature_message()?))
    }
}

/// HNSW v1 read-paths authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyHnswReadPaths {
    pub identity: LegacyOramIdentity,
    pub index_epoch: u64,
    pub root_hash: String,
    pub leaves: Vec<u64>,
    pub requested_paths: u32,
    pub dummy_paths_included: bool,
    pub signature_alg: String,
    pub signature_key_id: String,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyHnswReadPaths {
    pub fn signature_message(&self) -> Result<Vec<u8>> {
        let vector_name = self
            .identity
            .vector_name
            .as_ref()
            .ok_or(CryptoError::InvalidInput(
                "HNSW read paths need a vector name",
            ))?;
        let n = u32::try_from(self.leaves.len())
            .map_err(|_| CryptoError::LimitExceeded("too many paths"))?;
        let mut seen = HashSet::new();
        if n != self.requested_paths
            || !self.dummy_paths_included
            || !self.leaves.iter().all(|l| seen.insert(*l))
        {
            return Err(CryptoError::InvalidInput(
                "invalid legacy read-paths request",
            ));
        }
        let mut w = LegacyWriter::family_b(HNSW_READ_PATHS_DOMAIN);
        w.str(&self.identity.collection_id)
            .str(vector_name)
            .str(&self.identity.key_id)
            .str(&self.identity.rk_id)
            .u64(self.identity.rk_epoch)
            .u64(self.index_epoch)
            .str(&self.root_hash)
            .u32(n);
        for leaf in &self.leaves {
            w.str(path_id(*leaf));
        }
        w.u32(self.requested_paths)
            .bool(self.dummy_paths_included)
            .str(&self.signature_alg)
            .str(&self.signature_key_id);
        Ok(w.finish())
    }
}

/// Result ORAM v1 read-buckets authorization (repeated ids allowed).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyResultReadBuckets {
    pub identity: LegacyOramIdentity,
    pub index_epoch: u64,
    pub root_hash: String,
    pub bucket_count: u64,
    pub bucket_ids: Vec<u64>,
    pub signature_alg: String,
    pub signature_key_id: String,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyResultReadBuckets {
    pub fn signature_message(&self) -> Result<Vec<u8>> {
        let mut w = LegacyWriter::family_b(RESULT_READ_BUCKETS_DOMAIN);
        w.str(&self.identity.collection_id)
            .str(&self.identity.key_id)
            .str(&self.identity.rk_id)
            .u64(self.identity.rk_epoch)
            .u64(self.index_epoch)
            .str(&self.root_hash)
            .u64(self.bucket_count)
            .u32(
                u32::try_from(self.bucket_ids.len())
                    .map_err(|_| CryptoError::LimitExceeded("too many buckets"))?,
            );
        for id in &self.bucket_ids {
            if *id >= self.bucket_count {
                return Err(CryptoError::InvalidInput("bucket id out of range"));
            }
            w.u64(*id);
        }
        w.str(&self.signature_alg).str(&self.signature_key_id);
        Ok(w.finish())
    }
}

/// Append client checkpoint digest v2 (the ciphertext bytes are bound only via their hash).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyAppendCheckpoint {
    pub version: u16,
    pub collection_id: String,
    pub manifest_digest: String,
    pub layout_generation: u64,
    pub state_sequence: u64,
    pub ciphertext_sha256: String,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyAppendCheckpoint {
    pub fn digest_message(&self) -> Vec<u8> {
        let mut w = LegacyWriter::family_b(APPEND_CHECKPOINT_DIGEST_DOMAIN);
        w.u16(self.version)
            .str(&self.collection_id)
            .str(&self.manifest_digest)
            .u64(self.layout_generation)
            .u64(self.state_sequence)
            .str(&self.ciphertext_sha256);
        w.finish()
    }

    pub fn digest(&self) -> String {
        super::encoding::sha256_b64(&self.digest_message())
    }
}

#[cfg(all(test, feature = "legacy-vectors"))]
mod tests {
    use super::*;

    fn ident(vector: bool) -> LegacyOramIdentity {
        LegacyOramIdentity {
            collection_id: "c".into(),
            vector_name: vector.then(|| "v".to_string()),
            key_id: "k".into(),
            rk_id: "r".into(),
            rk_epoch: 1,
        }
    }

    #[test]
    fn commit_and_read_rules() {
        let mut c = LegacyOramCommit {
            identity: ident(true),
            old_epoch: 1,
            new_epoch: 3,
            old_root_hash: "a".into(),
            new_root_hash: "b".into(),
            buckets: vec![(1, "x".into())],
            signature_alg: "ed25519".into(),
            signature_key_id: "s".into(),
        };
        assert!(c.signature_message().is_err());
        c.new_epoch = 2;
        assert!(c.signature_message().is_ok());
        c.buckets.push((1, "y".into()));
        assert!(c.signature_message().is_err());

        let mut r = LegacyHnswReadPaths {
            identity: ident(true),
            index_epoch: 1,
            root_hash: "a".into(),
            leaves: vec![0, 1],
            requested_paths: 2,
            dummy_paths_included: true,
            signature_alg: "ed25519".into(),
            signature_key_id: "s".into(),
        };
        assert!(r.signature_message().is_ok());
        r.dummy_paths_included = false;
        assert!(r.signature_message().is_err());
        r.dummy_paths_included = true;
        r.leaves = vec![1, 1];
        assert!(r.signature_message().is_err());
        r.leaves = vec![1];
        assert!(r.signature_message().is_err());
        assert_eq!(path_id(0), "AAAAAAAAAAA");
        assert_eq!(path_id(1), "AAAAAAAAAAE");
    }
}
