//! What the scroll API cannot show: the operator's description of a legacy collection
//! (crypto collection id, distance, APIs in use, cluster mode, freeze state) and the signed
//! private ORAM manifests (`GET /collections/{c}/private-hnsw/{v}/manifest`,
//! `GET /collections/{c}/private-result-oram/manifest`), whose JSON follows the legacy gRPC
//! field names (porting notes 04 §d.2).

use std::collections::BTreeMap;

use sec_crypto::legacy::ckks::LegacySignatureRef;
use sec_crypto::legacy::encoding::b64_decode_exact;
use sec_crypto::legacy::mutation::LegacyImmutableManifestV2;
use sec_crypto::legacy::oram::{LegacyHnswOramManifest, LegacyResultOramManifest};
use sec_crypto::legacy::{ED25519, verify_ed25519_b64};
use sec_protocol::profile::{Distance, Operation};
use sec_protocol::{ErrorCode, SecError};
use serde::{Deserialize, Serialize};

use crate::error::{Result, fail, io, json};

pub const DESCRIPTOR_FORMAT: &str = "qdrant-sec-migrate/legacy-collection/v1";

/// How the legacy collection was used. The scroll API cannot reveal this; it decides which
/// spec §9 capabilities the destination must offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyApi {
    Upsert,
    Delete,
    Retrieve,
    /// `encrypted_payload: "decrypted"` reads (`payload_decrypt` flag).
    DecryptedRead,
    /// Dense nearest (plaintext or signed client CKKS query).
    Nearest,
    /// Query by a stored point id.
    NearestByPointId,
    Recommend,
    Discover,
    Context,
    Group,
    Mmr,
    Matrix,
    Fusion,
    Facet,
    OrderBy,
    /// Filters on plaintext payload fields.
    FilterPublic,
    /// Exact-match filters through client blind-index tokens.
    FilterBlindIndex,
    PointsExport,
    Snapshot,
    /// Client-led private HNSW sessions.
    PrivateHnswSearch,
    /// Private result ORAM fetches.
    PrivateResultFetch,
    /// Private V2 fixed-capacity append (mutation sessions).
    PrivateV2Append,
    PrivateUpdateDelete,
    PrivateResize,
}

/// A legacy usage that has no v2 operation at all (spec §9 "later release" rows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiNeed {
    Op(Operation),
    NoV2Capability(&'static str),
}

impl LegacyApi {
    /// The v2 operation the destination must support for this usage.
    pub fn need(self, private: bool) -> ApiNeed {
        use ApiNeed::*;
        match self {
            LegacyApi::Upsert if private => Op(Operation::PrivateBulkLoad),
            LegacyApi::Upsert => Op(Operation::WriteRecords),
            LegacyApi::Delete if private => {
                NoV2Capability("private update/delete needs a separate design (spec §9)")
            }
            LegacyApi::Delete => Op(Operation::DeleteRecords),
            LegacyApi::Retrieve => Op(Operation::GetRecords),
            LegacyApi::DecryptedRead => Op(Operation::ManagedDecrypt),
            LegacyApi::Nearest if private => Op(Operation::PrivateOpenSession),
            LegacyApi::Nearest | LegacyApi::FilterPublic => Op(Operation::Search),
            LegacyApi::NearestByPointId => Op(Operation::SearchByStoredPoint),
            LegacyApi::Recommend => Op(Operation::Recommend),
            LegacyApi::Discover | LegacyApi::Context => Op(Operation::Discover),
            LegacyApi::Group => Op(Operation::Group),
            LegacyApi::Mmr => Op(Operation::Mmr),
            LegacyApi::Matrix => Op(Operation::Matrix),
            LegacyApi::Fusion => Op(Operation::Fusion),
            LegacyApi::Facet => Op(Operation::Facet),
            LegacyApi::OrderBy => Op(Operation::OrderBy),
            LegacyApi::FilterBlindIndex => {
                NoV2Capability("blind-index exact-match filters have no v2 capability (spec §9)")
            }
            LegacyApi::PointsExport | LegacyApi::Snapshot => Op(Operation::CreateExport),
            LegacyApi::PrivateHnswSearch | LegacyApi::PrivateResultFetch => {
                Op(Operation::PrivateOpenSession)
            }
            LegacyApi::PrivateV2Append => NoV2Capability(
                "private V2 fixed-capacity append is a separate later release (spec §9)",
            ),
            LegacyApi::PrivateUpdateDelete => NoV2Capability(
                "private multi-writer/update/delete needs a separate design (spec §9)",
            ),
            LegacyApi::PrivateResize => {
                NoV2Capability("private capacity resize needs a separate design (spec §9)")
            }
        }
    }
}

/// HNSW ORAM v1 manifest as served by the legacy fork.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyHnswManifestDoc {
    pub version: u16,
    pub provider: String,
    pub binding: String,
    pub collection_id: String,
    pub vector_name: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    pub dim: u32,
    pub distance: String,
    pub hnsw: LegacyHnswDoc,
    pub oram: LegacyOramDoc,
    pub fixed_budget: LegacyFixedBudgetDoc,
    pub index_epoch: u64,
    pub root_hash: String,
    pub bucket_count: u64,
    pub logical_node_count: u64,
    pub dummy_node_count: u64,
    pub result_privacy: String,
    pub owner_signing_key_id: String,
    #[serde(default)]
    pub created_at_unix: u64,
    pub signature: LegacySignatureRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyHnswDoc {
    pub m: u32,
    pub ef_construction: u32,
    pub max_layers: u32,
    pub fixed_neighbor_slots: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyOramDoc {
    pub kind: String,
    pub bucket_size: u32,
    pub block_size_bytes: u32,
    pub tree_height: u32,
    pub path_batch_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyFixedBudgetDoc {
    pub enabled: bool,
    pub upper_layer_steps: u32,
    pub base_layer_steps: u32,
    pub paths_per_round: u32,
    pub fixed_result_k: u32,
}

/// Result ORAM v1 manifest as served by the legacy fork.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyResultManifestDoc {
    pub version: u16,
    pub provider: String,
    pub binding: String,
    pub collection_id: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    pub oram: LegacyOramDoc,
    pub index_epoch: u64,
    pub root_hash: String,
    pub bucket_count: u64,
    pub logical_result_count: u64,
    pub dummy_result_count: u64,
    pub owner_signing_key_id: String,
    #[serde(default)]
    pub created_at_unix: u64,
    pub signature: LegacySignatureRef,
}

impl LegacyHnswManifestDoc {
    pub fn signed_fields(&self) -> LegacyHnswOramManifest {
        LegacyHnswOramManifest {
            version: self.version,
            provider: self.provider.clone(),
            binding: self.binding.clone(),
            collection_id: self.collection_id.clone(),
            vector_name: self.vector_name.clone(),
            key_id: self.key_id.clone(),
            rk_id: self.rk_id.clone(),
            rk_epoch: self.rk_epoch,
            dim: self.dim,
            distance: self.distance.clone(),
            m: self.hnsw.m,
            ef_construction: self.hnsw.ef_construction,
            max_layers: self.hnsw.max_layers,
            fixed_neighbor_slots: self.hnsw.fixed_neighbor_slots,
            oram_kind: self.oram.kind.clone(),
            bucket_size: self.oram.bucket_size,
            block_size_bytes: self.oram.block_size_bytes,
            tree_height: self.oram.tree_height,
            path_batch_size: self.oram.path_batch_size,
            fixed_budget_enabled: self.fixed_budget.enabled,
            upper_layer_steps: self.fixed_budget.upper_layer_steps,
            base_layer_steps: self.fixed_budget.base_layer_steps,
            paths_per_round: self.fixed_budget.paths_per_round,
            fixed_result_k: self.fixed_budget.fixed_result_k,
            index_epoch: self.index_epoch,
            root_hash: self.root_hash.clone(),
            bucket_count: self.bucket_count,
            logical_node_count: self.logical_node_count,
            dummy_node_count: self.dummy_node_count,
            result_privacy: self.result_privacy.clone(),
        }
    }

    /// Verify the owner signature with the trusted legacy signing keys (`key id -> b64 pk`).
    pub fn verify(&self, keys: &BTreeMap<String, String>) -> Result<()> {
        verify_sig(
            &self.signature,
            &self.signed_fields().signature_message(),
            keys,
        )
    }
}

impl LegacyResultManifestDoc {
    pub fn signed_fields(&self) -> LegacyResultOramManifest {
        LegacyResultOramManifest {
            version: self.version,
            provider: self.provider.clone(),
            binding: self.binding.clone(),
            collection_id: self.collection_id.clone(),
            key_id: self.key_id.clone(),
            rk_id: self.rk_id.clone(),
            rk_epoch: self.rk_epoch,
            oram_kind: self.oram.kind.clone(),
            bucket_size: self.oram.bucket_size,
            block_size_bytes: self.oram.block_size_bytes,
            tree_height: self.oram.tree_height,
            path_batch_size: self.oram.path_batch_size,
            index_epoch: self.index_epoch,
            root_hash: self.root_hash.clone(),
            bucket_count: self.bucket_count,
            logical_result_count: self.logical_result_count,
            dummy_result_count: self.dummy_result_count,
            owner_signing_key_id: self.owner_signing_key_id.clone(),
        }
    }

    pub fn verify(&self, keys: &BTreeMap<String, String>) -> Result<()> {
        if self.signature.key_id != self.owner_signing_key_id {
            return fail(
                ErrorCode::SignatureInvalid,
                "result ORAM manifest signed by a key other than its owner key",
            );
        }
        verify_sig(
            &self.signature,
            &self.signed_fields().signature_message(),
            keys,
        )
    }
}

fn verify_sig(
    sig: &LegacySignatureRef,
    message: &[u8],
    keys: &BTreeMap<String, String>,
) -> Result<()> {
    if sig.alg != ED25519 {
        return fail(ErrorCode::SignatureInvalid, "unsupported legacy signature");
    }
    let Some(pk) = keys.get(&sig.key_id) else {
        return fail(
            ErrorCode::SignatureInvalid,
            "legacy signing key is not trusted",
        );
    };
    b64_decode_exact(&sig.sig, 64)
        .map_err(|_| SecError::from(sec_crypto::CryptoError::SignatureInvalid))?;
    verify_ed25519_b64(pk, message, &sig.sig).map_err(SecError::from)
}

/// Private ORAM state of a legacy collection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyPrivateDescriptor {
    #[serde(default)]
    pub hnsw: Option<LegacyHnswManifestDoc>,
    #[serde(default)]
    pub result: Option<LegacyResultManifestDoc>,
    /// Immutable manifest of a V2 (mutation/append) collection.
    #[serde(default)]
    pub v2_manifest: Option<LegacyImmutableManifestV2>,
    /// Owners distributed over cluster peers (consensus-backed epoch/root CAS).
    #[serde(default)]
    pub distributed_owner: bool,
    #[serde(default)]
    pub resharding: bool,
    /// Who holds the client checkpoint (recorded in the inventory, spec §21.2 step 1).
    #[serde(default)]
    pub checkpoint_owner: Option<String>,
}

/// Operator description of one legacy collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyCollectionDescriptor {
    pub format: String,
    /// Display name on the legacy server (the scroll path segment).
    pub name: String,
    /// Stable collection crypto id used in legacy AADs and signatures.
    pub crypto_collection_id: String,
    /// `cosine | dot | euclid | manhattan` of the searched vector.
    #[serde(default)]
    pub distance: Option<String>,
    /// Which named vector / CKKS sidecar carries the searched vector (`""` = unnamed).
    #[serde(default)]
    pub vector_name: Option<String>,
    #[serde(default)]
    pub used_apis: Vec<LegacyApi>,
    #[serde(default)]
    pub cluster_enabled: bool,
    #[serde(default)]
    pub quantization: bool,
    /// The operator froze the source (no queries or mutations) before the export pin
    /// (spec §21.2 step 3). Required for `run`.
    #[serde(default)]
    pub source_frozen: bool,
    #[serde(default)]
    pub private: Option<LegacyPrivateDescriptor>,
}

impl LegacyCollectionDescriptor {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let d: Self =
            serde_json::from_slice(bytes).map_err(json("legacy collection descriptor"))?;
        if d.format != DESCRIPTOR_FORMAT {
            return fail(
                ErrorCode::InvalidArgument,
                "unsupported legacy collection descriptor format",
            );
        }
        if d.crypto_collection_id.is_empty() || d.name.is_empty() {
            return fail(
                ErrorCode::InvalidArgument,
                "descriptor needs a name and a crypto collection id",
            );
        }
        Ok(d)
    }

    pub fn load(path: &std::path::Path) -> Result<Self> {
        Self::from_json(&fs_err::read(path).map_err(io)?)
    }

    pub fn is_private(&self) -> bool {
        self.private
            .as_ref()
            .is_some_and(|p| p.hnsw.is_some() || p.result.is_some() || p.v2_manifest.is_some())
    }
}

/// Legacy distance names; `None` for metrics v2 does not support (euclid, manhattan).
pub fn v2_distance(legacy: &str) -> Option<Distance> {
    match legacy {
        "cosine" => Some(Distance::Cosine),
        "dot" => Some(Distance::Dot),
        _ => None,
    }
}
