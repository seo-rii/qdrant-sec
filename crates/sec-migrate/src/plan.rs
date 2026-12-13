//! Destination plan: how the v2 collection is created and validated.

use std::path::PathBuf;

use sec_protocol::ids::{DisplayName, KeyEpoch, KeyId, TenantId};
use sec_protocol::manifest::{Limits, PublicField};
use serde::{Deserialize, Serialize};

/// What happens to plaintext legacy payload fields that are not allowlisted as public.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlainFieldPolicy {
    /// Encrypt them (managed: sealed by the service; client/private: in the client payload).
    #[default]
    Protect,
    /// Refuse the migration (the operator must decide per field).
    Reject,
    /// Leave them behind (counted in the reports and the certificate).
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedKeyRef {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
}

/// Private rebuild parameters. The state directory must not exist yet: a rebuild always
/// starts with fresh keys, layout and position maps (spec §19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivatePlan {
    pub state_dir: PathBuf,
    /// Capacity (default: the next power of two ≥ 2 × the record count, at least 64).
    #[serde(default)]
    pub capacity: Option<u32>,
    #[serde(default)]
    pub max_payload_bytes: Option<usize>,
    #[serde(default)]
    pub max_logical_id_bytes: Option<usize>,
    /// `(upper_rounds, base_rounds, paths_per_round)`.
    #[serde(default)]
    pub budget: Option<(u32, u32, u32)>,
    #[serde(default)]
    pub fixed_result_k: Option<u32>,
    #[serde(default)]
    pub session_ttl_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationPlan {
    /// Records whose decrypted payload is compared with the source (and search queries).
    #[serde(default = "default_sample")]
    pub sample: usize,
    #[serde(default = "default_top_k")]
    pub top_k: u32,
    /// Mean recall@k of the destination against a brute-force oracle on the source vectors.
    #[serde(default = "default_min_recall")]
    pub min_recall: f64,
    /// Searchable profiles: fail validation when the search comparison cannot run (for
    /// example a managed collection without a Qdrant projection). When `false`, a search
    /// check that could not run is recorded as such in the report and the certificate.
    #[serde(default = "default_true")]
    pub require_search_check: bool,
    /// How long to wait for an eventually consistent projection.
    #[serde(default = "default_wait")]
    pub search_wait_ms: u64,
}

fn default_sample() -> usize {
    8
}
fn default_top_k() -> u32 {
    5
}
fn default_min_recall() -> f64 {
    0.8
}
fn default_true() -> bool {
    true
}
fn default_wait() -> u64 {
    30_000
}

impl Default for ValidationPlan {
    fn default() -> Self {
        ValidationPlan {
            sample: default_sample(),
            top_k: default_top_k(),
            min_recall: default_min_recall(),
            require_search_check: true,
            search_wait_ms: default_wait(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationPlan {
    pub tenant_id: TenantId,
    pub display_name: DisplayName,
    #[serde(default)]
    pub public_fields: Vec<PublicField>,
    #[serde(default)]
    pub plain_fields: PlainFieldPolicy,
    #[serde(default)]
    pub limits: Option<Limits>,
    /// managed_payload / trusted_ckks: the service-managed key of the new collection.
    #[serde(default)]
    pub managed_key: Option<ManagedKeyRef>,
    /// trusted_ckks / client_ckks_storage: destination CKKS profile name.
    #[serde(default)]
    pub ckks_profile: Option<String>,
    /// trusted_ckks: mask results with the result mask.
    #[serde(default)]
    pub ckks_result_mask: bool,
    #[serde(default)]
    pub private: Option<PrivatePlan>,
    #[serde(default)]
    pub validation: ValidationPlan,
}
