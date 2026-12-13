//! Client-side mirrors of service response bodies that `sec-protocol` defines for
//! serialization only (or that the service defines itself). Response mirrors are lenient
//! about additional fields (forward compatibility of responses); every *request* DTO the SDK
//! sends is a strict `sec-protocol` type.

use sec_protocol::Digest32;
use sec_protocol::ids::{CollectionId, ExportId, IncarnationId, KeyEpoch, KeyId};
use sec_protocol::manifest::{Limits, SigningKeyRef};
use sec_protocol::profile::{Distance, Operation, Permission, Profile};
use sec_protocol::wire::{CkksProfileInfo, CollectionStatus, CollectionView};
use serde::{Deserialize, Serialize};

/// One row of the capability table as served by `GET /capabilities`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilityRowView {
    pub profile: Profile,
    pub operation: Operation,
    pub support: serde_json::Value,
    #[serde(default)]
    pub permission: Option<Permission>,
}

impl CapabilityRowView {
    /// `support.status == "supported"`.
    pub fn is_supported(&self) -> bool {
        self.support.get("status").and_then(|s| s.as_str()) == Some("supported")
    }
}

/// A managed AEAD key the deployment serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedKeyInfo {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
}

/// `GET /sec/v1/capabilities`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesView {
    pub api_version: String,
    pub schema_version: u32,
    pub worker_protocol_version: u32,
    pub profiles: Vec<Profile>,
    pub distances: Vec<Distance>,
    pub default_limits: Limits,
    /// Service authority key. The SDK compares it with the caller's pin before using it.
    pub authority_key: SigningKeyRef,
    pub capabilities: Vec<CapabilityRowView>,
    pub ckks_profiles: Vec<CkksProfileInfo>,
    #[serde(default)]
    pub managed_keys: Vec<ManagedKeyInfo>,
}

impl CapabilitiesView {
    /// Whether `(profile, operation)` is supported by this deployment.
    pub fn supports(&self, profile: Profile, operation: Operation) -> bool {
        self.capabilities
            .iter()
            .any(|r| r.profile == profile && r.operation == operation && r.is_supported())
    }

    /// The configured CKKS context with this profile name, if any.
    pub fn ckks_profile(&self, profile_name: &str) -> Option<&CkksProfileInfo> {
        self.ckks_profiles
            .iter()
            .find(|p| p.profile_name == profile_name)
    }
}

/// `GET /sec/v1/ckks/{context_digest}/public`.
#[derive(Clone, Serialize, Deserialize)]
pub struct CkksPublicView {
    pub context_digest: Digest32,
    #[serde(with = "sec_protocol::b64::serde_bytes")]
    pub crypto_context: Vec<u8>,
    #[serde(with = "sec_protocol::b64::serde_bytes")]
    pub public_key: Vec<u8>,
}

impl std::fmt::Debug for CkksPublicView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CkksPublicView")
            .field("context_digest", &self.context_digest)
            .field("crypto_context_len", &self.crypto_context.len())
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

/// `DELETE /sec/v1/collections/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedView {
    pub collection_id: CollectionId,
    pub status: CollectionStatus,
    pub dropped_projections: u64,
}

/// `GET /sec/v1/exports/{export_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportStatusView {
    pub export_id: ExportId,
    pub collection_id: CollectionId,
    pub status: serde_json::Value,
    pub data_generation: u64,
    pub access_revision: u64,
    pub created_at_unix_ms: u64,
}

/// `POST /sec/v1/imports`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportView {
    pub collection: CollectionView,
    pub imported_records: u64,
    pub source_export_id: Option<ExportId>,
    pub source_collection_id: Option<CollectionId>,
    pub source_incarnation_id: Option<IncarnationId>,
    pub source_content_digest: Option<Digest32>,
}

/// `POST /sec/v1/collections/{id}/keys:rotate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateKeyView {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub rotated_records: u64,
    pub data_generation: u64,
}
