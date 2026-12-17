//! Response bodies. Most are shared with the service through `sec_protocol::views`; only the
//! capability response stays a client-side mirror, because the protocol's capability rows
//! hold `&'static str` notes that cannot be deserialized (its fields are pinned by a golden
//! test against the service's serialization). Responses are lenient about additional fields
//! (forward compatibility); every *request* DTO the SDK sends is a strict `sec-protocol` type.

use sec_protocol::manifest::{Limits, SigningKeyRef};
use sec_protocol::profile::{Distance, Operation, Permission, Profile};
use sec_protocol::wire::CkksProfileInfo;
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

// Shared with the service (one definition, see `sec_protocol::views`).
pub use sec_protocol::views::{
    CkksPublicView, DeletedView, ExportState, ExportStatusView, ImportView, ManagedKeyInfo,
    RotateKeyView,
};
