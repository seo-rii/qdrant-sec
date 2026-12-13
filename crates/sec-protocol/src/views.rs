//! Response bodies of service routes that are not signed protocol objects themselves but
//! carry or point at them. The service serializes and the SDK deserializes **these** types, so
//! the two sides cannot drift apart (`tests/views_golden.rs` pins their JSON shape).
//!
//! Responses are lenient about additional fields (forward compatibility); request DTOs in
//! [`crate::wire`] are strict.

use serde::{Deserialize, Serialize};

use crate::Digest32;
use crate::ids::{CollectionId, ExportId, IncarnationId, KeyEpoch, KeyId};
use crate::wire::{CollectionStatus, CollectionView};

/// `GET /sec/v1/ckks/{context_digest}/public`: the public crypto context and public key of a
/// CKKS context. Also the format in which an owner hands the public material of its own
/// client_ckks_storage context to writers. Consumers recompute the context digest from the
/// bytes before use; `Debug` shows only the sizes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CkksPublicView {
    pub context_digest: Digest32,
    #[serde(with = "crate::b64::serde_bytes")]
    pub crypto_context: Vec<u8>,
    #[serde(with = "crate::b64::serde_bytes")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedView {
    pub collection_id: CollectionId,
    pub status: CollectionStatus,
    pub dropped_projections: u64,
}

/// State of an export pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportState {
    Producing,
    Completed,
    Aborted,
}

/// `GET /sec/v1/exports/{export_id}?collection_id=`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportStatusView {
    pub export_id: ExportId,
    pub collection_id: CollectionId,
    pub status: ExportState,
    pub data_generation: u64,
    pub access_revision: u64,
    pub created_at_unix_ms: u64,
}

/// `POST /sec/v1/imports`: the new collection (verified by the SDK) and the lineage of the
/// source export, if one was given.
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeyView {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub rotated_records: u64,
    pub data_generation: u64,
}

/// A managed AEAD key the deployment serves (`GET /capabilities`, `managed_keys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedKeyInfo {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
}
