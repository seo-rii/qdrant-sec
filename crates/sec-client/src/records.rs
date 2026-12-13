//! Record builders for every profile.
//!
//! - managed_payload: plaintext vector + protected fields (sealed by the gateway before the
//!   first durable write, spec §18) + public fields;
//! - trusted_ckks: plaintext ingest (the trusted worker encrypts) or an owner-signed client
//!   ciphertext;
//! - client_ckks_storage: owner-signed opaque CKKS ciphertext with an optional client payload
//!   AEAD envelope ([`crate::PayloadSealer`]).
//!
//! Owner signatures use `record_signing_message` (via [`OwnerKeys::sign_record`]).

use std::collections::BTreeMap;

use sec_protocol::ErrorCode;
use sec_protocol::ids::{FieldPath, LogicalId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::Profile;
use sec_protocol::request::RequestMeta;
use sec_protocol::wire::{
    CkksCiphertextWire, DeleteRecordsRequest, PublicFields, RecordWrite, SealedEnvelopeWire,
    WriteRecordsRequest,
};

use crate::error::{Result, err};
use crate::keys::OwnerKeys;

fn empty(logical_id: LogicalId) -> RecordWrite {
    RecordWrite {
        logical_id,
        vector: None,
        protected: None,
        public: PublicFields::new(),
        ckks: None,
        client_payload: None,
        signature: None,
    }
}

/// managed_payload record. `protected` fields are sealed by the gateway; `public` fields
/// must be allowlisted in the manifest.
pub fn managed_record(
    logical_id: LogicalId,
    vector: Vec<f32>,
    protected: BTreeMap<FieldPath, String>,
    public: PublicFields,
) -> RecordWrite {
    RecordWrite {
        vector: Some(vector),
        protected: (!protected.is_empty()).then_some(protected),
        public,
        ..empty(logical_id)
    }
}

/// trusted_ckks record with trusted plaintext ingest (the gateway's worker encrypts).
pub fn trusted_plaintext_record(
    logical_id: LogicalId,
    vector: Vec<f32>,
    public: PublicFields,
) -> RecordWrite {
    RecordWrite {
        vector: Some(vector),
        public,
        ..empty(logical_id)
    }
}

/// Owner-signed record carrying a client ciphertext (trusted_ckks client ingest or
/// client_ckks_storage) and, for client_ckks_storage, an optional client payload envelope.
pub fn signed_ckks_record(
    owner: &OwnerKeys,
    manifest: &SecurityManifest,
    logical_id: LogicalId,
    ciphertext: CkksCiphertextWire,
    client_payload: Option<SealedEnvelopeWire>,
    public: PublicFields,
) -> Result<RecordWrite> {
    if !matches!(
        manifest.profile,
        Profile::TrustedCkks | Profile::ClientCkksStorage
    ) {
        return Err(err(
            ErrorCode::PolicyMismatch,
            "collection does not take CKKS ciphertext records",
        ));
    }
    if manifest.context_digest != Some(ciphertext.context_digest) {
        return Err(err(
            ErrorCode::ContextMismatch,
            "ciphertext context does not match the collection",
        ));
    }
    if client_payload.is_some() && manifest.profile != Profile::ClientCkksStorage {
        return Err(err(
            ErrorCode::PolicyMismatch,
            "client payloads are only stored by client_ckks_storage",
        ));
    }
    let mut r = RecordWrite {
        ckks: Some(ciphertext),
        client_payload,
        public,
        ..empty(logical_id)
    };
    owner.sign_record(manifest, &mut r)?;
    Ok(r)
}

/// Write request body for `meta`.
pub fn write_request(meta: RequestMeta, records: Vec<RecordWrite>) -> WriteRecordsRequest {
    WriteRecordsRequest { meta, records }
}

/// Delete request body for `meta`.
pub fn delete_request(meta: RequestMeta, ids: Vec<LogicalId>) -> DeleteRecordsRequest {
    DeleteRecordsRequest { meta, ids }
}
