//! Record builders for every profile.
//!
//! - managed_payload: plaintext vector + protected fields (sealed by the gateway before the
//!   first durable write, spec §18) + public fields;
//! - trusted_ckks: plaintext ingest (the trusted worker encrypts) or an owner-signed client
//!   ciphertext;
//! - client_ckks_storage: owner-signed opaque CKKS ciphertext with an optional client payload
//!   AEAD envelope ([`crate::PayloadSealer`]) and an owner record version.
//!
//! Owner signatures use `record_signing_message` (via [`OwnerKeys::sign_record`]); records with
//! an owner version use its v2 domain, which binds the version.
//! [`verify_record_view`] checks a record read back from the service (the SDK does so on every
//! client_ckks_storage `records:get` and export).

use std::collections::BTreeMap;

use sec_crypto::sign::RecordScope;
use sec_protocol::ErrorCode;
use sec_protocol::ids::{FieldPath, LogicalId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::Profile;
use sec_protocol::request::RequestMeta;
use sec_protocol::wire::{
    CkksCiphertextWire, DeleteRecordsRequest, PublicFields, RecordView, RecordWrite,
    SealedEnvelopeWire, WriteRecordsRequest,
};

use crate::error::{Result, err, integrity};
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
        owner_version: None,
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
///
/// `owner_version` is required for client_ckks_storage: it must be above the version of the
/// record the service stores (see [`crate::freshness::RecordFreshness::next_version`] or
/// [`crate::freshness::owner_version_now`]). The signature binds it.
pub fn signed_ckks_record(
    owner: &OwnerKeys,
    manifest: &SecurityManifest,
    logical_id: LogicalId,
    ciphertext: CkksCiphertextWire,
    client_payload: Option<SealedEnvelopeWire>,
    public: PublicFields,
    owner_version: Option<u64>,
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
    if owner_version.is_none() && manifest.profile == Profile::ClientCkksStorage {
        return Err(err(
            ErrorCode::InvalidArgument,
            "client_ckks_storage records need an owner record version",
        ));
    }
    if owner_version.is_some() && manifest.profile != Profile::ClientCkksStorage {
        return Err(err(
            ErrorCode::InvalidArgument,
            "owner record versions belong to client_ckks_storage records",
        ));
    }
    let mut r = RecordWrite {
        ckks: Some(ciphertext),
        client_payload,
        public,
        owner_version,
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

/// Verify a client_ckks_storage record read back from the service against the collection's
/// verified manifest (whose owner keys are the owner's only if the caller checked the manifest
/// against a pinned owner key, as [`crate::SecClient::get_records`] does with
/// [`crate::SecClientBuilder::owner_key`]): the owner signature (v2, binding collection, incarnation, logical id,
/// owner version, CKKS ciphertext digest, client payload envelope and public fields) from one
/// of the manifest's owner keys, the CKKS context and the payload key. A record whose
/// ciphertext was swapped with another record's, re-labelled, or stripped of its signature or
/// version fails with `INTEGRITY_VIOLATION`.
pub fn verify_record_view(manifest: &SecurityManifest, r: &RecordView) -> Result<()> {
    if manifest.profile != Profile::ClientCkksStorage {
        return Err(err(
            ErrorCode::PolicyMismatch,
            "only client_ckks_storage records carry owner signatures on read",
        ));
    }
    if r.owner_version.is_none() {
        return Err(integrity("record carries no owner record version"));
    }
    if r.vector.is_some() || r.sealed.is_some() || r.protected.is_some() {
        return Err(integrity(
            "client_ckks_storage record carries service-side fields",
        ));
    }
    let Some(ct) = &r.ckks else {
        return Err(integrity(
            "client_ckks_storage record carries no ciphertext",
        ));
    };
    if manifest.context_digest != Some(ct.context_digest) {
        return Err(integrity("record ciphertext names another CKKS context"));
    }
    if let Some(env) = &r.client_payload
        && (env.key_id != manifest.key_id || env.key_epoch != manifest.key_epoch)
    {
        return Err(integrity("record payload names another key"));
    }
    sec_crypto::sign::verify_record_view(
        &manifest.owner_signing_keys,
        RecordScope {
            tenant: &manifest.tenant_id,
            collection: &manifest.collection_id,
            incarnation: &manifest.incarnation_id,
        },
        r,
    )
    .map_err(|_| integrity("record owner signature does not verify"))
}
