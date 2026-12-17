//! Profile-specific record rules (`RecordWrite`) shared by `WriteRecords` and `Import`.

use sec_crypto::aead::{NONCE_LEN, TAG_LEN};
use sec_crypto::envelope::ENVELOPE_VERSION;
use sec_crypto::sign::{RecordScope, verify_record};
use sec_protocol::ids::FieldPath;
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::{PayloadProtection, Profile};
use sec_protocol::wire::{RecordWrite, SealedEnvelopeWire};
use sec_protocol::{ErrorCode, SecError};
use zeroize::Zeroizing;

use crate::checks::{
    check_ckks_ciphertext, check_ckks_worker, check_public_fields, fail, normalize_f32,
    normalize_f64, reject_protected_overlap,
};
use crate::context::PolicyConfig;
use crate::plan::{CkksIngest, ClientCkksRecordPlan, ManagedRecordPlan, TrustedCkksRecordPlan};

pub(crate) enum RecordsPlan {
    Managed(Vec<ManagedRecordPlan>),
    TrustedCkks(Vec<TrustedCkksRecordPlan>),
    ClientCkks(Vec<ClientCkksRecordPlan>),
}

/// Validate a batch of records for `manifest`.
///
/// `max_records`: `Some(max_batch_records)` for `WriteRecords`; `None` for `Import`, which is
/// bounded by `max_request_bytes` only. `known_protected`: protected paths the store has seen.
pub(crate) fn plan_records(
    manifest: &SecurityManifest,
    records: Vec<RecordWrite>,
    known_protected: &[FieldPath],
    max_records: Option<u32>,
    cfg: &PolicyConfig,
) -> Result<RecordsPlan, SecError> {
    if manifest.profile.is_private() {
        // Private collections are bulk-built; a record (logical id, public fields) would be a
        // per-record projection, which ids_hidden forbids outright (spec §16).
        return fail(
            ErrorCode::PolicyMismatch,
            "private collections never accept per-record writes",
        );
    }
    if records.is_empty() {
        return fail(ErrorCode::InvalidArgument, "empty batch");
    }
    if let Some(max) = max_records
        && records.len() > max as usize
    {
        return fail(ErrorCode::LimitExceeded, "batch exceeds max_batch_records");
    }
    let limits = &manifest.limits;
    let mut total = 0u64;
    for r in &records {
        // Record bytes are measured on the canonical JSON form (what the store persists).
        let size = serde_json::to_vec(r).map_err(|_| SecError::invalid("unencodable record"))?;
        if size.len() > limits.max_record_bytes as usize {
            return fail(ErrorCode::LimitExceeded, "record exceeds max_record_bytes");
        }
        total += size.len() as u64;
    }
    if total > u64::from(limits.max_request_bytes) {
        return fail(ErrorCode::LimitExceeded, "batch exceeds max_request_bytes");
    }
    let mut ids: Vec<_> = records.iter().map(|r| &r.logical_id).collect();
    ids.sort();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return fail(ErrorCode::InvalidArgument, "duplicate logical id in batch");
    }

    match manifest.profile {
        Profile::ManagedPayload => records
            .into_iter()
            .map(|r| managed_record(manifest, r, known_protected))
            .collect::<Result<_, _>>()
            .map(RecordsPlan::Managed),
        Profile::TrustedCkks => {
            check_ckks_worker(manifest, cfg)?;
            records
                .into_iter()
                .map(|r| trusted_record(manifest, r, known_protected))
                .collect::<Result<_, _>>()
                .map(RecordsPlan::TrustedCkks)
        }
        Profile::ClientCkksStorage => records
            .into_iter()
            .map(|r| client_record(manifest, r, known_protected))
            .collect::<Result<_, _>>()
            .map(RecordsPlan::ClientCkks),
        Profile::PrivateAnnIdsVisible | Profile::PrivateAnnIdsHidden => fail(
            ErrorCode::PolicyMismatch,
            "private collections never accept per-record writes",
        ),
    }
}

fn forbidden(present: bool, message: &'static str) -> Result<(), SecError> {
    if present {
        return fail(ErrorCode::InvalidArgument, message);
    }
    Ok(())
}

fn managed_record(
    manifest: &SecurityManifest,
    r: RecordWrite,
    known_protected: &[FieldPath],
) -> Result<ManagedRecordPlan, SecError> {
    forbidden(
        r.ckks.is_some(),
        "managed_payload records carry no CKKS ciphertext",
    )?;
    forbidden(
        r.client_payload.is_some(),
        "managed_payload records carry no client payload",
    )?;
    forbidden(
        r.signature.is_some(),
        "managed_payload records carry no owner signature",
    )?;
    forbidden(
        r.owner_version.is_some(),
        "owner record versions belong to client_ckks_storage records",
    )?;
    let Some(vector) = &r.vector else {
        return fail(
            ErrorCode::InvalidArgument,
            "managed_payload records need a vector",
        );
    };
    let public_vector = normalize_f32(vector, manifest)?;
    let protected_map = match r.protected {
        Some(m) if m.is_empty() => {
            return fail(ErrorCode::InvalidArgument, "empty protected map");
        }
        Some(m) => m,
        None => Default::default(),
    };
    // Keys are sorted; a parent/child pair is always adjacent because '.' is the smallest
    // character a path segment can be followed by.
    let keys: Vec<&FieldPath> = protected_map.keys().collect();
    if keys.windows(2).any(|w| w[0].overlaps(w[1])) {
        return fail(
            ErrorCode::InvalidArgument,
            "protected field paths must not overlap",
        );
    }
    for path in &keys {
        // A protected field may never sit on, above or below an allowlisted public path.
        reject_protected_overlap(path, manifest.public_fields.iter().map(|f| &f.path))?;
    }
    let public = check_public_fields(
        r.public,
        manifest,
        keys.iter().copied().chain(known_protected.iter()),
    )?;
    let protected = protected_map
        .into_iter()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect();
    Ok(ManagedRecordPlan {
        logical_id: r.logical_id,
        public_vector,
        protected,
        public,
    })
}

fn trusted_record(
    manifest: &SecurityManifest,
    r: RecordWrite,
    known_protected: &[FieldPath],
) -> Result<TrustedCkksRecordPlan, SecError> {
    forbidden(
        r.protected.is_some(),
        "trusted_ckks records carry no protected payload",
    )?;
    forbidden(
        r.client_payload.is_some(),
        "trusted_ckks records carry no client payload",
    )?;
    // The stored trusted record keeps no owner version, so a signature over one could not be
    // verified by readers.
    forbidden(
        r.owner_version.is_some(),
        "owner record versions belong to client_ckks_storage records",
    )?;
    let ingest = match (&r.vector, &r.ckks) {
        (Some(_), Some(_)) | (None, None) => {
            return fail(
                ErrorCode::InvalidArgument,
                "trusted_ckks records need exactly one of vector or ckks",
            );
        }
        (Some(v), None) => {
            forbidden(
                r.signature.is_some(),
                "plaintext ingest records carry no owner signature",
            )?;
            let trusted = manifest
                .ckks
                .as_ref()
                .is_some_and(|c| c.trusted_plaintext_ingest);
            if !trusted {
                return fail(
                    ErrorCode::PolicyMismatch,
                    "collection does not accept plaintext ingest",
                );
            }
            CkksIngest::Plaintext(normalize_f64(v, manifest)?)
        }
        (None, Some(ct)) => {
            check_ckks_ciphertext(ct, manifest)?;
            verify_owner_record(manifest, &r)?;
            let Some(signature) = r.signature.clone() else {
                return fail(ErrorCode::SignatureInvalid, "owner signature required");
            };
            CkksIngest::Ciphertext {
                bytes: ct.ciphertext.clone(),
                context_digest: ct.context_digest,
                signature,
            }
        }
    };
    let public = check_public_fields(r.public, manifest, known_protected.iter())?;
    Ok(TrustedCkksRecordPlan {
        logical_id: r.logical_id,
        ingest,
        public,
    })
}

fn client_record(
    manifest: &SecurityManifest,
    r: RecordWrite,
    known_protected: &[FieldPath],
) -> Result<ClientCkksRecordPlan, SecError> {
    forbidden(
        r.vector.is_some(),
        "client_ckks_storage never accepts plaintext vectors",
    )?;
    forbidden(
        r.protected.is_some(),
        "client_ckks_storage records carry no protected plaintext",
    )?;
    let Some(ct) = &r.ckks else {
        return fail(
            ErrorCode::InvalidArgument,
            "client_ckks_storage records need a CKKS ciphertext",
        );
    };
    check_ckks_ciphertext(ct, manifest)?;
    if let Some(env) = &r.client_payload {
        check_client_envelope(env, manifest)?;
    }
    // The owner record version is what lets the service refuse, and readers detect, an older
    // signed version of the record (replay / rollback).
    let Some(owner_version) = r.owner_version else {
        return fail(
            ErrorCode::InvalidArgument,
            "client_ckks_storage records need an owner record version",
        );
    };
    verify_owner_record(manifest, &r)?;
    let public = check_public_fields(r.public, manifest, known_protected.iter())?;
    let (Some(ciphertext), Some(signature)) = (r.ckks, r.signature) else {
        return fail(ErrorCode::SignatureInvalid, "owner signature required");
    };
    Ok(ClientCkksRecordPlan {
        logical_id: r.logical_id,
        ciphertext,
        client_payload: r.client_payload,
        public,
        signature,
        owner_version,
    })
}

/// Shape of a client AEAD envelope. The server never opens it; it checks what it can see.
fn check_client_envelope(
    env: &SealedEnvelopeWire,
    manifest: &SecurityManifest,
) -> Result<(), SecError> {
    if manifest.payload_protection != PayloadProtection::ClientAead {
        return fail(
            ErrorCode::PolicyMismatch,
            "collection does not accept client payload envelopes",
        );
    }
    if env.version != ENVELOPE_VERSION
        || env.nonce.len() != NONCE_LEN
        || env.ciphertext.len() < TAG_LEN
        || env.writer_epoch != 0
    {
        return fail(
            ErrorCode::InvalidArgument,
            "malformed client payload envelope",
        );
    }
    if env.key_id != manifest.key_id || env.key_epoch != manifest.key_epoch {
        return fail(
            ErrorCode::ContextMismatch,
            "client payload key or epoch does not match the collection",
        );
    }
    Ok(())
}

fn verify_owner_record(manifest: &SecurityManifest, r: &RecordWrite) -> Result<(), SecError> {
    if r.signature.is_none() {
        return fail(ErrorCode::SignatureInvalid, "owner signature required");
    }
    verify_record(
        &manifest.owner_signing_keys,
        RecordScope {
            tenant: &manifest.tenant_id,
            collection: &manifest.collection_id,
            incarnation: &manifest.incarnation_id,
        },
        r,
    )
    .map_err(SecError::from)
}
