//! Record writes, deletes and reads for the non-private profiles.

use std::collections::BTreeMap;

use sec_policy::{
    CkksIngest, ClientCkksRecordPlan, CollectionContext, DeletePlan, ManagedRecordPlan,
    TrustedCkksRecordPlan, WritePlan,
};
use sec_protocol::ids::{FieldPath, LogicalId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::wire::{CkksCiphertextWire, GetRecordsResponse, RecordView, WriteResponse};
use sec_protocol::{ErrorCode, SecError};
use sec_state::{RecordContent, RecordMutation, SingleUseKey, StoredRecord, WriteOp, delete_op};

use super::{CommandOutput, Exec};
use crate::app::AppState;
use crate::keyring::SealInput;

/// Largest batch the worker accepts per Encrypt call.
const ENCRYPT_CHUNK: usize = 256;

/// The request's nonce, consumed with its write (spec §11).
fn nonce_key(
    x: &Exec<'_>,
    meta: &sec_protocol::request::RequestMeta,
    request_digest: sec_protocol::Digest32,
) -> SingleUseKey {
    SingleUseKey {
        key: meta.request_nonce.0.to_vec(),
        digest: request_digest,
        valid_until_ms: super::nonce_retention(x, meta.expires_at_unix_ms),
    }
}

/// Commit a write planned against `ctx`. The store refuses it with `STALE_REVISION` when the
/// head has moved to another manifest since (a managed key rotation committed while the write
/// was being sealed): it would otherwise land under the superseded key epoch.
async fn commit(
    x: &Exec<'_>,
    ctx: &CollectionContext,
    meta: &sec_protocol::request::RequestMeta,
    request_digest: sec_protocol::Digest32,
    mutations: Vec<RecordMutation>,
    managed: bool,
) -> Result<CommandOutput, SecError> {
    let op = WriteOp {
        tenant_id: meta.tenant_id.clone(),
        collection_id: meta.collection_id,
        request_id: meta.request_id.clone(),
        request_digest,
        operation: Operation::WriteRecords,
        expected_revision: meta.expected_revision,
        manifest_digest: Some(ctx.manifest().manifest_digest()),
        expires_at_ms: meta.expires_at_unix_ms,
        nonce: Some(nonce_key(x, meta, request_digest)),
        mutations,
        now_ms: x.now_ms,
    };
    let receipt = x.state.store.write_records(op, &*x.state.authority).await?;
    if managed {
        x.state.projector_wake.notify_one();
    }
    Ok(CommandOutput::Write(WriteResponse { receipt }))
}

/// Seal protected fields (before the first durable serialization) and build `Put` mutations.
pub(crate) async fn managed_mutations(
    state: &AppState,
    manifest: &SecurityManifest,
    records: Vec<ManagedRecordPlan>,
) -> Result<Vec<RecordMutation>, SecError> {
    let refs: Vec<SealInput<'_>> = records
        .iter()
        .map(|r| (&r.logical_id, r.protected.as_slice()))
        .collect();
    let sealed = state.sealer.seal_records(manifest, &refs).await?;
    drop(refs);
    Ok(records
        .into_iter()
        .zip(sealed)
        .map(|(r, sealed)| RecordMutation::Put {
            logical_id: r.logical_id,
            content: RecordContent {
                public: r.public,
                vector: Some(r.public_vector),
                sealed,
                ckks: None,
                client_payload: None,
                signature: None,
                owner_version: None,
            },
        })
        .collect())
}

pub(super) async fn write_managed(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plan: WritePlan<ManagedRecordPlan>,
) -> Result<CommandOutput, SecError> {
    let mutations = managed_mutations(x.state, ctx.manifest(), plan.records).await?;
    commit(x, ctx, &plan.meta, plan.request_digest, mutations, true).await
}

/// Encrypt trusted plaintext ingest with the collection's CKKS backend; keep client
/// ciphertexts (already checked by the policy) as they are.
pub(crate) async fn trusted_mutations(
    state: &AppState,
    manifest: &SecurityManifest,
    records: Vec<TrustedCkksRecordPlan>,
) -> Result<Vec<RecordMutation>, SecError> {
    let ckks = manifest.ckks.as_ref().ok_or_else(|| {
        SecError::new(ErrorCode::PolicyMismatch, "collection has no CKKS profile")
    })?;
    let digest = ckks.context_digest;
    let backend = state.ckks.backend(&digest)?;
    let mut plain_idx = Vec::new();
    let mut plain = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if let CkksIngest::Plaintext(v) = &r.ingest {
            plain_idx.push(i);
            plain.push(v.clone());
        }
    }
    let mut encrypted: Vec<Option<Vec<u8>>> = vec![None; records.len()];
    let mut it = plain_idx.into_iter();
    for chunk in plain.chunks(ENCRYPT_CHUNK) {
        let cts = backend.encrypt(chunk).await?;
        if cts.len() != chunk.len() {
            return Err(SecError::internal());
        }
        for ct in cts {
            let i = it.next().ok_or_else(SecError::internal)?;
            encrypted[i] = Some(ct);
        }
    }
    drop(plain);
    let mut out = Vec::with_capacity(records.len());
    for (r, enc) in records.into_iter().zip(encrypted) {
        let (ciphertext, signature) = match (r.ingest, enc) {
            (CkksIngest::Plaintext(_), Some(ct)) => (ct, None),
            (
                CkksIngest::Ciphertext {
                    bytes,
                    context_digest,
                    signature,
                },
                None,
            ) => {
                if context_digest != digest {
                    return Err(SecError::new(
                        ErrorCode::ContextMismatch,
                        "ciphertext bound to another CKKS context",
                    ));
                }
                (bytes, Some(signature))
            }
            _ => return Err(SecError::internal()),
        };
        out.push(RecordMutation::Put {
            logical_id: r.logical_id,
            content: RecordContent {
                public: r.public,
                vector: None,
                sealed: BTreeMap::new(),
                ckks: Some(CkksCiphertextWire {
                    context_digest: digest,
                    ciphertext,
                }),
                client_payload: None,
                signature,
                owner_version: None,
            },
        });
    }
    Ok(out)
}

pub(super) async fn write_trusted(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plan: WritePlan<TrustedCkksRecordPlan>,
) -> Result<CommandOutput, SecError> {
    let mutations = trusted_mutations(x.state, ctx.manifest(), plan.records).await?;
    commit(x, ctx, &plan.meta, plan.request_digest, mutations, false).await
}

pub(crate) fn client_mutations(records: Vec<ClientCkksRecordPlan>) -> Vec<RecordMutation> {
    records
        .into_iter()
        .map(|r| RecordMutation::Put {
            logical_id: r.logical_id,
            content: RecordContent {
                public: r.public,
                vector: None,
                sealed: BTreeMap::new(),
                ckks: Some(r.ciphertext),
                client_payload: r.client_payload,
                signature: Some(r.signature),
                owner_version: Some(r.owner_version),
            },
        })
        .collect()
}

pub(super) async fn write_client(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plan: WritePlan<ClientCkksRecordPlan>,
) -> Result<CommandOutput, SecError> {
    check_owner_versions(x, ctx, &plan).await?;
    let mutations = client_mutations(plan.records);
    commit(x, ctx, &plan.meta, plan.request_digest, mutations, false).await
}

/// client_ckks_storage: every record's owner version must be above the stored record's, so
/// an older owner-signed version cannot be written back by a write_data holder (replay).
///
/// The write is CAS-bound (`expected_revision` is required for this profile), so reading the
/// records at the head the CAS names is atomic with the commit: if any write lands in between,
/// the commit fails with `STALE_REVISION`. A record without a stored version (written before
/// versions existed) accepts any version here. The state store additionally refuses, inside
/// the commit, any version at or below the highest one ever written for the id
/// (`record_owner_marks`), which survives deletes and record version GC: a deleted id is
/// missing at the head, so this check alone would accept an old signed record after a delete.
async fn check_owner_versions(
    x: &Exec<'_>,
    ctx: &CollectionContext,
    plan: &WritePlan<ClientCkksRecordPlan>,
) -> Result<(), SecError> {
    let head = &ctx.head().head;
    if plan.meta.expected_revision != Some(head.access_revision) {
        return Err(SecError::new(
            ErrorCode::StaleRevision,
            "expected revision does not match the head",
        ));
    }
    let ids: Vec<LogicalId> = plan.records.iter().map(|r| r.logical_id.clone()).collect();
    let lookup = x
        .state
        .store
        .get_records(
            &x.principal.tenant_id,
            &ctx.collection_id(),
            &ids,
            Some(head.data_generation),
        )
        .await?;
    let stored: BTreeMap<&LogicalId, u64> = lookup
        .found
        .iter()
        .filter_map(|r| r.content.owner_version.map(|v| (&r.logical_id, v)))
        .collect();
    for r in &plan.records {
        if let Some(old) = stored.get(&r.logical_id)
            && r.owner_version <= *old
        {
            return Err(SecError::new(
                ErrorCode::StaleRevision,
                "owner record version must be above the stored version",
            ));
        }
    }
    Ok(())
}

pub(super) async fn delete(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plan: DeletePlan,
) -> Result<CommandOutput, SecError> {
    let m = plan.meta;
    let nonce = nonce_key(x, &m, plan.request_digest);
    let mut op = delete_op(
        m.tenant_id,
        m.collection_id,
        m.request_id,
        plan.request_digest,
        m.expected_revision,
        m.expires_at_unix_ms,
        plan.ids,
        x.now_ms,
    );
    op.nonce = Some(nonce);
    let receipt = x.state.store.write_records(op, &*x.state.authority).await?;
    if ctx.profile() == Profile::ManagedPayload {
        x.state.projector_wake.notify_one();
    }
    Ok(CommandOutput::Write(WriteResponse { receipt }))
}

/// Wire view of a stored record. Protected fields stay sealed unless `opened` is given.
pub(crate) fn record_view(
    r: StoredRecord,
    opened: Option<BTreeMap<FieldPath, String>>,
) -> RecordView {
    let c = r.content;
    let sealed = if opened.is_some() || c.sealed.is_empty() {
        None
    } else {
        Some(c.sealed)
    };
    RecordView {
        logical_id: r.logical_id,
        version_revision: r.version_generation,
        public: c.public,
        vector: c.vector,
        sealed,
        protected: opened,
        ckks: c.ckks,
        client_payload: c.client_payload,
        signature: c.signature,
        owner_version: c.owner_version,
    }
}

pub(super) async fn get(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    ids: Vec<LogicalId>,
    revision: Option<u64>,
    decrypt: bool,
) -> Result<CommandOutput, SecError> {
    let lookup = x
        .state
        .store
        .get_records(&x.principal.tenant_id, &ctx.collection_id(), &ids, revision)
        .await?;
    let mut records = Vec::with_capacity(lookup.found.len());
    if decrypt {
        // The policy admitted decrypt only for managed_payload with `managed_decrypt`.
        x.detail = Some("managed_decrypt");
        let m = ctx.manifest();
        for r in lookup.found {
            let opened = x
                .state
                .sealer
                .open_record(m, &r.logical_id, &r.content.sealed)?;
            let map: BTreeMap<FieldPath, String> = opened
                .into_iter()
                .map(|(p, v)| (p, String::from(v.as_str())))
                .collect();
            records.push(record_view(r, Some(map)));
        }
    } else {
        records.extend(lookup.found.into_iter().map(|r| record_view(r, None)));
    }
    Ok(CommandOutput::Records(GetRecordsResponse {
        data_generation: lookup.data_generation,
        records,
        missing: lookup.missing,
    }))
}
