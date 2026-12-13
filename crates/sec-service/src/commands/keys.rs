//! Managed key rotation (capability `managed_payload` / `rotate_key`): a data-key change, not a
//! wrapping-key rewrap.
//!
//! The operator adds a new `[[managed_keys]]` epoch for the collection's key id (keyring).
//! Writes keep sealing under the signed manifest's `key_epoch` until `RotateKey` first commits a
//! new service-signed manifest whose only change is `key_epoch` = the newest configured epoch
//! (new manifest and policy digest, head transition, receipt; spec §10), and then re-seals every
//! record of the current generation whose protected fields are still under an older epoch,
//! through the normal write path (new data generations, `expected_revision` CAS per batch,
//! signed receipts). Concurrent writes make a batch fail with `STALE_REVISION`; the batch is
//! then recomputed.

use sec_policy::CollectionContext;
use sec_protocol::ids::{FieldPath, KeyEpoch, KeyId, LogicalId, RequestId};
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::{ErrorCode, SecError, sha256};
use sec_state::{RecordContent, RecordMutation, StoredRecord, WriteOp};
use serde::Serialize;
use zeroize::Zeroizing;

use super::{CommandOutput, Exec, sub_request_digest, sub_request_id};
use crate::keyring::SealInput;
use sec_state::RotateManifestInput;

type PlainField = (FieldPath, Zeroizing<String>);

const PAGE: u32 = 512;
const MAX_CONFLICTS: u32 = 16;

#[derive(Debug, Clone, Serialize)]
pub struct RotateKeyView {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub rotated_records: u64,
    pub data_generation: u64,
}

pub(super) async fn rotate(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    request_id: RequestId,
) -> Result<CommandOutput, SecError> {
    let m = ctx.manifest().clone();
    if m.profile != Profile::ManagedPayload {
        return Err(SecError::unsupported(
            "key rotation is only available for managed_payload",
        ));
    }
    x.detail = Some("rotate_key");
    let latest = x.state.sealer.latest_epoch(&m)?;
    let tenant = x.principal.tenant_id.clone();
    let coll = m.collection_id;
    // 1. Commit the manifest at the new epoch (idempotent by its derived request id).
    let m = if latest > m.key_epoch {
        let mut next = m.clone();
        next.key_epoch = latest;
        let anchor = next.manifest_digest();
        let signed = x.state.authority.sign_manifest(next.clone());
        x.state
            .store
            .rotate_manifest(
                RotateManifestInput {
                    tenant_id: tenant.clone(),
                    collection_id: coll,
                    new_manifest: signed,
                    request_id: sub_request_id(&request_id, "manifest")?,
                    request_digest: sub_request_digest(
                        "rotate_key_manifest",
                        &request_id,
                        0,
                        &anchor,
                        &[],
                    ),
                    now_ms: x.now_ms,
                },
                &*x.state.authority,
            )
            .await?;
        next
    } else {
        m
    };
    // 2. Re-seal everything still under an older epoch.
    let max_batch = m.limits.max_batch_records.max(1) as usize;
    let mut rotated = 0u64;
    let mut batch_no = 0u64;
    let mut conflicts = 0u32;
    loop {
        let view = x.state.store.get_collection(&tenant, &coll).await?;
        let head = &view.head.head;
        let generation = head.data_generation;
        let revision = head.access_revision;
        let stale =
            stale_records(x, &tenant, coll, generation, &m.key_id, latest, max_batch).await?;
        if stale.is_empty() {
            if rotated > 0 {
                x.state.projector_wake.notify_one();
            }
            return Ok(CommandOutput::RotateKey(RotateKeyView {
                key_id: m.key_id.clone(),
                key_epoch: latest,
                rotated_records: rotated,
                data_generation: generation,
            }));
        }
        let mut opened: Vec<(LogicalId, Vec<PlainField>)> = Vec::with_capacity(stale.len());
        for r in &stale {
            opened.push((
                r.logical_id.clone(),
                x.state
                    .sealer
                    .open_record(&m, &r.logical_id, &r.content.sealed)?,
            ));
        }
        let refs: Vec<SealInput<'_>> = opened.iter().map(|(id, f)| (id, f.as_slice())).collect();
        let sealed = x.state.sealer.seal_records(&m, &refs).await?;
        drop(refs);
        drop(opened);
        let mutations: Vec<RecordMutation> = stale
            .into_iter()
            .zip(sealed)
            .map(|(r, sealed)| RecordMutation::Put {
                logical_id: r.logical_id,
                content: RecordContent {
                    sealed,
                    ..r.content
                },
            })
            .collect();
        let n = mutations.len() as u64;
        let ids: Vec<&LogicalId> = mutations.iter().map(RecordMutation::logical_id).collect();
        let anchor = sha256(format!("{generation}:{}", latest.0).as_bytes());
        let request_digest = sub_request_digest("rotate_key", &request_id, batch_no, &anchor, &ids);
        drop(ids);
        let op = WriteOp {
            tenant_id: tenant.clone(),
            collection_id: coll,
            request_id: sub_request_id(&request_id, &format!("rotate{batch_no}"))?,
            request_digest,
            operation: Operation::WriteRecords,
            expected_revision: Some(revision),
            expires_at_ms: x
                .state
                .clock
                .now_ms()
                .saturating_add(x.state.config.policy.max_request_ttl_ms),
            mutations,
            now_ms: x.state.clock.now_ms(),
        };
        batch_no += 1;
        match x.state.store.write_records(op, &*x.state.authority).await {
            Ok(_) => rotated += n,
            Err(e) if matches!(e.code, ErrorCode::StaleRevision | ErrorCode::ReplayConflict) => {
                conflicts += 1;
                if conflicts > MAX_CONFLICTS {
                    return Err(SecError::new(
                        ErrorCode::Unavailable,
                        "key rotation kept conflicting with concurrent writes; retry",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Up to `max` records of `generation` with a protected field not sealed under
/// `(key_id, latest)`.
async fn stale_records(
    x: &Exec<'_>,
    tenant: &sec_protocol::ids::TenantId,
    coll: sec_protocol::ids::CollectionId,
    generation: u64,
    key_id: &KeyId,
    latest: KeyEpoch,
    max: usize,
) -> Result<Vec<StoredRecord>, SecError> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = x
            .state
            .store
            .scan_records(tenant, &coll, generation, cursor, PAGE)
            .await?;
        for r in page.records {
            if r.content
                .sealed
                .values()
                .any(|e| &e.key_id != key_id || e.key_epoch != latest)
            {
                out.push(r);
                if out.len() >= max {
                    return Ok(out);
                }
            }
        }
        match page.next {
            Some(c) => cursor = Some(c),
            None => return Ok(out),
        }
    }
}
