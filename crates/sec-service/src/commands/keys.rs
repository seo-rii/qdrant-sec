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
use sec_state::{RecordContent, RecordMutation, ScanCursor, StoredRecord, WriteOp};
use zeroize::Zeroizing;

use super::{CommandOutput, Exec, sub_request_digest, sub_request_id};
use crate::keyring::SealInput;
use sec_state::RotateManifestInput;

type PlainField = (FieldPath, Zeroizing<String>);

const PAGE: u32 = 512;
const MAX_CONFLICTS: u32 = 16;

pub use sec_protocol::views::RotateKeyView;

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
    // 2. Re-seal everything still under an older epoch, one batch at a time, walking the
    // collection once with a keyset cursor (every batch commits a new data generation; the
    // cursor moves on to it). A batch's request id and digest are derived from its content
    // (key, target epoch, logical ids and their versions), not from its position: a retry of an interrupted
    // rotation with the same request id never collides with the batches the first attempt
    // committed (those records are no longer stale), so it resumes where that attempt stopped.
    let max_batch = m.limits.max_batch_records.max(1) as usize;
    let anchor = sha256(format!("{}:{}", m.key_id.as_str(), latest.0).as_bytes());
    let mut rotated = 0u64;
    let mut conflicts = 0u32;
    let mut after: Option<LogicalId> = None;
    let mut rescanned = false;
    loop {
        let view = x.state.store.get_collection(&tenant, &coll).await?;
        let head = &view.head.head;
        let generation = head.data_generation;
        let revision = head.access_revision;
        let (stale, next) = stale_records(
            x,
            &tenant,
            coll,
            generation,
            after.clone(),
            &m.key_id,
            latest,
            max_batch,
        )
        .await?;
        if stale.is_empty() {
            // One more pass from the start catches records a concurrent writer rewrote
            // behind the cursor under the old manifest.
            if after.is_some() && !rescanned {
                rescanned = true;
                after = None;
                continue;
            }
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
        // The batch is bound to the versions it re-seals, not only to their ids: a record that
        // was rotated and then rewritten under the old epoch (a write planned with the
        // pre-rotation manifest) has a new version, so its batch is a new sub-request instead
        // of an exact replay of the committed one (which would re-answer the old receipt and
        // leave the record under the old epoch).
        let batch_anchor = batch_anchor(&anchor, &stale);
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
        let request_digest =
            sub_request_digest(ROTATE_PURPOSE, &request_id, 0, &batch_anchor, &ids);
        drop(ids);
        let suffix = format!("rot{}", &hex(&request_digest.0)[..16]);
        let op = WriteOp {
            tenant_id: tenant.clone(),
            collection_id: coll,
            request_id: sub_request_id(&request_id, &suffix)?,
            request_digest,
            operation: Operation::WriteRecords,
            expected_revision: Some(revision),
            manifest_digest: Some(m.manifest_digest()),
            expires_at_ms: x
                .state
                .clock
                .now_ms()
                .saturating_add(x.state.config.policy.max_request_ttl_ms),
            nonce: None,
            mutations,
            now_ms: x.state.clock.now_ms(),
        };
        match x.state.store.write_records(op, &*x.state.authority).await {
            Ok(_) => {
                rotated += n;
                after = next;
            }
            // A concurrent write moved the head: recompute this batch at the new generation.
            Err(e) if e.code == ErrorCode::StaleRevision => {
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

/// Purpose of rotation batch digests. `v3`: content-derived batches (the batch number is
/// always 0; the anchor binds key id, target epoch and every re-sealed record's version
/// generation, [`batch_anchor`]). `v2` bound only key id, target epoch and the ids.
const ROTATE_PURPOSE: &str = "rotate_key_v3";

/// Anchor of one rotation batch: the rotation anchor (key id, target epoch) and the
/// `(logical id, version generation)` of every record the batch re-seals.
fn batch_anchor(anchor: &sec_protocol::Digest32, stale: &[StoredRecord]) -> sec_protocol::Digest32 {
    let mut w = sec_protocol::canonical::CanonicalWriter::new(sec_protocol::domains::REQUEST);
    w.str("qdrant-sec/v2/rotate-key-batch")
        .digest(anchor)
        .list(stale.iter(), |w, r| {
            w.str(r.logical_id.as_str()).u64(r.version_generation);
        });
    w.digest_sha256()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Up to `max` records of `generation` after `after` (keyset order) with a protected field not
/// sealed under `(key_id, latest)`, and the cursor to continue from once they are rotated
/// (`None`: the scan reached the end).
#[allow(clippy::too_many_arguments)]
async fn stale_records(
    x: &Exec<'_>,
    tenant: &sec_protocol::ids::TenantId,
    coll: sec_protocol::ids::CollectionId,
    generation: u64,
    after: Option<LogicalId>,
    key_id: &KeyId,
    latest: KeyEpoch,
    max: usize,
) -> Result<(Vec<StoredRecord>, Option<LogicalId>), SecError> {
    let mut out = Vec::new();
    let mut cursor = after.map(|after| ScanCursor {
        data_generation: generation,
        after,
    });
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
                    let last = out.last().map(|r| r.logical_id.clone());
                    return Ok((out, last));
                }
            }
        }
        match page.next {
            Some(c) => cursor = Some(c),
            None => return Ok((out, None)),
        }
    }
}
