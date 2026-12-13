//! Administrative operations behind `qdrant-sec admin …` and `qdrant-sec db …`.

use std::io::Write;
use std::path::Path;

use sec_protocol::ids::{CollectionId, IncarnationId, KeyId, LogicalId, RequestId, TenantId};
use sec_protocol::manifest::SigningKeyRef;
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::wire::CollectionStatus;
use sec_protocol::{ErrorCode, SecError};
use sec_state::{AcquireLeaseInput, LeasePurpose, RecordContent, RecordMutation, WriteOp};
use serde::Serialize;

use crate::app::AppState;
use crate::commands::{sub_request_digest, sub_request_id};
use crate::config::{ConfigResult, cfg_err};

/// Create a new secret file with mode 0600; refuses to overwrite.
pub fn write_secret_file(path: &Path, content: &[u8]) -> ConfigResult<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|_| cfg_err(format!("cannot create {} (exists?)", path.display())))?;
    f.write_all(content)
        .and_then(|_| f.sync_all())
        .map_err(|_| cfg_err("cannot write key file"))
}

fn random_seed() -> ConfigResult<zeroize::Zeroizing<[u8; 32]>> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    sec_crypto::random_bytes(&mut seed[..]).map_err(|_| cfg_err("no system randomness"))?;
    Ok(seed)
}

/// Generate an Ed25519 authority key (32-byte seed, hex) and return its public reference.
pub fn gen_authority_key(path: &Path, key_id: KeyId) -> ConfigResult<SigningKeyRef> {
    let seed = random_seed()?;
    let hex = zeroize::Zeroizing::new(hex::encode(&seed[..]));
    write_secret_file(path, hex.as_bytes())?;
    let key = sec_crypto::sign::SigningKey::from_seed(&seed)
        .map_err(|_| cfg_err("cannot derive the public key"))?;
    Ok(key.key_ref(key_id))
}

/// Generate a managed AEAD master key (32 bytes, hex).
pub fn gen_managed_key(path: &Path) -> ConfigResult<()> {
    let seed = random_seed()?;
    let hex = zeroize::Zeroizing::new(hex::encode(&seed[..]));
    write_secret_file(path, hex.as_bytes())
}

#[derive(Debug, Clone, Serialize)]
pub struct ReincarnateReport {
    pub old_collection_id: CollectionId,
    pub new_collection_id: CollectionId,
    pub new_incarnation_id: IncarnationId,
    pub copied_records: u64,
}

const PAGE: u32 = 512;

/// Deterministic id of a reincarnation output: version 8 UUID of
/// `SHA-256(canonical(REQUEST; "qdrant-sec/v2/reincarnate", purpose, tenant, old collection,
/// old incarnation, data generation))`. A re-run over the same frozen head resumes the same new
/// collection (its batches are idempotent sub-requests).
fn reincarnation_uuid(
    purpose: &str,
    tenant: &TenantId,
    old: &sec_protocol::manifest::SecurityManifest,
    data_generation: u64,
) -> uuid::Uuid {
    let mut w = sec_protocol::canonical::CanonicalWriter::new(sec_protocol::domains::REQUEST);
    w.str("qdrant-sec/v2/reincarnate")
        .str(purpose)
        .str(tenant.as_str())
        .uuid(old.collection_id.as_uuid())
        .uuid(old.incarnation_id.as_uuid())
        .u64(data_generation);
    let d = w.digest_sha256();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d.as_bytes()[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(b)
}

/// Create a new incarnation of a service-keyed collection after a database restore
/// (design §14(c)).
///
/// 1. The old collection is frozen first, so no write can land after the copy point.
/// 2. The new collection id and incarnation id derive from the old identity and the frozen
///    head (fresh managed sub-keys); the incarnation is recorded as created after the restore in
///    the nonce floor file.
/// 3. Every current record is copied under a scan lease at the frozen head (managed protected
///    fields are opened under the old identity and re-sealed under the new one; trusted_ckks
///    owner record signatures bind the old identity and are dropped: SECURITY_MODEL §9).
///
/// A failed run leaves the old collection frozen and can simply be run again: it resumes the
/// same new collection.
///
/// Client-keyed collections cannot be re-encrypted by the service: their owner must import
/// into a new collection.
pub async fn reincarnate(
    state: &AppState,
    tenant: &TenantId,
    collection: &CollectionId,
) -> Result<ReincarnateReport, SecError> {
    let view = state.store.get_collection(tenant, collection).await?;
    let old = view.manifest.manifest.clone();
    if old.profile.is_client_keyed() {
        return Err(SecError::new(
            ErrorCode::PolicyMismatch,
            "client-keyed collections cannot be reincarnated by the service; the owner must re-import them into a new collection",
        ));
    }
    if view.status != CollectionStatus::Frozen {
        state
            .store
            .set_collection_status(
                tenant,
                collection,
                CollectionStatus::Frozen,
                state.clock.now_ms(),
            )
            .await?;
    }
    // The final head: nothing moves it while the collection is frozen.
    let head = state
        .store
        .get_collection(tenant, collection)
        .await?
        .head
        .head;
    let mut m = old.clone();
    m.collection_id = CollectionId(reincarnation_uuid(
        "collection",
        tenant,
        &old,
        head.data_generation,
    ));
    m.incarnation_id = IncarnationId(reincarnation_uuid(
        "incarnation",
        tenant,
        &old,
        head.data_generation,
    ));
    if let Some(floor) = &state.floor {
        floor.bless(m.incarnation_id)?;
    }
    let signed = state.authority.sign_manifest(m.clone());
    let now = state.clock.now_ms();
    match crate::commands::store_collection_for_admin(state, signed, now).await {
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::AlreadyExists => {
            // Resume: the same new collection from an earlier run.
            let existing = state.store.get_collection(tenant, &m.collection_id).await?;
            if existing.manifest.manifest != m {
                return Err(e);
            }
        }
        Err(e) => return Err(e),
    }
    let parent = RequestId::new(format!(
        "reincarnate-{}-{}",
        collection.as_uuid().simple(),
        head.data_generation
    ))
    .map_err(|_| SecError::internal())?;
    let anchor = m.manifest_digest();
    let max_batch = m.limits.max_batch_records.max(1);
    let lease = state
        .store
        .acquire_read_lease(AcquireLeaseInput {
            tenant_id: tenant.clone(),
            collection_id: *collection,
            purpose: LeasePurpose::Scan,
            data_generation: Some(head.data_generation),
            ttl_ms: 3_600_000,
            now_ms: state.clock.now_ms(),
        })
        .await?;
    let copied = copy_records(
        state, tenant, collection, &old, &m, &head, &parent, &anchor, max_batch,
    )
    .await;
    let _ = state
        .store
        .release_read_lease(tenant, collection, lease.lease_id)
        .await;
    let copied = copied?;
    Ok(ReincarnateReport {
        old_collection_id: *collection,
        new_collection_id: m.collection_id,
        new_incarnation_id: m.incarnation_id,
        copied_records: copied,
    })
}

#[allow(clippy::too_many_arguments)]
async fn copy_records(
    state: &AppState,
    tenant: &TenantId,
    collection: &CollectionId,
    old: &sec_protocol::manifest::SecurityManifest,
    m: &sec_protocol::manifest::SecurityManifest,
    head: &sec_protocol::head::StateHead,
    parent: &RequestId,
    anchor: &sec_protocol::Digest32,
    max_batch: u32,
) -> Result<u64, SecError> {
    let mut cursor = None;
    let mut copied = 0u64;
    let mut batch_no = 0u64;
    loop {
        let page = state
            .store
            .scan_records(
                tenant,
                collection,
                head.data_generation,
                cursor,
                PAGE.min(max_batch),
            )
            .await?;
        if !page.records.is_empty() {
            let mut mutations = Vec::with_capacity(page.records.len());
            if old.profile == Profile::ManagedPayload {
                let mut opened = Vec::with_capacity(page.records.len());
                for r in &page.records {
                    opened.push(
                        state
                            .sealer
                            .open_record(old, &r.logical_id, &r.content.sealed)?,
                    );
                }
                let refs: Vec<_> = page
                    .records
                    .iter()
                    .zip(&opened)
                    .map(|(r, f)| (&r.logical_id, f.as_slice()))
                    .collect();
                let sealed = state.sealer.seal_records(m, &refs).await?;
                drop(refs);
                drop(opened);
                for (r, sealed) in page.records.into_iter().zip(sealed) {
                    mutations.push(RecordMutation::Put {
                        logical_id: r.logical_id,
                        content: RecordContent {
                            sealed,
                            ..r.content
                        },
                    });
                }
            } else {
                let strip = old.profile == Profile::TrustedCkks;
                for r in page.records {
                    let mut content = r.content;
                    if strip {
                        // Bound to the old identity; nothing re-verifies it after ingest.
                        content.signature = None;
                    }
                    mutations.push(RecordMutation::Put {
                        logical_id: r.logical_id,
                        content,
                    });
                }
            }
            let ids: Vec<&LogicalId> = mutations.iter().map(RecordMutation::logical_id).collect();
            let request_digest = sub_request_digest("reincarnate", parent, batch_no, anchor, &ids);
            drop(ids);
            copied += mutations.len() as u64;
            state
                .store
                .write_records(
                    WriteOp {
                        tenant_id: tenant.clone(),
                        collection_id: m.collection_id,
                        request_id: sub_request_id(parent, &format!("b{batch_no}"))?,
                        request_digest,
                        operation: Operation::WriteRecords,
                        expected_revision: None,
                        expires_at_ms: state.clock.now_ms() + 3_600_000,
                        mutations,
                        now_ms: state.clock.now_ms(),
                    },
                    &*state.authority,
                )
                .await?;
            batch_no += 1;
        }
        match page.next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    Ok(copied)
}

/// `admin export-abort`: abort a producing export and lift the freeze it holds (the producer
/// died or hangs). Idempotent for an already aborted export.
pub async fn export_abort(
    state: &AppState,
    tenant: &TenantId,
    collection: &CollectionId,
    export: &sec_protocol::ids::ExportId,
) -> Result<sec_state::ExportPin, SecError> {
    state
        .store
        .finish_export(
            tenant,
            collection,
            export,
            sec_state::ExportStatus::Aborted,
            state.clock.now_ms(),
        )
        .await
}

/// `admin set-status`: administrative status change (freeze, unfreeze). Unfreezing while an
/// unresolved private session exists fails with `RECOVERY_REQUIRED`.
pub async fn set_status(
    state: &AppState,
    tenant: &TenantId,
    collection: &CollectionId,
    status: CollectionStatus,
) -> Result<CollectionStatus, SecError> {
    Ok(state
        .store
        .set_collection_status(tenant, collection, status, state.clock.now_ms())
        .await?
        .status)
}

/// `admin gc`: one GC pass over a collection (record and bucket versions, history past
/// `sessions.history_retention_ms`), plus completed outbox rows past their retention.
pub async fn gc(
    state: &AppState,
    tenant: &TenantId,
    collection: &CollectionId,
) -> Result<crate::sweeper::GcSummary, SecError> {
    let mut s = crate::sweeper::gc_collection(state, tenant, collection).await?;
    s.outbox_rows_deleted = crate::sweeper::gc_outbox(state).await?;
    Ok(s)
}
