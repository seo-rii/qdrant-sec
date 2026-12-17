//! Import (spec §21.2 steps 4–5): create the destination collection through `sec-client`
//! and write the plaintext dataset in the destination's own protection.
//!
//! - managed_payload: plaintext vectors + protected fields; the service seals them with the
//!   new collection's managed key before the first durable write.
//! - trusted_ckks: trusted plaintext ingest; the service's trusted worker encrypts under the
//!   new context.
//! - client_ckks_storage: the owner encrypts each vector under the destination context, seals
//!   the payload for the new collection identity (the AAD binds the new collection and
//!   incarnation) and signs every record with the new owner key.
//! - private ANN: a new incarnation built by the owner with fresh keys, layout and position
//!   maps (genesis bulk build).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use sec_client::private::{PrivateCollection, PrivateCollectionConfig, PrivateRecord};
use sec_client::records::{
    managed_record, signed_ckks_record, trusted_plaintext_record, write_request,
};
use sec_client::views::CapabilitiesView;
use sec_client::{
    ClientCkksContext, ManifestBuilder, NonceBudgetStore, OwnerKeys, PayloadSealer,
    PrivateParamsBuilder, SecClient, new_request_id, owner_version_now,
};
use sec_protocol::ErrorCode;
use sec_protocol::manifest::{SecurityManifest, SignedManifest};
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::request::SignedReceipt;
use sec_protocol::wire::{CollectionView, CreateCollectionRequest, RecordWrite};

use crate::error::{Result, at, err, fail, io};
use crate::extract::{SourceDataset, SourceRecord};
use crate::owner::CkksEncrypt;
use crate::plan::{DestinationPlan, PrivatePlan};

/// Ciphertext bytes per CKKS write batch (well below the default request limit).
const CKKS_BATCH_BYTES: usize = 6 << 20;

/// What the import needs besides the dataset.
#[derive(Clone)]
pub struct ImportContext<'a> {
    pub client: &'a SecClient,
    /// The owner's new v2 keys (client_ckks_storage, private; optional for trusted_ckks).
    pub owner: Option<Arc<OwnerKeys>>,
    /// Encryption under the destination CKKS context (client_ckks_storage).
    pub ckks_encryptor: Option<&'a dyn CkksEncrypt>,
    /// The owner's own CKKS context (client_ckks_storage): public material only; the
    /// service never holds its secret key.
    pub client_ckks_context: Option<&'a ClientCkksContext>,
}

/// The destination after the import.
pub struct Imported {
    pub manifest: SignedManifest,
    /// Verified view right after the import.
    pub view: CollectionView,
    pub receipts: Vec<SignedReceipt>,
    /// Private collections: the owner-side handle (checkpoint in `state_dir`).
    pub private: Option<PrivateCollection>,
}

impl fmt::Debug for Imported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Imported")
            .field("collection_id", &self.manifest.manifest.collection_id)
            .field("receipts", &self.receipts.len())
            .finish_non_exhaustive()
    }
}

fn need_owner(ctx: &ImportContext<'_>) -> Result<Arc<OwnerKeys>> {
    ctx.owner.clone().ok_or_else(|| {
        err(
            ErrorCode::PermissionDenied,
            "this destination profile needs the owner's new keys",
        )
    })
}

fn builder(plan: &DestinationPlan, ds: &SourceDataset) -> ManifestBuilder {
    let mut b = ManifestBuilder::new(
        plan.tenant_id.clone(),
        plan.display_name.clone(),
        ds.dimension,
        ds.distance,
    );
    if let Some(l) = &plan.limits {
        b = b.limits(l.clone());
    }
    for f in &plan.public_fields {
        b = b.public_field(f.path.clone(), f.kind);
    }
    b
}

fn check_caps(caps: &CapabilitiesView, ds: &SourceDataset) -> Result<()> {
    if !caps.profiles.contains(&ds.target) {
        return fail(
            ErrorCode::UnsupportedCapability,
            format!("the destination service does not offer {}", ds.target),
        );
    }
    if !caps.distances.contains(&ds.distance) {
        return fail(
            ErrorCode::UnsupportedCapability,
            format!(
                "the destination service does not offer distance {}",
                ds.distance
            ),
        );
    }
    let op = if ds.target.is_private() {
        Operation::PrivateBulkLoad
    } else {
        Operation::WriteRecords
    };
    if !caps.supports(ds.target, op) {
        return fail(
            ErrorCode::UnsupportedCapability,
            format!(
                "the destination service does not support {op} on {}",
                ds.target
            ),
        );
    }
    Ok(())
}

/// Build the destination manifest (signed by the owner for client-keyed profiles; unsigned
/// for service-managed profiles, which the service authority signs).
pub async fn destination_manifest(
    ctx: &ImportContext<'_>,
    plan: &DestinationPlan,
    ds: &SourceDataset,
) -> Result<(SecurityManifest, Option<SignedManifest>)> {
    let caps = ctx.client.capabilities().await?;
    check_caps(&caps, ds)?;
    let authority = caps.authority_key.clone();
    let ckks_info = || -> Result<_> {
        let name = plan.ckks_profile.as_deref().ok_or_else(|| {
            err(
                ErrorCode::InvalidArgument,
                "the plan must name the destination CKKS profile",
            )
        })?;
        caps.ckks_profile(name).cloned().ok_or_else(|| {
            err(
                ErrorCode::ContextMismatch,
                format!("the destination service has no CKKS context {name:?}"),
            )
        })
    };
    let managed_key = || -> Result<_> {
        let k = plan.managed_key.clone().ok_or_else(|| {
            err(
                ErrorCode::InvalidArgument,
                "the plan must name the destination managed key",
            )
        })?;
        if !caps
            .managed_keys
            .iter()
            .any(|m| m.key_id == k.key_id && m.key_epoch == k.key_epoch)
        {
            return fail(
                ErrorCode::PolicyMismatch,
                "the destination service does not serve the planned managed key",
            );
        }
        Ok(k)
    };
    match ds.target {
        Profile::ManagedPayload => {
            let k = managed_key()?;
            let m = builder(plan, ds).managed_payload(&authority, k.key_id, k.key_epoch)?;
            Ok((m, None))
        }
        Profile::TrustedCkks => {
            let k = managed_key()?;
            let info = ckks_info()?;
            if ds.dimension > info.max_dimension {
                return fail(
                    ErrorCode::LimitExceeded,
                    "vectors are larger than the destination CKKS context",
                );
            }
            let m = builder(plan, ds).trusted_ckks(
                &authority,
                k.key_id,
                k.key_epoch,
                &info,
                ctx.owner.as_deref(),
                true,
                plan.ckks_result_mask,
            )?;
            Ok((m, None))
        }
        Profile::ClientCkksStorage => {
            let owner = need_owner(ctx)?;
            // The owner's own context: a service context (whose secret key the service
            // holds) is never used for client-side storage.
            let cc = ctx.client_ckks_context.ok_or_else(|| {
                err(
                    ErrorCode::PermissionDenied,
                    "client_ckks_storage needs the owner's own CKKS context",
                )
            })?;
            if let Some(name) = plan.ckks_profile.as_deref()
                && name != cc.profile_name()
            {
                return fail(
                    ErrorCode::ContextMismatch,
                    "the plan names another CKKS profile than the owner's context",
                );
            }
            if caps
                .ckks_profiles
                .iter()
                .any(|p| p.context_digest == cc.context_digest())
            {
                return fail(
                    ErrorCode::ContextMismatch,
                    "the owner's CKKS context is a service context; client_ckks_storage needs a client-owned one",
                );
            }
            if ds.dimension > cc.max_dimension() {
                return fail(
                    ErrorCode::LimitExceeded,
                    "vectors are larger than the destination CKKS context",
                );
            }
            let s = builder(plan, ds).client_ckks_storage(&owner, cc)?;
            Ok((s.manifest.clone(), Some(s)))
        }
        Profile::PrivateAnnIdsVisible | Profile::PrivateAnnIdsHidden => {
            let owner = need_owner(ctx)?;
            let pp = plan.private.as_ref().ok_or_else(|| {
                err(
                    ErrorCode::InvalidArgument,
                    "the plan must carry the private rebuild parameters",
                )
            })?;
            let (params, payloads) = private_params(pp, plan, ds, &owner)?;
            let s = builder(plan, ds).private_ann(
                &owner,
                ds.target == Profile::PrivateAnnIdsHidden,
                params,
                payloads,
            )?;
            Ok((s.manifest.clone(), Some(s)))
        }
    }
}

fn private_params(
    pp: &PrivatePlan,
    plan: &DestinationPlan,
    ds: &SourceDataset,
    owner: &OwnerKeys,
) -> Result<(sec_protocol::manifest::PrivateIndexParams, bool)> {
    let n = ds.records.len();
    let mut max_payload = 0usize;
    let mut max_id = 1usize;
    for r in &ds.records {
        max_id = max_id.max(r.logical_id.as_str().len());
        if let Some(p) = r.client_payload() {
            max_payload = max_payload.max(p.len());
        }
    }
    if let Some(limit) = pp.max_payload_bytes {
        if max_payload > limit {
            return fail(
                ErrorCode::LimitExceeded,
                "a payload is larger than the planned max_payload_bytes",
            );
        }
        max_payload = limit.max(max_payload);
    }
    if let Some(limit) = pp.max_logical_id_bytes {
        if max_id > limit {
            return fail(
                ErrorCode::LimitExceeded,
                "a logical id is longer than the planned max_logical_id_bytes",
            );
        }
        max_id = limit;
    }
    let capacity = match pp.capacity {
        Some(c) => c,
        None => u32::try_from((2 * n).max(64).next_power_of_two())
            .map_err(|_| err(ErrorCode::LimitExceeded, "collection too large"))?,
    };
    if (capacity as usize) < n {
        return fail(
            ErrorCode::LimitExceeded,
            "the planned capacity is smaller than the record count",
        );
    }
    let mut b = PrivateParamsBuilder::new(capacity, ds.dimension)
        .max_logical_id_bytes(max_id)
        .max_payload_bytes(max_payload)
        .key_id_bytes(owner.data_key_id().as_str().len())
        .fixed_result_k(
            pp.fixed_result_k
                .unwrap_or_else(|| plan.validation.top_k.max(10)),
        );
    // Explicit destination limits are signed as given, so plan the budget within them.
    if let Some(l) = &plan.limits {
        b = b.within_limits(l);
    }
    if let Some((u, base, paths)) = pp.budget {
        b = b.budget(u, base, paths);
    }
    Ok((b.build()?, max_payload > 0))
}

/// Delete a partially imported destination (best effort) and say so in the error.
pub(crate) async fn abandon(
    client: &SecClient,
    cid: &sec_protocol::ids::CollectionId,
    step: &str,
    cause: sec_protocol::SecError,
) -> sec_protocol::SecError {
    let outcome = match new_request_id("migrate-cleanup") {
        Ok(rid) => match client.delete_collection(cid, &rid).await {
            Ok(_) => "was deleted",
            Err(e) if e.code == ErrorCode::NotFound => "was not created",
            Err(_) => "could NOT be deleted; delete it manually",
        },
        Err(_) => "could NOT be deleted; delete it manually",
    };
    err(
        cause.code,
        format!(
            "{step} into {cid} failed: {} (destination {outcome})",
            cause.message
        ),
    )
}

/// Create the destination collection and import every record.
pub async fn import(
    ctx: &ImportContext<'_>,
    plan: &DestinationPlan,
    ds: &SourceDataset,
) -> Result<Imported> {
    if ds.target == Profile::ClientCkksStorage && ctx.ckks_encryptor.is_none() {
        return fail(
            ErrorCode::PermissionDenied,
            "client_ckks_storage needs an encryptor for the destination CKKS context",
        );
    }
    let (manifest, owner_signed) = destination_manifest(ctx, plan, ds).await?;
    if ds.target.is_private() {
        let signed = owner_signed.ok_or_else(|| err(ErrorCode::Internal, "unsigned manifest"))?;
        return import_private(ctx, plan, ds, signed).await;
    }
    let view = ctx
        .client
        .create_collection(&CreateCollectionRequest {
            request_id: new_request_id("migrate-create")?,
            manifest: manifest.clone(),
            owner_signature: owner_signed.as_ref().map(|s| s.signature.clone()),
        })
        .await?;
    let signed = view.manifest.clone();
    if let Some(o) = &owner_signed
        && *o != signed
    {
        return fail(
            ErrorCode::IntegrityViolation,
            "the service stored another manifest",
        );
    }
    let written = async {
        let receipts = write_all(ctx, &signed.manifest, ds).await?;
        let view = ctx
            .client
            .get_collection(&signed.manifest.collection_id)
            .await?;
        Ok::<_, sec_protocol::SecError>((receipts, view))
    };
    let (receipts, view) = match written.await {
        Ok(r) => r,
        Err(e) => {
            return Err(abandon(ctx.client, &signed.manifest.collection_id, "import", e).await);
        }
    };
    Ok(Imported {
        manifest: signed,
        view,
        receipts,
        private: None,
    })
}

fn batches(records: &[SourceRecord], max: usize, per_record: usize) -> Vec<&[SourceRecord]> {
    let by_bytes = CKKS_BATCH_BYTES
        .checked_div(per_record)
        .map_or(max, |n| n.max(1));
    records.chunks(max.min(by_bytes).max(1)).collect()
}

async fn write_all(
    ctx: &ImportContext<'_>,
    m: &SecurityManifest,
    ds: &SourceDataset,
) -> Result<Vec<SignedReceipt>> {
    let cid = m.collection_id;
    let max = m.limits.max_batch_records as usize;
    let mut receipts = Vec::new();
    let mut last_version = 0u64;
    let mut seen = BTreeSet::new();
    for r in &ds.records {
        if !seen.insert(r.logical_id.clone()) {
            return fail(
                ErrorCode::InvalidArgument,
                format!("duplicate logical id {}", r.logical_id),
            );
        }
    }
    let owner = ctx.owner.clone();
    let budget;
    let sealer = match (m.profile, &owner) {
        (Profile::ClientCkksStorage, Some(o)) => {
            let path = o.path().ok_or_else(|| {
                err(
                    ErrorCode::PermissionDenied,
                    "owner keys must be loaded from a key file (the nonce budget is kept next to it)",
                )
            })?;
            budget = NonceBudgetStore::next_to(path);
            Some(PayloadSealer::new(o, m, &budget)?)
        }
        _ => None,
    };
    let per_record = match m.profile {
        // Size estimate of one ciphertext, refined after the first batch.
        Profile::ClientCkksStorage => 512 * 1024,
        _ => 0,
    };
    for batch in batches(&ds.records, max, per_record) {
        let records: Vec<RecordWrite> = match m.profile {
            Profile::ManagedPayload => batch
                .iter()
                .map(|r| {
                    let v = r.vector.clone().ok_or_else(|| {
                        at(
                            &r.legacy_id,
                            err(ErrorCode::InvalidArgument, "record has no vector"),
                        )
                    })?;
                    Ok(managed_record(
                        r.logical_id.clone(),
                        v,
                        r.protected_plain(),
                        r.public.clone(),
                    ))
                })
                .collect::<Result<_>>()?,
            Profile::TrustedCkks => batch
                .iter()
                .map(|r| {
                    if !r.protected.is_empty() {
                        return fail(
                            ErrorCode::PolicyMismatch,
                            "trusted_ckks records cannot carry protected fields",
                        );
                    }
                    let v = r.vector.clone().ok_or_else(|| {
                        at(
                            &r.legacy_id,
                            err(ErrorCode::InvalidArgument, "record has no vector"),
                        )
                    })?;
                    Ok(trusted_plaintext_record(
                        r.logical_id.clone(),
                        v,
                        r.public.clone(),
                    ))
                })
                .collect::<Result<_>>()?,
            Profile::ClientCkksStorage => {
                let owner = owner
                    .as_deref()
                    .ok_or_else(|| err(ErrorCode::PermissionDenied, "owner keys missing"))?;
                let sealer = sealer
                    .as_ref()
                    .ok_or_else(|| err(ErrorCode::Internal, "payload sealer missing"))?;
                let enc = ctx.ckks_encryptor.ok_or_else(|| {
                    err(
                        ErrorCode::PermissionDenied,
                        "client_ckks_storage needs an encryptor for the destination CKKS context",
                    )
                })?;
                let vectors: Vec<Vec<f32>> = batch
                    .iter()
                    .map(|r| {
                        r.vector.clone().ok_or_else(|| {
                            at(
                                &r.legacy_id,
                                err(ErrorCode::InvalidArgument, "record has no vector"),
                            )
                        })
                    })
                    .collect::<Result<_>>()?;
                let cts = enc.encrypt_for(m, &vectors).await?;
                if cts.len() != batch.len() {
                    return fail(
                        ErrorCode::IntegrityViolation,
                        "encryptor returned a different number of ciphertexts",
                    );
                }
                let payloads: Vec<Option<_>> = batch.iter().map(|r| r.client_payload()).collect();
                let items: Vec<(&sec_protocol::ids::LogicalId, &[u8])> = batch
                    .iter()
                    .zip(&payloads)
                    .filter_map(|(r, p)| p.as_ref().map(|p| (&r.logical_id, p.as_slice())))
                    .collect();
                let mut sealed = sealer.seal_many(&items)?.into_iter();
                // One owner record version per batch; versions only grow (microseconds).
                let version = owner_version_now().max(last_version.saturating_add(1));
                last_version = version;
                let mut out = Vec::with_capacity(batch.len());
                for ((r, ct), p) in batch.iter().zip(cts).zip(&payloads) {
                    let env = match p {
                        Some(_) => Some(
                            sealed
                                .next()
                                .ok_or_else(|| err(ErrorCode::Internal, "sealing failed"))?
                                .to_wire(),
                        ),
                        None => None,
                    };
                    out.push(signed_ckks_record(
                        owner,
                        m,
                        r.logical_id.clone(),
                        ct,
                        env,
                        r.public.clone(),
                        Some(version),
                    )?);
                }
                out
            }
            Profile::PrivateAnnIdsVisible | Profile::PrivateAnnIdsHidden => {
                return fail(
                    ErrorCode::Internal,
                    "private collections use the bulk build",
                );
            }
        };
        let meta = ctx
            .client
            .meta(&cid)
            .await?
            .expect_current_revision()
            .build()?;
        receipts.push(
            ctx.client
                .write_records(&write_request(meta, records))
                .await?,
        );
    }
    Ok(receipts)
}

async fn import_private(
    ctx: &ImportContext<'_>,
    plan: &DestinationPlan,
    ds: &SourceDataset,
    signed: SignedManifest,
) -> Result<Imported> {
    let owner = need_owner(ctx)?;
    let pp = plan
        .private
        .as_ref()
        .ok_or_else(|| err(ErrorCode::InvalidArgument, "private plan missing"))?;
    let mut cfg = PrivateCollectionConfig::new(pp.state_dir.clone());
    if let Some(ttl) = pp.session_ttl_ms {
        cfg.session_ttl_ms = ttl;
    }
    let records: Vec<PrivateRecord> = ds
        .records
        .iter()
        .map(|r| {
            Ok(PrivateRecord {
                logical_id: r.logical_id.clone(),
                vector: r.vector.clone().ok_or_else(|| {
                    at(
                        &r.legacy_id,
                        err(ErrorCode::InvalidArgument, "record has no vector"),
                    )
                })?,
                payload: r.client_payload().map(|p| p.to_vec()),
            })
        })
        .collect::<Result<_>>()?;
    // Fresh state only: a rebuild never reuses a layout, position map or checkpoint. The
    // directory is created exclusively before the first service call, so a concurrent run
    // with the same plan is refused here and never removes a directory it did not create.
    create_fresh_state_dir(&pp.state_dir)?;
    // Every failure after this point deletes the destination and the fresh state directory
    // (the handle, and with it the directory lock, is dropped before the removal).
    let built = async {
        let mut pc =
            PrivateCollection::create(ctx.client.clone(), owner, signed.clone(), cfg).await?;
        let receipt = pc.bulk_build(records).await?;
        let view = ctx.client.get_collection(pc.collection_id()).await?;
        pc.check_head(Some(view.clone())).await?;
        Ok::<_, sec_protocol::SecError>((pc, receipt, view))
    };
    let (pc, receipt, view) = match built.await {
        Ok(r) => r,
        Err(e) => {
            let e = abandon(
                ctx.client,
                &signed.manifest.collection_id,
                "private rebuild",
                e,
            )
            .await;
            return Err(remove_fresh_state_dir(&pp.state_dir, e));
        }
    };
    Ok(Imported {
        manifest: signed,
        view,
        receipts: vec![receipt],
        private: Some(pc),
    })
}

/// The state directory of a private rebuild's validation replica (a sibling of the
/// production state directory).
pub fn replica_state_dir(production: &std::path::Path) -> std::path::PathBuf {
    let mut p = production.as_os_str().to_owned();
    p.push(".validation-replica");
    std::path::PathBuf::from(p)
}

/// Private rebuilds (spec §21.2): build a validation replica — a second collection with its
/// own collection and incarnation ids, layout, position maps and checkpoint, from the same
/// dataset — so validation searches never run on (and never advance) the production
/// checkpoint. Drop it with [`drop_validation_replica`].
pub async fn import_validation_replica(
    ctx: &ImportContext<'_>,
    plan: &DestinationPlan,
    ds: &SourceDataset,
) -> Result<Imported> {
    let pp = plan
        .private
        .as_ref()
        .ok_or_else(|| err(ErrorCode::InvalidArgument, "private plan missing"))?;
    let mut rplan = plan.clone();
    if let Some(rp) = rplan.private.as_mut() {
        rp.state_dir = replica_state_dir(&pp.state_dir);
    }
    let (_, signed) = destination_manifest(ctx, &rplan, ds).await?;
    let signed = signed.ok_or_else(|| err(ErrorCode::Internal, "unsigned manifest"))?;
    import_private(ctx, &rplan, ds, signed).await
}

/// Delete a validation replica and its state directory.
pub async fn drop_validation_replica(
    client: &SecClient,
    replica: Imported,
    production_state_dir: &std::path::Path,
) -> Result<()> {
    let cid = replica.manifest.manifest.collection_id;
    drop(replica);
    let rid = new_request_id("migrate-replica-drop")?;
    let deleted = client.delete_collection(&cid, &rid).await;
    let dir = replica_state_dir(production_state_dir);
    let removed = match std::fs::symlink_metadata(&dir) {
        Err(_) => true,
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(&dir).is_ok(),
        Ok(_) => false,
    };
    if let Err(e) = deleted {
        return fail(
            e.code,
            format!(
                "the validation replica {cid} could NOT be deleted; delete it manually: {}",
                e.message
            ),
        );
    }
    if !removed {
        return fail(
            ErrorCode::Internal,
            "the validation replica's state directory could not be removed",
        );
    }
    Ok(())
}

/// Create a private rebuild's state directory (0700) exclusively: an existing path, even an
/// empty directory or one another run is filling right now, is `ALREADY_EXISTS`. Only a
/// directory created here is ever removed again by [`remove_fresh_state_dir`].
fn create_fresh_state_dir(dir: &std::path::Path) -> Result<()> {
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(io)?;
    }
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            err(
                ErrorCode::AlreadyExists,
                "the private state directory already exists; a rebuild starts from a fresh one",
            )
        } else {
            io(e)
        }
    })
}

/// Remove a state directory this import created (best effort) and say so in the error.
pub(crate) fn remove_fresh_state_dir(
    dir: &std::path::Path,
    cause: sec_protocol::SecError,
) -> sec_protocol::SecError {
    let removed = match std::fs::symlink_metadata(dir) {
        Err(_) => true,
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(dir).is_ok(),
        Ok(_) => false,
    };
    if removed {
        cause
    } else {
        err(
            cause.code,
            format!(
                "{}; the new private state directory could NOT be removed; remove it manually",
                cause.message
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state directory is created exclusively (0700, parents included); an existing one is
    /// refused and left exactly as it was, so a concurrent run with the same plan can never
    /// take over or later remove another run's live state.
    #[test]
    fn fresh_state_dir_is_created_exclusively() {
        let root = tempfile::tempdir().expect("dir");
        let dir = root.path().join("a").join("state");
        create_fresh_state_dir(&dir).expect("create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::write(dir.join("live"), b"x").expect("write");
        let e = create_fresh_state_dir(&dir).expect_err("second create");
        assert_eq!(e.code, ErrorCode::AlreadyExists, "{}", e.message);
        assert!(
            dir.join("live").exists(),
            "the other run's state is untouched"
        );
        // A path under a regular file cannot be created.
        let file = root.path().join("file");
        std::fs::write(&file, b"x").expect("file");
        assert!(create_fresh_state_dir(&file.join("state")).is_err());
    }
}
