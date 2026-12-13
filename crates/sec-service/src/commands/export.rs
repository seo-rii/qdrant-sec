//! Exports (signed by the service authority) and imports into a new collection/incarnation
//! (spec §19).
//!
//! Export content digest: `sec_protocol::wire::export_content_digest` over
//! `sec_protocol::wire::export_item_digest` of every item in export order (records by logical
//! id, or buckets by index name then bucket id). Item digests are canonical encodings, so a
//! client can recompute them from the decoded items (CRYPTO_PROFILES).
//!
//! A producing export is always finished: if the request future is dropped (client gone,
//! shutdown), a guard aborts it from a spawned task; if the process dies, the store aborts it
//! once its lease expires and lifts the freeze.

use sec_policy::{CollectionContext, ExportContent, ImportPlan, ImportRecords};
use sec_protocol::ids::{CollectionId, ExportId, IncarnationId, LogicalId};
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::wire::{
    CollectionView, ExportItem, ExportManifest, ExportResponse, IndexedBucket,
};
use sec_protocol::{Digest32, ErrorCode, SecError};
use sec_state::{CreateExportInput, ExportStatus, RecordMutation, WriteOp};
use serde::Serialize;

use super::collections::{signed_manifest, store_collection};
use super::records::{client_mutations, managed_mutations, record_view, trusted_mutations};
use super::{CommandOutput, Exec, sub_request_digest, sub_request_id};

const PAGE: u32 = 512;

#[derive(Debug, Clone, Serialize)]
pub struct ExportStatusView {
    pub export_id: ExportId,
    pub collection_id: CollectionId,
    pub status: ExportStatus,
    pub data_generation: u64,
    pub access_revision: u64,
    pub created_at_unix_ms: u64,
}

/// Import result with lineage of the source export (if one was given).
#[derive(Debug, Clone, Serialize)]
pub struct ImportView {
    pub collection: CollectionView,
    pub imported_records: u64,
    pub source_export_id: Option<ExportId>,
    pub source_collection_id: Option<CollectionId>,
    pub source_incarnation_id: Option<IncarnationId>,
    pub source_content_digest: Option<Digest32>,
}

pub fn content_digest(item_digests: &[Digest32]) -> Digest32 {
    sec_protocol::wire::export_content_digest(item_digests)
}

pub fn item_digest(item: &ExportItem) -> Result<Digest32, SecError> {
    Ok(sec_protocol::wire::export_item_digest(item))
}

/// Aborts the export from a spawned task unless it was finished (request future dropped).
struct FinishGuard {
    store: std::sync::Arc<dyn sec_state::StateStore>,
    clock: crate::clock::Clock,
    tenant: sec_protocol::ids::TenantId,
    collection: CollectionId,
    export_id: ExportId,
    armed: bool,
}

impl Drop for FinishGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let store = self.store.clone();
        let clock = self.clock.clone();
        let (t, c, e) = (self.tenant.clone(), self.collection, self.export_id);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = store
                    .finish_export(&t, &c, &e, ExportStatus::Aborted, clock.now_ms())
                    .await;
            });
        }
    }
}

pub(super) async fn create(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    revision: Option<u64>,
    content: ExportContent,
) -> Result<CommandOutput, SecError> {
    let tenant = x.principal.tenant_id.clone();
    let coll = ctx.collection_id();
    let export_id = ExportId::new_random();
    let pin = x
        .state
        .store
        .create_export(CreateExportInput {
            tenant_id: tenant.clone(),
            collection_id: coll,
            export_id,
            data_generation: revision,
            ttl_ms: x.state.config.limits.export_ttl_ms,
            now_ms: x.now_ms,
        })
        .await?;
    let mut guard = FinishGuard {
        store: x.state.store.clone(),
        clock: x.state.clock.clone(),
        tenant: tenant.clone(),
        collection: coll,
        export_id,
        armed: true,
    };
    let produced = produce(x, ctx, &pin, content).await;
    let status = if produced.is_ok() {
        ExportStatus::Completed
    } else {
        ExportStatus::Aborted
    };
    let finished = x
        .state
        .store
        .finish_export(&tenant, &coll, &export_id, status, x.state.clock.now_ms())
        .await;
    guard.armed = finished.is_err();
    drop(guard);
    let response = produced?;
    finished?;
    Ok(CommandOutput::Export(response))
}

async fn produce(
    x: &Exec<'_>,
    ctx: &CollectionContext,
    pin: &sec_state::ExportPin,
    content: ExportContent,
) -> Result<ExportResponse, SecError> {
    let tenant = &pin.tenant_id;
    let coll = pin.collection_id;
    // The response is bounded by `max_response_bytes` while it is being built: items are
    // counted as they are fetched (their JSON size), so an export that would not fit stops
    // after at most one page beyond the limit instead of materializing the whole collection.
    let limits = &ctx.manifest().limits;
    let mut budget = ResponseBudget::new(limits.max_response_bytes);
    // A fetched page is held in full before it is charged: keep it near the response budget.
    let record_page = (limits.max_response_bytes / limits.max_record_bytes.max(1)).clamp(8, PAGE);
    let mut items = Vec::new();
    match content {
        ExportContent::Records => {
            let mut cursor = None;
            loop {
                let page = x
                    .state
                    .store
                    .export_records(
                        tenant,
                        &coll,
                        &pin.export_id,
                        cursor,
                        record_page,
                        x.state.clock.now_ms(),
                    )
                    .await?;
                for r in page.records {
                    let item = ExportItem::Record(record_view(r, None));
                    budget.charge(&item)?;
                    items.push(item);
                }
                match page.next {
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
        }
        ExportContent::OramBuckets => {
            for layout in sec_state::layout::index_layouts(ctx.manifest())? {
                let mut after = None;
                loop {
                    let page = x
                        .state
                        .store
                        .export_buckets(
                            tenant,
                            &coll,
                            &pin.export_id,
                            &layout.index,
                            after,
                            PAGE,
                            x.state.clock.now_ms(),
                        )
                        .await?;
                    let Some(last) = page.last() else { break };
                    after = Some(last.bucket_id);
                    for b in &page {
                        let item = ExportItem::Bucket(IndexedBucket {
                            index: layout.index.clone(),
                            bucket: b.to_wire(),
                        });
                        budget.charge(&item)?;
                        items.push(item);
                    }
                }
            }
        }
    }
    let digests = items
        .iter()
        .map(item_digest)
        .collect::<Result<Vec<_>, _>>()?;
    let m = &pin.manifest.manifest;
    let manifest = ExportManifest {
        export_id: pin.export_id,
        tenant_id: pin.tenant_id.clone(),
        collection_id: coll,
        incarnation_id: pin.incarnation_id,
        profile: m.profile,
        manifest_digest: m.manifest_digest(),
        policy_digest: m.policy_digest(),
        data_generation: pin.data_generation,
        access_revision: pin.access_revision,
        root_set: pin.root_set.clone(),
        key_id: m.key_id.clone(),
        key_epoch: m.key_epoch,
        context_digest: m
            .ckks
            .as_ref()
            .map(|c| c.context_digest)
            .or(m.context_digest),
        checkpoint_commitment: pin.checkpoint_commitment,
        item_count: items.len() as u64,
        content_digest: content_digest(&digests),
        created_at_unix_ms: pin.created_at_ms,
    };
    Ok(ExportResponse {
        manifest: x.state.authority.sign_export(manifest),
        items,
    })
}

/// Running JSON size of the export items against the manifest's `max_response_bytes`.
struct ResponseBudget {
    used: usize,
    limit: usize,
}

impl ResponseBudget {
    fn new(limit: u32) -> ResponseBudget {
        ResponseBudget {
            used: 0,
            limit: limit as usize,
        }
    }

    fn charge(&mut self, item: &ExportItem) -> Result<(), SecError> {
        // + 1 for the separating comma of the JSON array.
        self.used = self
            .used
            .saturating_add(super::json_size(item)?)
            .saturating_add(1);
        if self.used > self.limit {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "export exceeds the collection's max_response_bytes",
            ));
        }
        Ok(())
    }
}

pub(super) async fn get_export(
    x: &mut Exec<'_>,
    collection_id: CollectionId,
    export_id: ExportId,
) -> Result<CommandOutput, SecError> {
    let tenant = &x.principal.tenant_id;
    // Same scope rule as every collection command: another tenant's export is absent.
    let Some(view) = super::load_view(x, &collection_id).await? else {
        return Err(SecError::new(ErrorCode::NotFound, "export not found"));
    };
    if !x.principal.has(sec_protocol::profile::Permission::Export) {
        return Err(SecError::new(
            ErrorCode::PermissionDenied,
            "missing permission",
        ));
    }
    let _ = view;
    let pin = x
        .state
        .store
        .get_export(tenant, &collection_id, &export_id)
        .await?;
    Ok(CommandOutput::ExportStatus(ExportStatusView {
        export_id: pin.export_id,
        collection_id: pin.collection_id,
        status: pin.status,
        data_generation: pin.data_generation,
        access_revision: pin.access_revision,
        created_at_unix_ms: pin.created_at_ms,
    }))
}

pub(super) async fn import(
    x: &mut Exec<'_>,
    plan: ImportPlan,
    resume: bool,
) -> Result<CommandOutput, SecError> {
    let tenant = x.principal.tenant_id.clone();
    let signed = signed_manifest(x.state, plan.manifest)?;
    let m = signed.manifest.clone();
    let coll = m.collection_id;
    if !resume {
        match store_collection(x.state, signed, Some(plan.request_id.clone()), x.now_ms).await {
            Ok(_) => {}
            Err(e) if e.code == ErrorCode::AlreadyExists => {
                // A concurrent attempt of this very import created it first; anything else
                // (another manifest, another request, another tenant's id) stays a conflict.
                let Ok(existing) = x.state.store.get_collection(&tenant, &coll).await else {
                    return Err(e);
                };
                let meta = x.state.store.get_collection_meta(&tenant, &coll).await?;
                if existing.manifest.manifest != m
                    || meta.origin_request_id.as_ref() != Some(&plan.request_id)
                {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
    let max_batch = m.limits.max_batch_records.max(1) as usize;
    let anchor = plan.manifest_digest;
    let expires = x
        .now_ms
        .saturating_add(x.state.config.policy.max_request_ttl_ms);
    let mut imported = 0u64;
    let mut batch_no = 0u64;
    let managed = m.profile == Profile::ManagedPayload;
    macro_rules! batches {
        ($records:expr, $convert:expr) => {{
            let mut it = $records.into_iter().peekable();
            while it.peek().is_some() {
                let chunk: Vec<_> = it.by_ref().take(max_batch).collect();
                let mutations: Vec<RecordMutation> = $convert(chunk).await?;
                write_batch(
                    x,
                    &tenant,
                    coll,
                    &plan.request_id,
                    batch_no,
                    &anchor,
                    expires,
                    mutations,
                )
                .await?;
                batch_no += 1;
            }
        }};
    }
    let state = x.state;
    let mref = &m;
    match plan.records {
        ImportRecords::Managed(v) => {
            imported += v.len() as u64;
            batches!(v, |c| managed_mutations(state, mref, c))
        }
        ImportRecords::TrustedCkks(v) => {
            imported += v.len() as u64;
            batches!(v, |c| trusted_mutations(state, mref, c))
        }
        ImportRecords::ClientCkks(v) => {
            imported += v.len() as u64;
            batches!(v, |c| async move { Ok::<_, SecError>(client_mutations(c)) })
        }
        ImportRecords::None => {}
    }
    if managed && imported > 0 {
        x.state.projector_wake.notify_one();
    }
    if plan.source.is_some() {
        x.detail = Some("import_lineage");
    }
    let collection = x.state.store.get_collection(&tenant, &coll).await?;
    let src = plan.source.as_ref().map(|s| &s.manifest);
    Ok(CommandOutput::Import(ImportView {
        collection,
        imported_records: imported,
        source_export_id: src.map(|s| s.export_id),
        source_collection_id: src.map(|s| s.collection_id),
        source_incarnation_id: src.map(|s| s.incarnation_id),
        source_content_digest: src.map(|s| s.content_digest),
    }))
}

#[allow(clippy::too_many_arguments)]
async fn write_batch(
    x: &Exec<'_>,
    tenant: &sec_protocol::ids::TenantId,
    coll: CollectionId,
    parent: &sec_protocol::ids::RequestId,
    batch_no: u64,
    anchor: &Digest32,
    expires: u64,
    mutations: Vec<RecordMutation>,
) -> Result<(), SecError> {
    let ids: Vec<&LogicalId> = mutations.iter().map(RecordMutation::logical_id).collect();
    let request_digest = sub_request_digest("import", parent, batch_no, anchor, &ids);
    drop(ids);
    let op = WriteOp {
        tenant_id: tenant.clone(),
        collection_id: coll,
        request_id: sub_request_id(parent, &format!("import{batch_no}"))?,
        request_digest,
        operation: Operation::WriteRecords,
        expected_revision: None,
        expires_at_ms: expires,
        mutations,
        now_ms: x.state.clock.now_ms(),
    };
    x.state.store.write_records(op, &*x.state.authority).await?;
    Ok(())
}
