//! Exports (signed by the service authority) and imports into a new collection/incarnation
//! (spec §19).
//!
//! Export content digest: `sec_protocol::wire::export_content_digest` over
//! `sec_protocol::wire::export_item_digest` of every item in export order (records by logical
//! id, or buckets by index name then bucket id). Item digests are canonical encodings, so a
//! client can recompute them from the decoded items (CRYPTO_PROFILES).
//!
//! An export is created whole (one response with every item) or paged (the signed manifest and
//! a cursor; the items follow page by page until the client finishes the export). Both read the
//! same pinned generation in the same order, so an exact retry of the request produces the same
//! manifest and the same items.
//!
//! A producing export is always finished: if the request future is dropped (client gone,
//! shutdown), a guard aborts it from a spawned task; if the process dies or a paged export is
//! abandoned by its client, the store aborts it once its lease expires and lifts the freeze.

use sec_policy::{CollectionContext, ExportContent, ImportPlan, ImportRecords};
use sec_protocol::ids::{CollectionId, ExportId, LogicalId, TenantId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::wire::{
    ExportCursor, ExportItem, ExportManifest, ExportOutcome, ExportPageRequest, ExportPageResponse,
    ExportResponse, FinishExportRequest, IndexedBucket,
};
use sec_protocol::{Digest32, ErrorCode, SecError};
use sec_state::layout::{IndexLayout, index_layouts};
use sec_state::{
    CreateExportInput, ExportPin, ExportRequestKey, ExportStatus, RecordMutation, ScanCursor,
    WriteOp,
};

use super::collections::{signed_manifest, store_collection};
use super::records::{client_mutations, managed_mutations, record_view, trusted_mutations};
use super::{CommandOutput, Exec, sub_request_digest, sub_request_id};

const PAGE: u32 = 512;

pub use sec_protocol::views::{ExportState, ExportStatusView, ImportView};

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
    request: ExportRequestKey,
    revision: Option<u64>,
    content: ExportContent,
) -> Result<CommandOutput, SecError> {
    let (joined, result) = produce_pinned(x, ctx, request.clone(), revision, content).await?;
    let result = match result {
        // The export this request joined ended meanwhile (its own request was dropped, for
        // example): pin it again and own it.
        Err(e) if joined && e.code == ErrorCode::LeaseFenced => {
            produce_pinned(x, ctx, request, revision, content).await?.1
        }
        r => r,
    };
    result.map(CommandOutput::Export)
}

/// Pin the export of `request`, or join it, and answer it: whether it was joined, and the
/// response. An export this request pinned is over when the response fails.
async fn produce_pinned(
    x: &Exec<'_>,
    ctx: &CollectionContext,
    request: ExportRequestKey,
    revision: Option<u64>,
    content: ExportContent,
) -> Result<(bool, Result<ExportResponse, SecError>), SecError> {
    let tenant = x.principal.tenant_id.clone();
    let coll = ctx.collection_id();
    let paged = request.join;
    let input = CreateExportInput {
        tenant_id: tenant.clone(),
        collection_id: coll,
        export_id: ExportId::new_random(),
        request: Some(request),
        data_generation: revision,
        ttl_ms: x.state.config.limits.export_ttl_ms,
        now_ms: x.state.clock.now_ms(),
    };
    let (pin, mut guard) = pin_guarded(x, input).await?;
    let (export_id, joined) = (pin.export_id, !guard.armed);
    let produced = produce(x, ctx, &pin, content, paged).await;
    let status = match &produced {
        Ok(_) if paged => {
            guard.armed = false;
            None
        }
        Ok(_) => Some(ExportStatus::Completed),
        Err(_) => (!joined).then_some(ExportStatus::Aborted),
    };
    let finished = match status {
        Some(status) => {
            let finished = x
                .state
                .store
                .finish_export(&tenant, &coll, &export_id, status, x.state.clock.now_ms())
                .await
                .map(|_| ());
            guard.armed = finished.is_err();
            finished
        }
        None => Ok(()),
    };
    drop(guard);
    Ok((joined, produced.and_then(|r| finished.map(|()| r))))
}

/// Pin an export together with the guard that ends it, armed unless the export was joined. The
/// pin is taken in a task of its own: a request dropped while the store commits the pin would
/// otherwise leave it without a guard.
async fn pin_guarded(
    x: &Exec<'_>,
    input: CreateExportInput,
) -> Result<(ExportPin, FinishGuard), SecError> {
    let (store, clock) = (x.state.store.clone(), x.state.clock.clone());
    let (send, receive) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let created = store.create_export(input).await.map(|created| {
            let guard = FinishGuard {
                store,
                clock,
                tenant: created.pin.tenant_id.clone(),
                collection: created.pin.collection_id,
                export_id: created.pin.export_id,
                // The client of the request that owns a joined export may be reading its pages.
                armed: !created.joined,
            };
            (created.pin, guard)
        });
        // Nobody receives it: the guard is dropped here and ends the export.
        let _ = send.send(created);
    });
    receive.await.map_err(|_| SecError::internal())?
}

/// First position of an export of `content`.
fn first_cursor(
    m: &SecurityManifest,
    content: ExportContent,
) -> Result<Option<ExportCursor>, SecError> {
    Ok(match content {
        ExportContent::Records => Some(ExportCursor::Records { after: None }),
        ExportContent::OramBuckets => index_layouts(m)?.first().map(|l| ExportCursor::Buckets {
            index: l.index.clone(),
            after: None,
        }),
    })
}

/// Reads the items of one pinned export in export order.
struct Reader<'a> {
    x: &'a Exec<'a>,
    pin: &'a ExportPin,
    /// Records fetched at a time. A fetched page is held in full before it is charged: keep
    /// it near the response budget.
    record_page: u32,
    layouts: Vec<IndexLayout>,
}

impl<'a> Reader<'a> {
    fn new(x: &'a Exec<'a>, pin: &'a ExportPin) -> Result<Reader<'a>, SecError> {
        let m = &pin.manifest.manifest;
        Ok(Reader {
            x,
            pin,
            record_page: (m.limits.max_response_bytes / m.limits.max_record_bytes.max(1))
                .clamp(8, PAGE),
            layouts: if m.profile.is_private() {
                index_layouts(m)?
            } else {
                Vec::new()
            },
        })
    }

    /// The next stored items after `cursor`, each with the cursor that follows it; `None` for
    /// the last item of the export. An empty answer ends the export.
    async fn next(
        &self,
        cursor: ExportCursor,
    ) -> Result<Vec<(ExportItem, Option<ExportCursor>)>, SecError> {
        let store = &self.x.state.store;
        let now = self.x.state.clock.now_ms();
        let (t, c, e) = (
            &self.pin.tenant_id,
            &self.pin.collection_id,
            &self.pin.export_id,
        );
        match cursor {
            ExportCursor::Records { after } => {
                if self.pin.manifest.manifest.profile.is_private() {
                    return Err(SecError::invalid("this export has no records"));
                }
                let after = after.map(|after| ScanCursor {
                    data_generation: self.pin.data_generation,
                    after,
                });
                let page = store
                    .export_records(t, c, e, after, self.record_page, now)
                    .await?;
                let last = page.records.len().saturating_sub(1);
                let more = page.next.is_some();
                Ok(page
                    .records
                    .into_iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let next = (i < last || more).then(|| ExportCursor::Records {
                            after: Some(r.logical_id.clone()),
                        });
                        (ExportItem::Record(record_view(r, None)), next)
                    })
                    .collect())
            }
            ExportCursor::Buckets { index, after } => {
                let mut at = self
                    .layouts
                    .iter()
                    .position(|l| l.index == index)
                    .ok_or_else(|| SecError::invalid("this export has no such index"))?;
                let mut after = after;
                if after.is_some_and(|a| a >= self.layouts[at].params.bucket_count()) {
                    return Err(SecError::invalid("cursor is outside the index"));
                }
                while let Some(layout) = self.layouts.get(at) {
                    let page = store
                        .export_buckets(t, c, e, &layout.index, after, PAGE, now)
                        .await?;
                    if page.is_empty() {
                        at += 1;
                        after = None;
                        continue;
                    }
                    return Ok(page
                        .iter()
                        .map(|b| {
                            let next = ExportCursor::Buckets {
                                index: layout.index.clone(),
                                after: Some(b.bucket_id),
                            };
                            let item = ExportItem::Bucket(IndexedBucket {
                                index: layout.index.clone(),
                                bucket: b.to_wire(),
                            });
                            (item, Some(next))
                        })
                        .collect());
                }
                Ok(Vec::new())
            }
        }
    }
}

async fn produce(
    x: &Exec<'_>,
    ctx: &CollectionContext,
    pin: &ExportPin,
    content: ExportContent,
    paged: bool,
) -> Result<ExportResponse, SecError> {
    // The response is bounded by `max_response_bytes` while it is being built: items are
    // counted as they are fetched (their JSON size), so an export that would not fit stops
    // after at most one page beyond the limit instead of materializing the whole collection.
    // Of a paged export only the digests are kept; each item must fit a page of its own.
    let limit = ctx.manifest().limits.max_response_bytes;
    let mut budget = ResponseBudget::new(limit);
    let reader = Reader::new(x, pin)?;
    let first = first_cursor(ctx.manifest(), content)?;
    let mut items = Vec::new();
    let mut digests = Vec::new();
    let mut cursor = first.clone();
    while let Some(at) = cursor.take() {
        for (item, next) in reader.next(at).await? {
            digests.push(item_digest(&item)?);
            if paged {
                ResponseBudget::page(limit).charge(&item)?;
            } else {
                budget.charge(&item)?;
                items.push(item);
            }
            cursor = next;
        }
    }
    let m = &pin.manifest.manifest;
    let manifest = ExportManifest {
        export_id: pin.export_id,
        tenant_id: pin.tenant_id.clone(),
        collection_id: pin.collection_id,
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
        item_count: digests.len() as u64,
        content_digest: content_digest(&digests),
        created_at_unix_ms: pin.created_at_ms,
    };
    Ok(ExportResponse {
        manifest: x.state.authority.sign_export(manifest),
        items,
        next: if paged && !digests.is_empty() {
            first
        } else {
            None
        },
    })
}

/// Bytes of a page response besides its items (export id, cursor, field names).
const PAGE_ENVELOPE: usize = 1024;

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

    /// Budget of one page of a paged export.
    fn page(limit: u32) -> ResponseBudget {
        ResponseBudget {
            used: PAGE_ENVELOPE,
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

/// The export `export_id` of the caller's tenant, for a caller with the `export` permission.
/// Same scope rule as every collection command: another tenant's export is absent.
async fn authorized(
    x: &Exec<'_>,
    collection_id: CollectionId,
    export_id: ExportId,
) -> Result<ExportPin, SecError> {
    if super::load_view(x, &collection_id).await?.is_none() {
        return Err(SecError::new(ErrorCode::NotFound, "export not found"));
    }
    if !x.principal.has(sec_protocol::profile::Permission::Export) {
        return Err(SecError::new(
            ErrorCode::PermissionDenied,
            "missing permission",
        ));
    }
    x.state
        .store
        .get_export(&x.principal.tenant_id, &collection_id, &export_id)
        .await
}

fn same_tenant(x: &Exec<'_>, tenant: &TenantId) -> Result<(), SecError> {
    if tenant != &x.principal.tenant_id {
        return Err(SecError::new(
            ErrorCode::PermissionDenied,
            "request names a different tenant",
        ));
    }
    Ok(())
}

/// The items after the request's cursor, as many as `max_response_bytes` allows.
pub(super) async fn page(
    x: &mut Exec<'_>,
    export_id: ExportId,
    request: ExportPageRequest,
) -> Result<CommandOutput, SecError> {
    let x = &*x;
    let pin = authorized(x, request.collection_id, export_id).await?;
    same_tenant(x, &request.tenant_id)?;
    if pin.status != ExportStatus::Producing {
        // Also the state of an export whose lease expired: its request pins it again.
        return Err(SecError::new(
            ErrorCode::LeaseFenced,
            "the export has ended; send its request again to continue",
        ));
    }
    // An expired lease is refused here: the pinned generation may be gone.
    x.state
        .store
        .renew_read_lease(
            &pin.tenant_id,
            &pin.collection_id,
            pin.lease_id,
            x.state.config.limits.export_ttl_ms,
            x.state.clock.now_ms(),
        )
        .await?;
    let reader = Reader::new(x, &pin)?;
    let mut budget = ResponseBudget::page(pin.manifest.manifest.limits.max_response_bytes);
    let mut items = Vec::new();
    let mut cursor = Some(request.cursor);
    'fill: while let Some(at) = cursor.clone() {
        cursor = None;
        for (item, next) in reader.next(at).await? {
            if let Err(e) = budget.charge(&item) {
                if items.is_empty() {
                    return Err(e);
                }
                cursor = Some(position(&items)?);
                break 'fill;
            }
            items.push(item);
            cursor = next;
        }
    }
    Ok(CommandOutput::ExportPage(ExportPageResponse {
        export_id,
        items,
        next: cursor,
    }))
}

/// The cursor after the last of `items`.
fn position(items: &[ExportItem]) -> Result<ExportCursor, SecError> {
    match items.last() {
        Some(ExportItem::Record(r)) => Ok(ExportCursor::Records {
            after: Some(r.logical_id.clone()),
        }),
        Some(ExportItem::Bucket(b)) => Ok(ExportCursor::Buckets {
            index: b.index.clone(),
            after: Some(b.bucket.bucket_id),
        }),
        None => Err(SecError::internal()),
    }
}

/// End a paged export at the client's request (a repeated finish is answered again).
pub(super) async fn finish(
    x: &mut Exec<'_>,
    export_id: ExportId,
    request: FinishExportRequest,
) -> Result<CommandOutput, SecError> {
    let pin = authorized(x, request.collection_id, export_id).await?;
    same_tenant(x, &request.tenant_id)?;
    let status = match request.outcome {
        ExportOutcome::Completed => ExportStatus::Completed,
        ExportOutcome::Aborted => ExportStatus::Aborted,
    };
    let pin = x
        .state
        .store
        .finish_export(
            &pin.tenant_id,
            &pin.collection_id,
            &export_id,
            status,
            x.state.clock.now_ms(),
        )
        .await?;
    Ok(CommandOutput::ExportStatus(status_view(&pin)))
}

fn status_view(pin: &ExportPin) -> ExportStatusView {
    ExportStatusView {
        export_id: pin.export_id,
        collection_id: pin.collection_id,
        status: match pin.status {
            ExportStatus::Producing => ExportState::Producing,
            ExportStatus::Completed => ExportState::Completed,
            ExportStatus::Aborted => ExportState::Aborted,
        },
        data_generation: pin.data_generation,
        access_revision: pin.access_revision,
        created_at_unix_ms: pin.created_at_ms,
    }
}

pub(super) async fn get_export(
    x: &mut Exec<'_>,
    collection_id: CollectionId,
    export_id: ExportId,
) -> Result<CommandOutput, SecError> {
    let pin = authorized(x, collection_id, export_id).await?;
    Ok(CommandOutput::ExportStatus(status_view(&pin)))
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
        manifest_digest: None,
        expires_at_ms: expires,
        nonce: None,
        mutations,
        now_ms: x.state.clock.now_ms(),
    };
    x.state.store.write_records(op, &*x.state.authority).await?;
    Ok(())
}
