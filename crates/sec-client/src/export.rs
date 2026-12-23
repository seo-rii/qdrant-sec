//! Exports in pages (`CreateExportRequest::paged`): the signed manifest first, then the items
//! in export order, each page within the collection's `max_response_bytes`.
//!
//! The service pins the exported generation until the export is finished, so writes in between
//! do not change it. The pin is a lease that every page renews; when it expired (a long pause),
//! [`PagedExport`] sends the same export request again, which pins the same generation as long
//! as the service still keeps it, and goes on from its cursor.
//!
//! Items are checked as they arrive like those of [`SecClient::create_export`] (owner
//! signatures of client_ckks_storage records, freshness anchors, order), but whether the
//! export is **complete and exactly what the service signed** is only known at the end:
//! [`PagedExport::finish`] compares the item count and the content digest with the signed
//! manifest. Do not act on a partial export.
//!
//! With a [`crate::RecordFreshness`] anchor the items are compared with the versions the anchor
//! knew when the export was requested, so writes made while it is read are no rollback. An
//! export that another [`PagedExport`] started and this one continues (same request id) is
//! older than that when records were written in between, and is refused; request a new one.

use sec_protocol::ids::{CollectionId, ExportId, RequestId};
use sec_protocol::wire::{
    CollectionView, CreateExportRequest, ExportCursor, ExportItem, ExportOutcome,
    ExportPageRequest, ExportResponse, FinishExportRequest, SignedExportManifest,
    export_content_digest, export_item_digest,
};
use sec_protocol::{Digest32, ErrorCode};

use crate::client::SecClient;
use crate::error::{Result, integrity};
use crate::freshness::RecordFloor;
use crate::routes::StartedExport;
use crate::views::ExportStatusView;

/// A paged export being read ([`SecClient::paged_export`]). Dropping it without
/// [`Self::finish`] or [`Self::abort`] leaves the pin (for private collections: the freeze) to
/// expire on the service.
#[derive(Debug)]
pub struct PagedExport {
    client: SecClient,
    request: CreateExportRequest,
    view: CollectionView,
    floor: Option<RecordFloor>,
    manifest: SignedExportManifest,
    next: Option<ExportCursor>,
    digests: Vec<Digest32>,
    last: Option<Position>,
}

/// Position of an item in export order: records by logical id, buckets by index name and
/// bucket id.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Position {
    Record(sec_protocol::ids::LogicalId),
    Bucket(String, u64),
}

impl Position {
    fn of(item: &ExportItem) -> Position {
        match item {
            ExportItem::Record(r) => Position::Record(r.logical_id.clone()),
            ExportItem::Bucket(b) => Position::Bucket(b.index.to_string(), b.bucket.bucket_id),
        }
    }
}

impl PagedExport {
    pub(crate) fn new(
        client: SecClient,
        request: CreateExportRequest,
        created: StartedExport,
    ) -> PagedExport {
        PagedExport {
            client,
            request,
            view: created.view,
            floor: created.floor,
            manifest: created.response.manifest,
            next: created.response.next,
            digests: Vec::new(),
            last: None,
        }
    }

    /// The signed export manifest (signature and identity verified).
    pub fn manifest(&self) -> &SignedExportManifest {
        &self.manifest
    }

    pub fn export_id(&self) -> ExportId {
        self.manifest.manifest.export_id
    }

    /// Items read so far.
    pub fn items_read(&self) -> u64 {
        self.digests.len() as u64
    }

    fn collection(&self) -> CollectionId {
        self.manifest.manifest.collection_id
    }

    /// The next page, or `None` after the last one.
    pub async fn next_page(&mut self) -> Result<Option<Vec<ExportItem>>> {
        let Some(cursor) = self.next.clone() else {
            return Ok(None);
        };
        let request = ExportPageRequest {
            tenant_id: self.request.tenant_id.clone(),
            collection_id: self.collection(),
            cursor,
        };
        let id = self.export_id();
        let page = match self.client.get_export_page(&id, &request).await {
            Err(e) if e.code == ErrorCode::LeaseFenced => {
                self.pin_again().await?;
                self.client.get_export_page(&id, &request).await?
            }
            r => r?,
        };
        if page.items.is_empty() && page.next.is_some() {
            return Err(integrity("the service returned an empty export page"));
        }
        let mut last = None;
        for item in &page.items {
            let at = Position::of(item);
            if last
                .as_ref()
                .or(self.last.as_ref())
                .is_some_and(|l| *l >= at)
            {
                return Err(integrity("export items are out of order"));
            }
            last = Some(at);
        }
        if self.items_read() + page.items.len() as u64 > self.manifest.manifest.item_count {
            return Err(integrity("export item count does not match its manifest"));
        }
        self.client
            .check_export_items(&self.view, self.floor.as_ref(), &page.items)
            .await?;
        // Only a page that passed counts as read: after a failure the same page is next.
        self.digests
            .extend(page.items.iter().map(export_item_digest));
        self.last = last.or(self.last.take());
        self.next = page.next;
        Ok(Some(page.items))
    }

    /// The lease expired: the same request pins the same export again.
    async fn pin_again(&self) -> Result<()> {
        let again = self
            .client
            .start_export(&self.collection(), &self.request)
            .await?
            .response;
        if again.manifest != self.manifest {
            return Err(integrity("the export changed while it was read"));
        }
        Ok(())
    }

    /// Check that every item was read and that they are what the service signed.
    pub fn verify(&self) -> Result<()> {
        let m = &self.manifest.manifest;
        if self.next.is_some() || self.items_read() != m.item_count {
            return Err(integrity("the export was not read to its end"));
        }
        if export_content_digest(&self.digests) != m.content_digest {
            return Err(integrity(
                "export items do not match the signed content digest",
            ));
        }
        Ok(())
    }

    /// [`Self::verify`], then release the export on the service (an export that fails the
    /// check is ended as aborted). An error after a successful [`Self::verify`] concerns only
    /// the release: the items are good, and the pin expires by itself.
    pub async fn finish(self) -> Result<SignedExportManifest> {
        if let Err(e) = self.verify() {
            let _ = self.end(ExportOutcome::Aborted).await;
            return Err(e);
        }
        self.end(ExportOutcome::Completed).await?;
        Ok(self.manifest)
    }

    /// Give the export up and release it on the service.
    pub async fn abort(self) -> Result<()> {
        self.end(ExportOutcome::Aborted).await?;
        Ok(())
    }

    async fn end(&self, outcome: ExportOutcome) -> Result<ExportStatusView> {
        self.client
            .finish_export(
                &self.export_id(),
                &FinishExportRequest {
                    tenant_id: self.request.tenant_id.clone(),
                    collection_id: self.collection(),
                    outcome,
                },
            )
            .await
    }
}

impl SecClient {
    /// Start an export in pages of the latest generation (or of the retained generation
    /// `revision`). Sending the same `request_id` again continues the same export.
    pub async fn paged_export(
        &self,
        id: &CollectionId,
        request_id: RequestId,
        revision: Option<u64>,
    ) -> Result<PagedExport> {
        let view = self.collection(id).await?;
        let request = CreateExportRequest {
            tenant_id: view.manifest.manifest.tenant_id.clone(),
            request_id,
            revision,
            paged: true,
        };
        let created = self.start_export(id, &request).await?;
        let r = &created.response;
        if !r.items.is_empty() || r.next.is_none() != (r.manifest.manifest.item_count == 0) {
            return Err(integrity("malformed paged export"));
        }
        Ok(PagedExport::new(self.clone(), request, created))
    }

    /// A whole export read in pages: like [`Self::create_export`], without its limit of one
    /// response. Every item is held in memory; use [`Self::paged_export`] for exports that
    /// should not be.
    pub async fn export_all(
        &self,
        id: &CollectionId,
        request_id: RequestId,
        revision: Option<u64>,
    ) -> Result<ExportResponse> {
        let mut export = self.paged_export(id, request_id, revision).await?;
        let mut items = Vec::new();
        loop {
            match export.next_page().await {
                Ok(Some(page)) => items.extend(page),
                Ok(None) => break,
                Err(e) => {
                    // Release a pin that is of no use; keep it when the export can continue.
                    if !crate::client::retryable(&e) {
                        let _ = export.abort().await;
                    }
                    return Err(e);
                }
            }
        }
        Ok(ExportResponse {
            manifest: export.finish().await?,
            items,
            next: None,
        })
    }
}
