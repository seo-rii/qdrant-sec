//! Typed methods for every `/sec/v1` REST route.
//!
//! Signed objects in responses (manifests, heads, receipts, export manifests, session grants)
//! are verified against the pinned authority before they are returned. Receipts of writes are
//! additionally checked against the request that was sent (request id, request digest,
//! tenant, collection, operation).

use sec_protocol::ids::{CollectionId, ExportId, RequestId, SessionId};
use sec_protocol::profile::{Consistency, Operation, Profile};
use sec_protocol::request::{OperationView, SignedReceipt, request_digest};
use sec_protocol::wire::{
    AbandonSessionRequest, AbandonSessionResponse, AbortSessionRequest, AckRequest, CollectionView,
    CreateCollectionRequest, CreateExportRequest, DeleteRecordsRequest, ExportItem,
    ExportPageRequest, ExportPageResponse, ExportResponse, FinishExportRequest, GetRecordsRequest,
    GetRecordsResponse, ImportRequest, OpenSessionRequest, PrivateCommitRequest, ReadWindowRequest,
    ReadWindowResponse, SearchBatchRequest, SearchBatchResponse, SearchRequest, SearchResponse,
    SignedExportManifest, SignedSessionGrant, StageBucketsRequest, StageBucketsResponse,
    WriteRecordsRequest, WriteResponse,
};
use sec_protocol::{Digest32, ErrorCode};
use serde::Deserialize;

use crate::client::{Method, PreparedRequest, SecClient, decode};
use crate::error::{Result, err, integrity, invalid};
use crate::freshness::RecordFloor;
use crate::head_freshness::{HeadFloor, follows};
use crate::meta::RequestMetaBuilder;
use crate::verify::{ExpectedReceipt, Verifier};
use crate::views::{
    CapabilitiesView, CkksPublicView, DeletedView, ExportStatusView, ImportView, RotateKeyView,
};

use sec_protocol::routes as r;

/// A collection route (`{collection_id}` filled).
fn coll(template: &str, id: &CollectionId) -> String {
    r::path(template, &[("collection_id", &id.to_string())])
}

/// A private session route (`{collection_id}` and `{session_id}` filled).
fn session(template: &str, c: &CollectionId, s: &SessionId) -> String {
    r::path(
        template,
        &[
            ("collection_id", &c.to_string()),
            ("session_id", &s.to_string()),
        ],
    )
}

/// An operation route (`{request_id}` filled).
fn op_path(template: &str, request_id: &RequestId) -> String {
    r::path(template, &[("request_id", request_id.as_str())])
}

/// An export route (`{export_id}` filled).
fn export_path(template: &str, id: &ExportId) -> String {
    r::path(template, &[("export_id", &id.to_string())])
}

/// The service answers a commit with `{"receipt": ...}`; a bare receipt is accepted too.
#[derive(Deserialize)]
#[serde(untagged)]
enum ReceiptBody {
    Wrapped(WriteResponse),
    Bare(SignedReceipt),
}

impl ReceiptBody {
    fn into_receipt(self) -> SignedReceipt {
        match self {
            ReceiptBody::Wrapped(w) => w.receipt,
            ReceiptBody::Bare(r) => r,
        }
    }
}

/// A created export: the collection view it was checked against, the answer, and the record
/// marks from before the request ([`crate::RecordFreshness::floor`]; `None` without an anchor
/// or for an explicit revision).
pub(crate) struct StartedExport {
    pub(crate) view: CollectionView,
    pub(crate) response: ExportResponse,
    pub(crate) floor: Option<RecordFloor>,
}

/// An authoritative search of the latest revision must not answer from an older generation
/// than this client saw. (A projection may lag; its answers say so.)
fn check_search_revision(
    floor: &HeadFloor,
    req: &SearchRequest,
    resp: &SearchResponse,
) -> Result<()> {
    if req.revision.is_none() && resp.consistency == Consistency::Authoritative {
        floor.check_generation(resp.applied_revision)?;
    }
    Ok(())
}

impl SecClient {
    // -----------------------------------------------------------------------------------------
    // Authority and capabilities
    // -----------------------------------------------------------------------------------------

    /// `GET /capabilities`, with the served authority key checked against the pin. The first
    /// successful call fixes the [`Verifier`] for the lifetime of this client.
    pub async fn capabilities(&self) -> Result<CapabilitiesView> {
        let p = PreparedRequest::new(Method::Get, r::CAPABILITIES.to_owned(), None, vec![]);
        let caps: CapabilitiesView = self.send_json(&p).await?;
        match self.cached_verifier() {
            Some(v) => {
                if !crate::verify::same_key(v.authority(), &caps.authority_key) {
                    return Err(err(
                        ErrorCode::SignatureInvalid,
                        "service authority key changed",
                    ));
                }
            }
            None => self.set_verifier(Verifier::accept(self.trust(), &caps.authority_key)?),
        }
        Ok(caps)
    }

    /// The verifier of the accepted authority key (fetches `/capabilities` once).
    pub async fn verifier(&self) -> Result<Verifier> {
        if let Some(v) = self.cached_verifier() {
            return Ok(v);
        }
        self.capabilities().await?;
        self.cached_verifier()
            .ok_or_else(|| err(ErrorCode::Internal, "authority not accepted"))
    }

    /// `GET /ckks/{context_digest}/public`: public CKKS material of a configured context.
    /// Callers check it against the manifest's context digest before use (see
    /// [`crate::LocalCkksEncryptor::from_public_material`]).
    pub async fn ckks_public(&self, context_digest: &Digest32) -> Result<CkksPublicView> {
        let p = PreparedRequest::new(
            Method::Get,
            r::path(
                r::CKKS_PUBLIC,
                &[("context_digest", &context_digest.to_b64())],
            ),
            None,
            vec![],
        );
        let v: CkksPublicView = self.send_json(&p).await?;
        if &v.context_digest != context_digest {
            return Err(integrity("public CKKS material names another context"));
        }
        Ok(v)
    }

    // -----------------------------------------------------------------------------------------
    // Collections
    // -----------------------------------------------------------------------------------------

    /// `POST /collections`. Idempotent for an identical manifest. The returned view is
    /// verified and must carry exactly the requested manifest.
    pub async fn create_collection(&self, req: &CreateCollectionRequest) -> Result<CollectionView> {
        let p = PreparedRequest::json(
            Method::Post,
            r::COLLECTIONS.to_owned(),
            Some(req.request_id.clone()),
            req,
        )?;
        let floor = self.head_floor(&req.manifest.collection_id)?;
        let v: CollectionView = self.send_json(&p).await?;
        self.verifier().await?.verify_collection_view(&v)?;
        if v.manifest.manifest != req.manifest {
            return Err(integrity("service stored a different manifest"));
        }
        if let Some(sig) = &req.owner_signature
            && &v.manifest.signature != sig
        {
            return Err(integrity("service stored a different manifest signature"));
        }
        self.check_head(&floor, &v)?;
        self.cache_view(&v);
        Ok(v)
    }

    /// The mark of the collection before a request ([`crate::HeadFreshness`]).
    fn head_floor(&self, id: &CollectionId) -> Result<HeadFloor> {
        match self.head_freshness() {
            Some(a) => a.floor(id),
            None => Ok(HeadFloor::default()),
        }
    }

    fn check_head(&self, floor: &HeadFloor, v: &CollectionView) -> Result<()> {
        match self.head_freshness() {
            Some(a) => a.check_view(floor, v),
            None => Ok(()),
        }
    }

    /// Record a verified receipt in the collection freshness anchor. One that is not above the
    /// mark is an earlier receipt (a retry) or shows lost commits: the current head decides.
    async fn observe_receipt(&self, r: &SignedReceipt) -> Result<()> {
        if let Some(a) = self.head_freshness()
            && !a.observe_receipt(&r.receipt)?
        {
            self.get_collection(&r.receipt.collection_id).await?;
        }
        Ok(())
    }

    /// `GET /collections/{id}/manifest`, verified; refreshes the cached view. The manifest may
    /// differ from the cached one only by a managed key rotation. With a
    /// [`crate::HeadFreshness`] anchor the head must not be older than what this client saw.
    pub async fn get_collection(&self, id: &CollectionId) -> Result<CollectionView> {
        let p = PreparedRequest::new(Method::Get, coll(r::MANIFEST, id), None, vec![]);
        let floor = self.head_floor(id)?;
        let cached = self.cached_view(id);
        let v: CollectionView = self.send_json(&p).await?;
        self.verifier().await?.verify_collection_view(&v)?;
        if &v.manifest.manifest.collection_id != id {
            return Err(integrity("service returned another collection"));
        }
        if let Some(old) = cached {
            if !follows(&old.manifest.manifest, &v.manifest.manifest) {
                return Err(integrity("collection manifest changed"));
            }
            if v.head.head.access_revision < old.head.head.access_revision {
                return Err(integrity("collection head went backwards"));
            }
        }
        self.check_head(&floor, &v)?;
        self.cache_view(&v);
        Ok(v)
    }

    /// The cached verified view, fetched on first use.
    pub async fn collection(&self, id: &CollectionId) -> Result<CollectionView> {
        match self.cached_view(id) {
            Some(v) => Ok(v),
            None => self.get_collection(id).await,
        }
    }

    /// A [`RequestMetaBuilder`] for `id` from the cached verified manifest.
    pub async fn meta(&self, id: &CollectionId) -> Result<RequestMetaBuilder> {
        let v = self.collection(id).await?;
        Ok(RequestMetaBuilder::for_collection(&v, self.request_ttl()))
    }

    /// `DELETE /collections/{id}?request_id=`.
    pub async fn delete_collection(
        &self,
        id: &CollectionId,
        request_id: &RequestId,
    ) -> Result<DeletedView> {
        let p = PreparedRequest::new(
            Method::Delete,
            format!("{}?request_id={}", coll(r::COLLECTION, id), request_id),
            Some(request_id.clone()),
            vec![],
        );
        let v = self.send_json(&p).await?;
        self.forget_view(id);
        if let Some(a) = self.head_freshness() {
            a.observe_deleted(id)?;
        }
        Ok(v)
    }

    // -----------------------------------------------------------------------------------------
    // Records
    // -----------------------------------------------------------------------------------------

    /// Serialize a write once (see [`Self::send_write`]).
    pub fn prepare_write(&self, req: &WriteRecordsRequest) -> Result<PreparedRequest> {
        PreparedRequest::json(
            Method::Post,
            coll(r::RECORDS_WRITE, &req.meta.collection_id),
            Some(req.meta.request_id.clone()),
            req,
        )
    }

    /// `POST /collections/{id}/records:write`. Retries resend the identical bytes; the
    /// receipt is verified against the pinned authority and this request.
    pub async fn write_records(&self, req: &WriteRecordsRequest) -> Result<SignedReceipt> {
        let p = self.prepare_write(req)?;
        self.send_write(&p, req).await
    }

    /// Send (or resend) a prepared write and verify its receipt.
    pub async fn send_write(
        &self,
        p: &PreparedRequest,
        req: &WriteRecordsRequest,
    ) -> Result<SignedReceipt> {
        let body: WriteResponse = self.send_json(p).await?;
        let digest = request_digest(Operation::WriteRecords, &req.meta, &req.body_digest()?);
        self.check_write_receipt(&body.receipt, &req.meta, &digest, Operation::WriteRecords)
            .await?;
        self.observe_receipt(&body.receipt).await?;
        if let Some(anchor) = self.record_freshness()
            && req.records.iter().any(|r| r.owner_version.is_some())
        {
            let view = self.collection(&req.meta.collection_id).await?;
            if view.manifest.manifest.profile == Profile::ClientCkksStorage {
                let written: Vec<_> = req
                    .records
                    .iter()
                    .filter_map(|r| r.owner_version.map(|v| (r.logical_id.clone(), v)))
                    .collect();
                anchor.observe_written(&view.manifest.manifest, &written)?;
            }
        }
        self.forget_view(&req.meta.collection_id);
        Ok(body.receipt)
    }

    pub fn prepare_delete(&self, req: &DeleteRecordsRequest) -> Result<PreparedRequest> {
        PreparedRequest::json(
            Method::Post,
            coll(r::RECORDS_DELETE, &req.meta.collection_id),
            Some(req.meta.request_id.clone()),
            req,
        )
    }

    /// `POST /collections/{id}/records:delete`.
    pub async fn delete_records(&self, req: &DeleteRecordsRequest) -> Result<SignedReceipt> {
        let p = self.prepare_delete(req)?;
        let body: WriteResponse = self.send_json(&p).await?;
        let digest = request_digest(Operation::DeleteRecords, &req.meta, &req.body_digest());
        self.check_write_receipt(&body.receipt, &req.meta, &digest, Operation::DeleteRecords)
            .await?;
        self.observe_receipt(&body.receipt).await?;
        if let Some(anchor) = self.record_freshness() {
            let view = self.collection(&req.meta.collection_id).await?;
            if view.manifest.manifest.profile == Profile::ClientCkksStorage {
                anchor.observe_deleted(&view.manifest.manifest, &req.ids)?;
            }
        }
        self.forget_view(&req.meta.collection_id);
        Ok(body.receipt)
    }

    async fn check_write_receipt(
        &self,
        r: &SignedReceipt,
        meta: &sec_protocol::request::RequestMeta,
        digest: &Digest32,
        operation: Operation,
    ) -> Result<()> {
        self.verifier().await?.verify_receipt_for(
            r,
            &ExpectedReceipt {
                tenant: &meta.tenant_id,
                collection: &meta.collection_id,
                request_id: &meta.request_id,
                request_digest: digest,
                operation,
            },
        )
    }

    /// `POST /collections/{id}/records:get`.
    ///
    /// Every returned id was requested and appears once. For client_ckks_storage every record
    /// is verified against the collection's verified manifest
    /// ([`crate::records::verify_record_view`]: owner signature over the ciphertext digest,
    /// payload envelope, public fields and owner version); with pinned owner keys
    /// ([`crate::SecClientBuilder::owner_key`]) that manifest must be signed by one of them
    /// (`SIGNATURE_INVALID`). With a [`crate::freshness::RecordFreshness`] anchor the manifest
    /// must be the pinned one, and without an explicit `revision` the records are checked for
    /// rollback and resurrection. For a collection served with another profile, the anchor's
    /// pin for its collection id (if any) still applies and records may not carry owner
    /// versions or client payloads. With a [`crate::HeadFreshness`] anchor the latest revision
    /// must not be older than what this client saw. Failures are `INTEGRITY_VIOLATION`.
    pub async fn get_records(
        &self,
        id: &CollectionId,
        req: &GetRecordsRequest,
    ) -> Result<GetRecordsResponse> {
        let p = PreparedRequest::json(Method::Post, coll(r::RECORDS_GET, id), None, req)?;
        let floor = self.head_floor(id)?;
        let resp: GetRecordsResponse = self.send_json(&p).await?;
        if req.revision.is_none() {
            floor.check_generation(resp.data_generation)?;
        }
        let requested: std::collections::BTreeSet<_> = req.ids.iter().collect();
        let mut seen = std::collections::BTreeSet::new();
        for lid in resp
            .records
            .iter()
            .map(|r| &r.logical_id)
            .chain(resp.missing.iter())
        {
            if !requested.contains(lid) || !seen.insert(lid) {
                return Err(integrity(
                    "records response does not match the requested ids",
                ));
            }
        }
        let view = self.collection(id).await?;
        let m = &view.manifest.manifest;
        if m.profile == Profile::ClientCkksStorage {
            self.check_owner_manifest(&view.manifest).await?;
            for r in &resp.records {
                crate::records::verify_record_view(m, r)?;
            }
            if let Some(anchor) = self.record_freshness() {
                match req.revision {
                    None => anchor.check_read(m, &resp.records)?,
                    // A past revision is not checked for freshness, but its records are
                    // verified against the same manifest, so its pin applies.
                    Some(_) => anchor.check_manifest(m)?,
                }
            }
        } else {
            self.check_not_owner_keyed(m, resp.records.iter())?;
        }
        Ok(resp)
    }

    /// A collection served with a profile other than client_ckks_storage: the profile comes
    /// from the served manifest, which an operator holding the service authority key can
    /// replace, so a collection id the freshness anchor pinned as client_ckks_storage must keep
    /// its pinned manifest, and records may not carry client_ckks_storage fields (owner
    /// version, client payload). `INTEGRITY_VIOLATION` otherwise.
    fn check_not_owner_keyed<'r>(
        &self,
        m: &sec_protocol::manifest::SecurityManifest,
        mut records: impl Iterator<Item = &'r sec_protocol::wire::RecordView>,
    ) -> Result<()> {
        if let Some(anchor) = self.record_freshness() {
            anchor.check_known_manifest(m)?;
        }
        if records.any(|r| r.owner_version.is_some() || r.client_payload.is_some()) {
            return Err(integrity(
                "records carry client_ckks_storage fields under another profile",
            ));
        }
        Ok(())
    }

    /// client_ckks_storage: with pinned owner keys ([`crate::SecClientBuilder::owner_key`]),
    /// the served manifest, which names the owner keys records are verified against, must be
    /// signed by one of them. `SIGNATURE_INVALID` otherwise. No-op without pins.
    pub(crate) async fn check_owner_manifest(
        &self,
        signed: &sec_protocol::manifest::SignedManifest,
    ) -> Result<()> {
        let pins = self.owner_pins();
        if pins.is_empty() {
            return Ok(());
        }
        let verifier = self.verifier().await?;
        let mut last = None;
        for pin in pins {
            match verifier.verify_owner_manifest(signed, pin) {
                Ok(()) => return Ok(()),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| integrity("no owner key is pinned")))
    }

    /// `POST /collections/{id}/search` (managed projection or trusted CKKS full scan).
    pub async fn search(&self, id: &CollectionId, req: &SearchRequest) -> Result<SearchResponse> {
        let p = PreparedRequest::json(
            Method::Post,
            coll(r::SEARCH, id),
            Some(req.request_id.clone()),
            req,
        )?;
        let floor = self.head_floor(id)?;
        let resp: SearchResponse = self.send_json(&p).await?;
        check_search_revision(&floor, req, &resp)?;
        Ok(resp)
    }

    /// `POST /collections/{id}/search:batch` (trusted_ckks): up to
    /// [`sec_protocol::wire::MAX_SEARCH_BATCH`] searches of one revision answered by one scan,
    /// in the order of the request. One refused search refuses all of them.
    pub async fn search_batch(
        &self,
        id: &CollectionId,
        req: &SearchBatchRequest,
    ) -> Result<SearchBatchResponse> {
        let p = PreparedRequest::json(Method::Post, coll(r::SEARCH_BATCH, id), None, req)?;
        let floor = self.head_floor(id)?;
        let resp: SearchBatchResponse = self.send_json(&p).await?;
        if resp.results.len() != req.searches.len() {
            return Err(integrity("batch response does not match its searches"));
        }
        for (one, result) in req.searches.iter().zip(&resp.results) {
            check_search_revision(&floor, one, result)?;
        }
        Ok(resp)
    }

    /// `POST /collections/{id}/keys:rotate`: a managed data-key change, not a wrapping-key rewrap.
    /// The service signs a new manifest at its newest configured key epoch, then re-seals the
    /// protected fields still under an older epoch.
    pub async fn rotate_key(
        &self,
        id: &CollectionId,
        request_id: &RequestId,
    ) -> Result<RotateKeyView> {
        let body = serde_json::json!({ "request_id": request_id });
        let p = PreparedRequest::json(
            Method::Post,
            coll(r::KEYS_ROTATE, id),
            Some(request_id.clone()),
            &body,
        )?;
        let v = self.send_json(&p).await?;
        self.forget_view(id);
        Ok(v)
    }

    // -----------------------------------------------------------------------------------------
    // Operations
    // -----------------------------------------------------------------------------------------

    /// `GET /operations/{request_id}[?collection_id=]`. A receipt in the view is verified.
    pub async fn get_operation(
        &self,
        request_id: &RequestId,
        collection: Option<&CollectionId>,
    ) -> Result<OperationView> {
        let path = match collection {
            Some(c) => format!("{}?collection_id={c}", op_path(r::OPERATION, request_id)),
            None => op_path(r::OPERATION, request_id),
        };
        let p = PreparedRequest::new(Method::Get, path, None, vec![]);
        let v: OperationView = self.send_json(&p).await?;
        if &v.request_id != request_id {
            return Err(integrity("operation view names another request"));
        }
        if let Some(r) = &v.receipt {
            self.verifier().await?.verify_receipt(r)?;
            if &r.receipt.request_id != request_id || r.receipt.request_digest != v.request_digest {
                return Err(integrity("operation receipt does not match the operation"));
            }
        }
        Ok(v)
    }

    /// `POST /operations/{request_id}/ack`.
    pub async fn ack_operation(
        &self,
        request_id: &RequestId,
        req: &AckRequest,
    ) -> Result<serde_json::Value> {
        let p = PreparedRequest::json(
            Method::Post,
            op_path(r::OPERATION_ACK, request_id),
            Some(request_id.clone()),
            req,
        )?;
        let body = self.send(&p).await?;
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(serde_json::Value::Null);
        }
        decode(&body)
    }

    // -----------------------------------------------------------------------------------------
    // Export / import
    // -----------------------------------------------------------------------------------------

    /// `POST /collections/{id}/exports` for a whole export in one response. The export manifest
    /// signature, identity, item count and content digest (over every item) are verified. An
    /// export above the collection's `max_response_bytes` is `LIMIT_EXCEEDED`: read it in pages
    /// ([`Self::export_all`], [`Self::paged_export`]).
    pub async fn create_export(
        &self,
        id: &CollectionId,
        req: &CreateExportRequest,
    ) -> Result<ExportResponse> {
        if req.paged {
            return Err(invalid("use paged_export for an export in pages"));
        }
        let e = self.start_export(id, req).await?;
        crate::verify::verify_export_content(&e.response)?;
        self.check_export_items(&e.view, e.floor.as_ref(), &e.response.items)
            .await?;
        Ok(e.response)
    }

    /// Send an export request; the signature and identity of the returned manifest are
    /// verified. With a [`crate::HeadFreshness`] anchor the current head is checked first: the
    /// export itself may legitimately be an older one (a retry).
    pub(crate) async fn start_export(
        &self,
        id: &CollectionId,
        req: &CreateExportRequest,
    ) -> Result<StartedExport> {
        let view = if self.head_freshness().is_some() {
            self.get_collection(id).await?
        } else {
            self.collection(id).await?
        };
        let floor = match self.record_freshness() {
            Some(a) if req.revision.is_none() => Some(a.floor(&view.manifest.manifest)?),
            _ => None,
        };
        let p = PreparedRequest::json(
            Method::Post,
            coll(r::EXPORTS, id),
            Some(req.request_id.clone()),
            req,
        )?;
        let response: ExportResponse = self.send_json(&p).await?;
        self.check_export_manifest(&view, req, &response.manifest)
            .await?;
        Ok(StartedExport {
            view,
            response,
            floor,
        })
    }

    async fn check_export_manifest(
        &self,
        view: &CollectionView,
        req: &CreateExportRequest,
        signed: &SignedExportManifest,
    ) -> Result<()> {
        self.verifier().await?.verify_export_manifest(signed)?;
        let (m, cm) = (&signed.manifest, &view.manifest.manifest);
        if m.collection_id != cm.collection_id
            || m.incarnation_id != cm.incarnation_id
            || m.tenant_id != req.tenant_id
        {
            return Err(integrity("export manifest names another collection"));
        }
        if req.revision.is_some_and(|r| r != m.data_generation) {
            return Err(integrity("export manifest names another revision"));
        }
        if cm.profile == Profile::ClientCkksStorage && m.manifest_digest != cm.manifest_digest() {
            return Err(integrity("export manifest names another manifest"));
        }
        Ok(())
    }

    /// Checks of exported items besides the signed content digest: like the records of
    /// [`Self::get_records`]. `items` hold every logical id at most once. `floor`: the record
    /// marks from before the export was requested (`None` for an explicit past revision).
    pub(crate) async fn check_export_items(
        &self,
        view: &CollectionView,
        floor: Option<&RecordFloor>,
        items: &[ExportItem],
    ) -> Result<()> {
        let cm = &view.manifest.manifest;
        let records = items.iter().filter_map(|item| match item {
            ExportItem::Record(r) => Some(r),
            ExportItem::Bucket(_) => None,
        });
        if cm.profile != Profile::ClientCkksStorage {
            return self.check_not_owner_keyed(cm, records);
        }
        self.check_owner_manifest(&view.manifest).await?;
        let mut checked = Vec::new();
        for r in records {
            crate::records::verify_record_view(cm, r)?;
            checked.push(r.clone());
        }
        if let Some(anchor) = self.record_freshness() {
            match floor {
                Some(floor) => anchor.check_read_since(floor, cm, &checked)?,
                None => anchor.check_manifest(cm)?,
            }
        }
        Ok(())
    }

    /// `POST /exports/{export_id}/page`: one page of a paged export, unverified
    /// ([`crate::PagedExport`] verifies).
    pub async fn get_export_page(
        &self,
        export_id: &ExportId,
        req: &ExportPageRequest,
    ) -> Result<ExportPageResponse> {
        let p = PreparedRequest::json(
            Method::Post,
            export_path(r::EXPORT_PAGE, export_id),
            None,
            req,
        )?;
        let page: ExportPageResponse = self.send_json(&p).await?;
        if &page.export_id != export_id {
            return Err(integrity("service returned a page of another export"));
        }
        Ok(page)
    }

    /// `POST /exports/{export_id}/finish`: end a paged export.
    pub async fn finish_export(
        &self,
        export_id: &ExportId,
        req: &FinishExportRequest,
    ) -> Result<ExportStatusView> {
        let p = PreparedRequest::json(
            Method::Post,
            export_path(r::EXPORT_FINISH, export_id),
            None,
            req,
        )?;
        self.send_json(&p).await
    }

    /// `GET /exports/{export_id}?collection_id=`.
    pub async fn get_export(
        &self,
        id: &CollectionId,
        export_id: &ExportId,
    ) -> Result<ExportStatusView> {
        let p = PreparedRequest::new(
            Method::Get,
            format!("{}?collection_id={id}", export_path(r::EXPORT, export_id)),
            None,
            vec![],
        );
        self.send_json(&p).await
    }

    /// `POST /imports` (new incarnation). The new collection view is verified.
    pub async fn import(&self, req: &ImportRequest) -> Result<ImportView> {
        let p = PreparedRequest::json(
            Method::Post,
            r::IMPORTS.to_owned(),
            Some(req.request_id.clone()),
            req,
        )?;
        let v: ImportView = self.send_json(&p).await?;
        self.verifier()
            .await?
            .verify_collection_view(&v.collection)?;
        if v.collection.manifest.manifest != req.manifest {
            return Err(integrity("service imported a different manifest"));
        }
        self.check_head(&HeadFloor::default(), &v.collection)?;
        self.cache_view(&v.collection);
        Ok(v)
    }

    // -----------------------------------------------------------------------------------------
    // Private ORAM sessions (normally driven by `PrivateCollection`)
    // -----------------------------------------------------------------------------------------

    /// `POST /collections/{id}/private/sessions`. The grant signature is verified.
    pub async fn open_private_session(
        &self,
        id: &CollectionId,
        req: &OpenSessionRequest,
    ) -> Result<SignedSessionGrant> {
        let p = PreparedRequest::json(
            Method::Post,
            coll(r::PRIVATE_SESSIONS, id),
            Some(req.request_id.clone()),
            req,
        )?;
        let g: SignedSessionGrant = self.send_json(&p).await?;
        self.verifier().await?.verify_session_grant(&g)?;
        Ok(g)
    }

    /// `POST .../private/sessions/{sid}/read`.
    pub async fn read_private_window(
        &self,
        id: &CollectionId,
        req: &ReadWindowRequest,
    ) -> Result<ReadWindowResponse> {
        let p = PreparedRequest::json(
            Method::Post,
            session(r::PRIVATE_READ, id, &req.session_id),
            None,
            req,
        )?;
        self.send_json(&p).await
    }

    /// `POST .../private/sessions/{sid}/stage`.
    pub async fn stage_private_buckets(
        &self,
        id: &CollectionId,
        req: &StageBucketsRequest,
    ) -> Result<StageBucketsResponse> {
        let p = PreparedRequest::json(
            Method::Post,
            session(r::PRIVATE_STAGE, id, &req.session_id),
            None,
            req,
        )?;
        self.send_json(&p).await
    }

    /// Serialize a private commit once.
    pub fn prepare_private_commit(
        &self,
        id: &CollectionId,
        req: &PrivateCommitRequest,
    ) -> Result<PreparedRequest> {
        PreparedRequest::json(
            Method::Post,
            session(r::PRIVATE_COMMIT, id, &req.binding.session_id),
            Some(req.binding.request_id.clone()),
            req,
        )
    }

    /// `POST .../private/sessions/{sid}/commit`. The receipt signature is verified (the
    /// private-index engine checks its binding).
    pub async fn commit_private(
        &self,
        id: &CollectionId,
        req: &PrivateCommitRequest,
    ) -> Result<SignedReceipt> {
        let p = self.prepare_private_commit(id, req)?;
        let body: ReceiptBody = self.send_json(&p).await?;
        let r = body.into_receipt();
        self.verifier().await?.verify_receipt(&r)?;
        if let Some(a) = self.head_freshness()
            && &r.receipt.collection_id == id
        {
            // The private-index engine checks the receipt against its checkpoint.
            a.observe_receipt(&r.receipt)?;
        }
        Ok(r)
    }

    /// `POST .../private/sessions/{sid}/abort`.
    pub async fn abort_private_session(
        &self,
        id: &CollectionId,
        session_id: &SessionId,
        req: &AbortSessionRequest,
    ) -> Result<()> {
        let p = PreparedRequest::json(
            Method::Post,
            session(r::PRIVATE_ABORT, id, session_id),
            None,
            req,
        )?;
        self.send(&p).await?;
        Ok(())
    }

    /// `POST .../private/abandon`: owner-signed abandonment of every unresolved private
    /// operation at `baseline_revision` (RECOVERY.md; for a lost journal).
    pub async fn abandon_private_operations(
        &self,
        id: &CollectionId,
        req: &AbandonSessionRequest,
    ) -> Result<AbandonSessionResponse> {
        let p = PreparedRequest::json(
            Method::Post,
            coll(r::PRIVATE_ABANDON, id),
            Some(req.request_id.clone()),
            req,
        )?;
        self.send_json(&p).await
    }
}
