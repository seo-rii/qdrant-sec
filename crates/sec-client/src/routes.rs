//! Typed methods for every `/sec/v1` REST route.
//!
//! Signed objects in responses (manifests, heads, receipts, export manifests, session grants)
//! are verified against the pinned authority before they are returned. Receipts of writes are
//! additionally checked against the request that was sent (request id, request digest,
//! tenant, collection, operation).

use sec_protocol::ids::{CollectionId, ExportId, RequestId, SessionId};
use sec_protocol::profile::Operation;
use sec_protocol::request::{OperationView, SignedReceipt, request_digest};
use sec_protocol::wire::{
    AbandonSessionRequest, AbandonSessionResponse, AbortSessionRequest, AckRequest, CollectionView,
    CreateCollectionRequest, CreateExportRequest, DeleteRecordsRequest, ExportResponse,
    GetRecordsRequest, GetRecordsResponse, ImportRequest, OpenSessionRequest, PrivateCommitRequest,
    ReadWindowRequest, ReadWindowResponse, SearchRequest, SearchResponse, SignedSessionGrant,
    StageBucketsRequest, StageBucketsResponse, WriteRecordsRequest, WriteResponse,
};
use sec_protocol::{Digest32, ErrorCode};
use serde::Deserialize;

use crate::client::{Method, PreparedRequest, SecClient, decode};
use crate::error::{Result, err, integrity};
use crate::meta::RequestMetaBuilder;
use crate::verify::{ExpectedReceipt, Verifier};
use crate::views::{
    CapabilitiesView, CkksPublicView, DeletedView, ExportStatusView, ImportView, RotateKeyView,
};

const API: &str = "/sec/v1";

fn coll(id: &CollectionId) -> String {
    format!("{API}/collections/{id}")
}

fn session(c: &CollectionId, s: &SessionId) -> String {
    format!("{API}/collections/{c}/private/sessions/{s}")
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

impl SecClient {
    // -----------------------------------------------------------------------------------------
    // Authority and capabilities
    // -----------------------------------------------------------------------------------------

    /// `GET /capabilities`, with the served authority key checked against the pin. The first
    /// successful call fixes the [`Verifier`] for the lifetime of this client.
    pub async fn capabilities(&self) -> Result<CapabilitiesView> {
        let p = PreparedRequest::new(Method::Get, format!("{API}/capabilities"), None, vec![]);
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
            format!("{API}/ckks/{}/public", context_digest.to_b64()),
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
            format!("{API}/collections"),
            Some(req.request_id.clone()),
            req,
        )?;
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
        self.cache_view(&v);
        Ok(v)
    }

    /// `GET /collections/{id}/manifest`, verified; refreshes the cached view.
    pub async fn get_collection(&self, id: &CollectionId) -> Result<CollectionView> {
        let p = PreparedRequest::new(Method::Get, format!("{}/manifest", coll(id)), None, vec![]);
        let v: CollectionView = self.send_json(&p).await?;
        self.verifier().await?.verify_collection_view(&v)?;
        if &v.manifest.manifest.collection_id != id {
            return Err(integrity("service returned another collection"));
        }
        if let Some(old) = self.cached_view(id) {
            if old.manifest != v.manifest {
                return Err(integrity("collection manifest changed"));
            }
            if v.head.head.access_revision < old.head.head.access_revision {
                return Err(integrity("collection head went backwards"));
            }
        }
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
            format!("{}?request_id={}", coll(id), request_id),
            Some(request_id.clone()),
            vec![],
        );
        let v = self.send_json(&p).await?;
        self.forget_view(id);
        Ok(v)
    }

    // -----------------------------------------------------------------------------------------
    // Records
    // -----------------------------------------------------------------------------------------

    /// Serialize a write once (see [`Self::send_write`]).
    pub fn prepare_write(&self, req: &WriteRecordsRequest) -> Result<PreparedRequest> {
        PreparedRequest::json(
            Method::Post,
            format!("{}/records:write", coll(&req.meta.collection_id)),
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
        self.forget_view(&req.meta.collection_id);
        Ok(body.receipt)
    }

    pub fn prepare_delete(&self, req: &DeleteRecordsRequest) -> Result<PreparedRequest> {
        PreparedRequest::json(
            Method::Post,
            format!("{}/records:delete", coll(&req.meta.collection_id)),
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
    pub async fn get_records(
        &self,
        id: &CollectionId,
        req: &GetRecordsRequest,
    ) -> Result<GetRecordsResponse> {
        let p =
            PreparedRequest::json(Method::Post, format!("{}/records:get", coll(id)), None, req)?;
        self.send_json(&p).await
    }

    /// `POST /collections/{id}/search` (managed projection or trusted CKKS full scan).
    pub async fn search(&self, id: &CollectionId, req: &SearchRequest) -> Result<SearchResponse> {
        let p = PreparedRequest::json(
            Method::Post,
            format!("{}/search", coll(id)),
            Some(req.request_id.clone()),
            req,
        )?;
        self.send_json(&p).await
    }

    /// `POST /collections/{id}/keys:rotate` (managed wrapping-key rotation).
    pub async fn rotate_key(
        &self,
        id: &CollectionId,
        request_id: &RequestId,
    ) -> Result<RotateKeyView> {
        let body = serde_json::json!({ "request_id": request_id });
        let p = PreparedRequest::json(
            Method::Post,
            format!("{}/keys:rotate", coll(id)),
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
            Some(c) => format!("{API}/operations/{request_id}?collection_id={c}"),
            None => format!("{API}/operations/{request_id}"),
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
            format!("{API}/operations/{request_id}/ack"),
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

    /// `POST /collections/{id}/exports`. The export manifest signature, identity, item count
    /// and content digest (over every item) are verified.
    pub async fn create_export(
        &self,
        id: &CollectionId,
        req: &CreateExportRequest,
    ) -> Result<ExportResponse> {
        let p = PreparedRequest::json(
            Method::Post,
            format!("{}/exports", coll(id)),
            Some(req.request_id.clone()),
            req,
        )?;
        let e: ExportResponse = self.send_json(&p).await?;
        self.verifier().await?.verify_export_manifest(&e.manifest)?;
        let m = &e.manifest.manifest;
        if &m.collection_id != id || m.tenant_id != req.tenant_id {
            return Err(integrity("export manifest names another collection"));
        }
        if m.item_count != e.items.len() as u64 {
            return Err(integrity("export item count does not match its manifest"));
        }
        crate::verify::verify_export_content(&e)?;
        Ok(e)
    }

    /// `GET /exports/{export_id}?collection_id=`.
    pub async fn get_export(
        &self,
        id: &CollectionId,
        export_id: &ExportId,
    ) -> Result<ExportStatusView> {
        let p = PreparedRequest::new(
            Method::Get,
            format!("{API}/exports/{export_id}?collection_id={id}"),
            None,
            vec![],
        );
        self.send_json(&p).await
    }

    /// `POST /imports` (new incarnation). The new collection view is verified.
    pub async fn import(&self, req: &ImportRequest) -> Result<ImportView> {
        let p = PreparedRequest::json(
            Method::Post,
            format!("{API}/imports"),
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
            format!("{}/private/sessions", coll(id)),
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
            format!("{}/read", session(id, &req.session_id)),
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
            format!("{}/stage", session(id, &req.session_id)),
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
            format!("{}/commit", session(id, &req.binding.session_id)),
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
            format!("{}/abort", session(id, session_id)),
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
            format!("{}/private/abandon", coll(id)),
            Some(req.request_id.clone()),
            req,
        )?;
        self.send_json(&p).await
    }
}
