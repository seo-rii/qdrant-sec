//! The REST client, its freshness anchors and paged exports.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pyo3::exceptions::PyStopIteration;
use pyo3::prelude::*;
use sec_client::{HeadFreshness, RecordFreshness, RetryPolicy, SecClient};
use sec_protocol::ids::ExportId;
use sec_protocol::manifest::SigningKeyRef;

use crate::convert::{
    block_on, collection_id, digest, from_py, invalid, logical_id, parse, request_id, sec_err,
    to_py,
};
use crate::owner::PyOwnerKeys;

/// Persistent freshness anchor for client_ckks_storage records
/// (`sec_client::RecordFreshness`): pass it to `Client(record_freshness=...)`.
#[pyclass(name = "RecordFreshness", frozen)]
pub(crate) struct PyRecordFreshness {
    inner: Arc<RecordFreshness>,
}

#[pymethods]
impl PyRecordFreshness {
    #[new]
    fn new(path: PathBuf) -> Self {
        PyRecordFreshness {
            inner: Arc::new(RecordFreshness::at(path)),
        }
    }

    /// The anchor next to the owner's key file (`<key file>.record-freshness`).
    #[staticmethod]
    fn next_to(owner: &PyOwnerKeys) -> PyResult<Self> {
        let path = owner
            .inner
            .path()
            .ok_or_else(|| invalid("the owner keys have no key file"))?;
        Ok(PyRecordFreshness {
            inner: Arc::new(RecordFreshness::next_to(path)),
        })
    }

    #[getter]
    fn path(&self) -> PathBuf {
        self.inner.path().to_path_buf()
    }

    /// An owner version for a new write of `logical_id`, above everything this anchor saw.
    fn next_version(
        &self,
        py: Python<'_>,
        manifest: &Bound<'_, PyAny>,
        logical_id: &str,
    ) -> PyResult<u64> {
        let m = from_py(py, manifest)?;
        let id = self::logical_id(logical_id)?;
        self.inner.next_version(&m, &id).map_err(sec_err)
    }
}

/// Persistent freshness anchor for the state of whole collections
/// (`sec_client::HeadFreshness`): pass it to `Client(head_freshness=...)`.
#[pyclass(name = "HeadFreshness", frozen)]
pub(crate) struct PyHeadFreshness {
    inner: Arc<HeadFreshness>,
}

#[pymethods]
impl PyHeadFreshness {
    #[new]
    fn new(path: PathBuf) -> Self {
        PyHeadFreshness {
            inner: Arc::new(HeadFreshness::at(path)),
        }
    }

    #[getter]
    fn path(&self) -> PathBuf {
        self.inner.path().to_path_buf()
    }

    /// Accept the collection's current state again: only after an announced restore.
    fn forget(&self, collection_id: &str) -> PyResult<()> {
        self.inner
            .forget(&self::collection_id(collection_id)?)
            .map_err(sec_err)
    }
}

/// REST client (`sec_client::SecClient`). Pin the service authority key
/// (`authority_key = {"key_id", "alg", "public_key"}`); trust on first use is for development only.
#[pyclass(name = "Client", frozen)]
pub(crate) struct PyClient {
    pub(crate) inner: SecClient,
}

#[pymethods]
impl PyClient {
    #[new]
    #[pyo3(signature = (base_url, token=None, authority_key=None, trust_on_first_use=false, no_proxy=false, ca_file=None, allow_insecure_http=false, owner_keys=None, *, record_freshness=None, head_freshness=None, timeout_ms=None, connect_timeout_ms=None, max_attempts=None, request_ttl_ms=None, max_response_bytes=None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        base_url: &str,
        token: Option<String>,
        authority_key: Option<&Bound<'_, PyAny>>,
        trust_on_first_use: bool,
        no_proxy: bool,
        ca_file: Option<String>,
        allow_insecure_http: bool,
        owner_keys: Option<&Bound<'_, PyAny>>,
        record_freshness: Option<&PyRecordFreshness>,
        head_freshness: Option<&PyHeadFreshness>,
        timeout_ms: Option<u64>,
        connect_timeout_ms: Option<u64>,
        max_attempts: Option<u32>,
        request_ttl_ms: Option<u64>,
        max_response_bytes: Option<usize>,
    ) -> PyResult<Self> {
        let mut b = SecClient::builder(base_url).trust_on_first_use(trust_on_first_use);
        if let Some(t) = token {
            b = b.bearer_token(t);
        }
        if let Some(k) = authority_key {
            let k: SigningKeyRef = from_py(py, k)?;
            b = b.authority_key(k);
        }
        if no_proxy {
            b = b.no_proxy();
        }
        if let Some(p) = ca_file {
            b = b.ca_file(p).map_err(sec_err)?;
        }
        b = b.allow_insecure_http(allow_insecure_http);
        if let Some(keys) = owner_keys {
            let keys: Vec<SigningKeyRef> = from_py(py, keys)?;
            for k in keys {
                b = b.owner_key(k);
            }
        }
        if let Some(a) = record_freshness {
            b = b.record_freshness(a.inner.clone());
        }
        if let Some(a) = head_freshness {
            b = b.head_freshness(a.inner.clone());
        }
        if let Some(t) = timeout_ms {
            b = b.timeout(Duration::from_millis(t));
        }
        if let Some(t) = connect_timeout_ms {
            b = b.connect_timeout(Duration::from_millis(t));
        }
        if let Some(n) = max_attempts {
            b = b.retry_policy(RetryPolicy {
                max_attempts: n,
                ..RetryPolicy::default()
            });
        }
        if let Some(t) = request_ttl_ms {
            b = b.request_ttl(Duration::from_millis(t));
        }
        if let Some(n) = max_response_bytes {
            b = b.max_response_bytes(n);
        }
        Ok(PyClient {
            inner: b.build().map_err(sec_err)?,
        })
    }

    #[getter]
    fn base_url(&self) -> String {
        self.inner.base_url().to_owned()
    }

    /// `GET /sec/v1/capabilities`.
    fn capabilities(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let c = self.inner.clone();
        let v = block_on(py, async move { c.capabilities().await })?;
        to_py(py, &v)
    }

    /// `GET /sec/v1/collections/{id}` (manifest and head verified against the authority).
    fn get_collection(&self, py: Python<'_>, collection_id: &str) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.get_collection(&id).await })?;
        to_py(py, &v)
    }

    /// `DELETE /sec/v1/collections/{id}`.
    #[pyo3(signature = (collection_id, request_id=None))]
    fn delete_collection(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request_id: Option<&str>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let rid = request_or_new(request_id, "delete")?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.delete_collection(&id, &rid).await })?;
        to_py(py, &v)
    }

    /// `POST .../keys:rotate` (managed_payload): re-seal under the newest configured key
    /// epoch. Repeat it with the same `request_id` to resume an interrupted rotation.
    #[pyo3(signature = (collection_id, request_id=None))]
    fn rotate_key(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request_id: Option<&str>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let rid = request_or_new(request_id, "rotate")?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.rotate_key(&id, &rid).await })?;
        to_py(py, &v)
    }

    /// `GET /sec/v1/ckks/{context_digest}/public`: a `CkksPublicView` with the public CKKS
    /// material of a configured context (use it through `ClientCkksContext.from_view` or
    /// `LocalCkksEncryptor.from_public_material`, which check it).
    fn ckks_public(&self, py: Python<'_>, context_digest: &str) -> PyResult<Py<PyAny>> {
        let d = digest(context_digest)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.ckks_public(&d).await })?;
        to_py(py, &v)
    }

    /// `POST /sec/v1/collections` with a `CreateCollectionRequest`.
    fn create_collection(&self, py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.create_collection(&req).await })?;
        to_py(py, &v)
    }

    /// `POST .../records` with a `WriteRecordsRequest`: returns the verified receipt.
    fn write_records(&self, py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.write_records(&req).await })?;
        to_py(py, &v)
    }

    /// Request metadata for a write/delete (`RequestMetaBuilder`) as wire JSON: tenant,
    /// collection and policy digest from the verified view, fresh nonce and expiry.
    #[pyo3(signature = (collection_id, request_id=None, expected_revision=None, expect_current_revision=false, ttl_ms=None))]
    fn meta(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request_id: Option<&str>,
        expected_revision: Option<u64>,
        expect_current_revision: bool,
        ttl_ms: Option<u64>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let rid = request_id.map(self::request_id).transpose()?;
        let c = self.inner.clone();
        let mut b = block_on(py, async move { c.meta(&id).await })?;
        if let Some(r) = rid {
            b = b.request_id(r);
        }
        if expect_current_revision {
            b = b.expect_current_revision();
        }
        if let Some(r) = expected_revision {
            b = b.expected_revision(r);
        }
        if let Some(t) = ttl_ms {
            b = b.ttl(Duration::from_millis(t));
        }
        to_py(py, &b.build().map_err(sec_err)?)
    }

    /// `POST .../records:get` with a `GetRecordsRequest` (client_ckks_storage records are
    /// verified against the owner signature).
    fn get_records(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.get_records(&id, &req).await })?;
        to_py(py, &v)
    }

    /// `POST .../records:delete` with a `DeleteRecordsRequest`: returns the verified receipt.
    fn delete_records(&self, py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.delete_records(&req).await })?;
        to_py(py, &v)
    }

    /// `GET /sec/v1/operations/{request_id}` (a receipt in the view is verified).
    #[pyo3(signature = (request_id, collection_id=None))]
    fn get_operation(
        &self,
        py: Python<'_>,
        request_id: &str,
        collection_id: Option<&str>,
    ) -> PyResult<Py<PyAny>> {
        let rid = self::request_id(request_id)?;
        let cid = collection_id.map(self::collection_id).transpose()?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.get_operation(&rid, cid.as_ref()).await })?;
        to_py(py, &v)
    }

    /// `POST /sec/v1/operations/{request_id}/ack` with an `AckRequest`.
    fn ack(
        &self,
        py: Python<'_>,
        request_id: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let rid = self::request_id(request_id)?;
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.ack_operation(&rid, &req).await })?;
        to_py(py, &v)
    }

    /// `POST .../search` with a `SearchRequest`.
    fn search(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.search(&id, &req).await })?;
        to_py(py, &v)
    }

    /// `POST .../search:batch` (trusted_ckks) with a `SearchBatchRequest`: up to 32 searches
    /// of one revision, answered by one scan, in order.
    fn search_batch(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.search_batch(&id, &req).await })?;
        to_py(py, &v)
    }

    /// `POST .../exports` with a `CreateExportRequest`: a whole export in one response, its
    /// signature and content digest verified. Larger collections need `export_all` or
    /// `paged_export`.
    fn create_export(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.create_export(&id, &req).await })?;
        to_py(py, &v)
    }

    /// A whole verified export (`{"manifest", "items"}`), read in pages.
    #[pyo3(signature = (collection_id, request_id=None, revision=None))]
    fn export_all(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request_id: Option<&str>,
        revision: Option<u64>,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let rid = request_or_new(request_id, "export")?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.export_all(&id, rid, revision).await })?;
        to_py(py, &v)
    }

    /// Start (or, with the same `request_id`, continue) an export in pages: an iterator of
    /// item lists. Call `finish()` after the last page.
    #[pyo3(signature = (collection_id, request_id=None, revision=None))]
    fn paged_export(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request_id: Option<&str>,
        revision: Option<u64>,
    ) -> PyResult<PyPagedExport> {
        let id = self::collection_id(collection_id)?;
        let rid = request_or_new(request_id, "export")?;
        let c = self.inner.clone();
        let e = block_on(py, async move { c.paged_export(&id, rid, revision).await })?;
        Ok(PyPagedExport { inner: Some(e) })
    }

    /// `GET /sec/v1/exports/{export_id}`: an `ExportStatusView`.
    fn get_export(
        &self,
        py: Python<'_>,
        collection_id: &str,
        export_id: &str,
    ) -> PyResult<Py<PyAny>> {
        let id = self::collection_id(collection_id)?;
        let e: ExportId = parse(export_id.into(), "export id")?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.get_export(&id, &e).await })?;
        to_py(py, &v)
    }

    /// `POST /sec/v1/imports` with an `ImportRequest`: records under a new collection or
    /// incarnation. Returns an `ImportView`.
    fn import_collection(&self, py: Python<'_>, request: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let req = from_py(py, request)?;
        let c = self.inner.clone();
        let v = block_on(py, async move { c.import(&req).await })?;
        to_py(py, &v)
    }
}

fn request_or_new(given: Option<&str>, prefix: &str) -> PyResult<sec_protocol::ids::RequestId> {
    match given {
        Some(r) => request_id(r),
        None => sec_client::new_request_id(prefix).map_err(sec_err),
    }
}

/// A paged export (`sec_client::PagedExport`): an iterator over lists of export items. The
/// items are complete and exactly what the service signed only once `finish()` returned.
#[pyclass(name = "PagedExport")]
pub(crate) struct PyPagedExport {
    inner: Option<sec_client::PagedExport>,
}

impl PyPagedExport {
    fn get(&mut self) -> PyResult<&mut sec_client::PagedExport> {
        self.inner
            .as_mut()
            .ok_or_else(|| invalid("the export was finished"))
    }

    fn take(&mut self) -> PyResult<sec_client::PagedExport> {
        self.inner
            .take()
            .ok_or_else(|| invalid("the export was finished"))
    }
}

#[pymethods]
impl PyPagedExport {
    #[getter]
    fn export_id(&mut self) -> PyResult<String> {
        Ok(self.get()?.export_id().to_string())
    }

    /// The signed export manifest.
    fn manifest(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        to_py(py, self.get()?.manifest())
    }

    /// The next page, or `None` after the last one.
    fn next_page(&mut self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        let e = self.get()?;
        match block_on(py, e.next_page())? {
            Some(items) => Ok(Some(to_py(py, &items)?)),
            None => Ok(None),
        }
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        self.next_page(py)?
            .ok_or_else(|| PyStopIteration::new_err(()))
    }

    /// Check that every item was read and matches the signed manifest, release the export and
    /// return the manifest. An incomplete export is aborted and an error.
    fn finish(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let e = self.take()?;
        let m = block_on(py, e.finish())?;
        to_py(py, &m)
    }

    /// Give the export up and release it.
    fn abort(&mut self, py: Python<'_>) -> PyResult<()> {
        let e = self.take()?;
        block_on(py, e.abort())
    }
}
