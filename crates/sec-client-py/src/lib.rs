//! Python binding of the qdrant-sec v2 Rust SDK (spec §8: other languages reuse the core
//! crypto and state logic instead of re-implementing it).
//!
//! Every operation calls into `sec-client`; this crate only converts between Python objects
//! and the `sec-protocol` wire types. Structured values (manifests, requests, views) cross the
//! boundary as the same JSON documents the REST API uses, as Python `dict`/`list` values.
//! Blocking calls release the GIL while the Rust future runs on a shared Tokio runtime.
//!
//! | Python | Rust |
//! | --- | --- |
//! | `OwnerKeys` | `sec_client::OwnerKeys` (owner signing key, payload/private-index masters) |
//! | `Client` | `sec_client::SecClient` (pinned authority key, retries, verification) |
//! | `PrivateCollection` | `sec_client::PrivateCollection` (checkpoint, journal, recovery) |
//! | `private_params`, `private_manifest` | `PrivateParamsBuilder`, `ManifestBuilder::private_ann` |
//! | `private_index_advice` | `sec_client::private_index_advice` |
//! | `SecError` (exception; `.code`, `.message`) | `sec_protocol::SecError` |
//!
//! Exception messages never carry input values: JSON conversion errors report only the error
//! category and position (serde's message can quote the offending value, e.g. a payload).

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde::Serialize;
use serde::de::DeserializeOwned;

use sec_client::{
    ManifestBuilder, OwnerKeys, PrivateCollectionConfig, PrivateParamsBuilder, PrivateRecord,
    PrivateRecovery, SecClient,
};
use sec_protocol::ids::{
    CollectionId, DisplayName, KeyEpoch, KeyId, LogicalId, RequestId, TenantId,
};
use sec_protocol::manifest::{Limits, PrivateIndexParams, SigningKeyRef};
use sec_protocol::profile::Distance;

pyo3::create_exception!(
    qdrant_sec,
    SecError,
    PyException,
    "qdrant-sec error: args = (code, message), e.g. ('STALE_REVISION', '...')."
);

fn sec_err(e: sec_protocol::SecError) -> PyErr {
    SecError::new_err((e.code.as_str().to_owned(), e.message))
}

fn invalid(msg: impl Into<String>) -> PyErr {
    SecError::new_err(("INVALID_ARGUMENT".to_owned(), msg.into()))
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// Run a future to completion with the GIL released.
fn block_on<F, T>(py: Python<'_>, fut: F) -> PyResult<T>
where
    F: std::future::Future<Output = sec_client::Result<T>> + Send,
    T: Send,
{
    py.detach(|| runtime().block_on(fut)).map_err(sec_err)
}

/// A JSON conversion error without serde's message (which can quote the offending value,
/// e.g. a secret payload): category and position only.
fn json_err(what: &str, e: &serde_json::Error) -> PyErr {
    let kind = match e.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "eof",
    };
    if e.line() > 0 {
        invalid(format!(
            "invalid {what} ({kind} error at line {} column {})",
            e.line(),
            e.column()
        ))
    } else {
        invalid(format!("invalid {what} ({kind} error)"))
    }
}

/// Python object (dict/list/str/number) -> wire type, through JSON.
fn from_py<T: DeserializeOwned>(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<T> {
    let text: String = py
        .import("json")?
        .call_method1("dumps", (obj,))?
        .extract()?;
    serde_json::from_str(&text).map_err(|e| json_err("value", &e))
}

/// Wire type -> Python object, through JSON.
fn to_py<T: Serialize>(py: Python<'_>, v: &T) -> PyResult<Py<PyAny>> {
    let text = serde_json::to_string(v).map_err(|e| json_err("value", &e))?;
    Ok(py.import("json")?.call_method1("loads", (text,))?.unbind())
}

fn parse<T: DeserializeOwned>(value: serde_json::Value, what: &str) -> PyResult<T> {
    serde_json::from_value(value).map_err(|e| json_err(what, &e))
}

fn key_id(s: &str) -> PyResult<KeyId> {
    KeyId::new(s).map_err(|_| invalid("invalid key id"))
}

fn request_id(s: &str) -> PyResult<RequestId> {
    parse(s.into(), "request id")
}

fn collection_id(s: &str) -> PyResult<CollectionId> {
    parse(s.into(), "collection id")
}

/// A private search hit as a dict `{"logical_id", "score", "payload"}`.
fn hits_to_py(py: Python<'_>, hits: Vec<sec_client::PrivateHit>) -> PyResult<Py<PyAny>> {
    let out = pyo3::types::PyList::empty(py);
    for h in hits {
        let d = pyo3::types::PyDict::new(py);
        d.set_item("logical_id", h.logical_id.as_str())?;
        d.set_item("score", h.score)?;
        d.set_item("payload", h.payload.map(|p| PyBytes::new(py, &p).unbind()))?;
        out.append(d)?;
    }
    Ok(out.into_any().unbind())
}

/// A recovery outcome as a dict `{"outcome": "clean"|"aborted"|"completed"|"refreshed",
/// "request_id": str|None, "hits": [...]}` (hits: results of a completed search).
fn recovery_to_py(py: Python<'_>, r: PrivateRecovery) -> PyResult<Py<PyAny>> {
    let d = pyo3::types::PyDict::new(py);
    let (outcome, rid, hits) = match r {
        PrivateRecovery::Clean => ("clean", None, Vec::new()),
        PrivateRecovery::Aborted { request_id } => ("aborted", Some(request_id), Vec::new()),
        PrivateRecovery::Completed { request_id, hits } => ("completed", Some(request_id), hits),
        PrivateRecovery::Refreshed { request_id } => ("refreshed", Some(request_id), Vec::new()),
    };
    d.set_item("outcome", outcome)?;
    d.set_item("request_id", rid.as_ref().map(|r| r.as_str().to_owned()))?;
    d.set_item("hits", hits_to_py(py, hits)?)?;
    Ok(d.into_any().unbind())
}

/// Owner keys (`sec_client::OwnerKeys`): signing key, client payload AEAD master and
/// private-index master, kept in a `0600` key file.
#[pyclass(name = "OwnerKeys", frozen)]
struct PyOwnerKeys {
    inner: Arc<OwnerKeys>,
}

#[pymethods]
impl PyOwnerKeys {
    /// Fresh random keys, written to a new key file at `path` (refuses to overwrite).
    #[staticmethod]
    fn generate(
        signing_key_id: &str,
        data_key_id: &str,
        data_key_epoch: u64,
        path: PathBuf,
    ) -> PyResult<Self> {
        let mut k = OwnerKeys::generate(
            key_id(signing_key_id)?,
            key_id(data_key_id)?,
            KeyEpoch(data_key_epoch),
        )
        .map_err(sec_err)?;
        k.save(&path).map_err(sec_err)?;
        Ok(PyOwnerKeys { inner: Arc::new(k) })
    }

    /// Load a key file written by `generate` (or the Rust SDK).
    #[staticmethod]
    fn load(path: PathBuf) -> PyResult<Self> {
        Ok(PyOwnerKeys {
            inner: Arc::new(OwnerKeys::load(&path).map_err(sec_err)?),
        })
    }

    /// The owner's public signing key reference (`{"key_id", "public_key"}`).
    fn signing_key_ref(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        to_py(py, &self.inner.signing_key_ref())
    }

    #[getter]
    fn data_key_id(&self) -> String {
        self.inner.data_key_id().as_str().to_owned()
    }

    #[getter]
    fn data_key_epoch(&self) -> u64 {
        self.inner.data_key_epoch().0
    }

    /// Sign a manifest (wire JSON) with the owner key: returns the signed manifest.
    fn sign_manifest(&self, py: Python<'_>, manifest: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let m = from_py(py, manifest)?;
        to_py(py, &self.inner.sign_manifest(m).map_err(sec_err)?)
    }

    /// Owner-sign a record (`RecordWrite` JSON) for `manifest`: returns the signed record.
    fn sign_record(
        &self,
        py: Python<'_>,
        manifest: &Bound<'_, PyAny>,
        record: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let m = from_py(py, manifest)?;
        let mut r = from_py(py, record)?;
        self.inner.sign_record(&m, &mut r).map_err(sec_err)?;
        to_py(py, &r)
    }

    fn __repr__(&self) -> String {
        format!(
            "OwnerKeys(signing_key_id={:?}, data_key_id={:?})",
            self.inner.signing_key_id().as_str(),
            self.inner.data_key_id().as_str()
        )
    }
}

/// REST client (`sec_client::SecClient`). Pin the service authority key
/// (`authority_key = {"key_id", "public_key"}`); trust on first use is for development only.
#[pyclass(name = "Client", frozen)]
struct PyClient {
    inner: SecClient,
}

#[pymethods]
impl PyClient {
    #[new]
    #[pyo3(signature = (base_url, token=None, authority_key=None, trust_on_first_use=false, no_proxy=false, ca_file=None, allow_insecure_http=false, owner_keys=None))]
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
            b = b.ttl(std::time::Duration::from_millis(t));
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
}

/// Owner-side private ANN collection (`sec_client::PrivateCollection`): owns the checkpoint
/// and journal in `state_dir`, recovers interrupted operations, returns results only after
/// the receipt is verified, the checkpoint promoted and the operation acknowledged.
#[pyclass(name = "PrivateCollection")]
struct PyPrivateCollection {
    inner: Option<sec_client::PrivateCollection>,
}

impl PyPrivateCollection {
    fn get(&mut self) -> PyResult<&mut sec_client::PrivateCollection> {
        self.inner
            .as_mut()
            .ok_or_else(|| invalid("private collection is closed"))
    }
}

fn records(items: Vec<(String, Vec<f32>, Option<Vec<u8>>)>) -> PyResult<Vec<PrivateRecord>> {
    items
        .into_iter()
        .map(|(id, vector, payload)| {
            Ok(PrivateRecord {
                logical_id: LogicalId::new(id).map_err(|_| invalid("invalid logical id"))?,
                vector,
                payload,
            })
        })
        .collect()
}

#[pymethods]
impl PyPrivateCollection {
    /// Create the collection on the service from an owner-signed manifest and open it.
    #[staticmethod]
    fn create(
        py: Python<'_>,
        client: &PyClient,
        owner: &PyOwnerKeys,
        signed_manifest: &Bound<'_, PyAny>,
        state_dir: PathBuf,
    ) -> PyResult<Self> {
        let m = from_py(py, signed_manifest)?;
        let (c, k) = (client.inner.clone(), owner.inner.clone());
        let cfg = PrivateCollectionConfig::new(state_dir);
        let pc = block_on(py, async move {
            sec_client::PrivateCollection::create(c, k, m, cfg).await
        })?;
        Ok(PyPrivateCollection { inner: Some(pc) })
    }

    /// Open an existing collection (finishes an interrupted operation first).
    #[staticmethod]
    fn open(
        py: Python<'_>,
        client: &PyClient,
        owner: &PyOwnerKeys,
        collection_id: &str,
        state_dir: PathBuf,
    ) -> PyResult<Self> {
        let id = self::collection_id(collection_id)?;
        let (c, k) = (client.inner.clone(), owner.inner.clone());
        let cfg = PrivateCollectionConfig::new(state_dir);
        let pc = block_on(py, async move {
            sec_client::PrivateCollection::open(c, k, id, cfg).await
        })?;
        Ok(PyPrivateCollection { inner: Some(pc) })
    }

    #[getter]
    fn collection_id(&mut self) -> PyResult<String> {
        Ok(self.get()?.collection_id().to_string())
    }

    #[getter]
    fn access_revision(&mut self) -> PyResult<Option<u64>> {
        Ok(self.get()?.access_revision())
    }

    #[getter]
    fn recovery_pending(&mut self) -> PyResult<bool> {
        Ok(self.get()?.recovery_pending())
    }

    /// Genesis bulk build from `[(logical_id, vector, payload_bytes_or_None), ...]`.
    fn bulk_build(
        &mut self,
        py: Python<'_>,
        items: Vec<(String, Vec<f32>, Option<Vec<u8>>)>,
    ) -> PyResult<Py<PyAny>> {
        let recs = records(items)?;
        let pc = self.get()?;
        let receipt = block_on(py, pc.bulk_build(recs))?;
        to_py(py, &receipt)
    }

    /// Fixed-budget private search: `[{"logical_id", "score", "payload"}]`.
    fn search(&mut self, py: Python<'_>, query: Vec<f32>, k: usize) -> PyResult<Py<PyAny>> {
        let pc = self.get()?;
        let hits = block_on(py, pc.search(&query, k))?;
        hits_to_py(py, hits)
    }

    /// Finish an interrupted operation (no-op when there is none): `{"outcome",
    /// "request_id", "hits"}`; the hits of a completed search are returned, not dropped.
    fn recover(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let pc = self.get()?;
        let r = block_on(py, pc.recover())?;
        recovery_to_py(py, r)
    }

    /// The outcome of the recovery `open` performed (once; `None` afterwards or when nothing
    /// was pending), in the same shape as `recover()`.
    fn take_recovered(&mut self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        match self.get()?.take_recovered() {
            Some(r) => Ok(Some(recovery_to_py(py, r)?)),
            None => Ok(None),
        }
    }

    /// Release the local state (the checkpoint stays on disk).
    fn close(&mut self) {
        self.inner = None;
    }
}

/// Starting-point private index parameters (`PrivateParamsBuilder`) as wire JSON.
#[pyfunction]
#[pyo3(signature = (capacity, dimension, max_payload_bytes=0, fixed_result_k=10))]
fn private_params(
    py: Python<'_>,
    capacity: u32,
    dimension: u32,
    max_payload_bytes: usize,
    fixed_result_k: u32,
) -> PyResult<Py<PyAny>> {
    let p = PrivateParamsBuilder::new(capacity, dimension)
        .max_payload_bytes(max_payload_bytes)
        .fixed_result_k(fixed_result_k)
        .build()
        .map_err(sec_err)?;
    to_py(py, &p)
}

/// The default manifest limits as wire JSON.
#[pyfunction]
fn default_limits(py: Python<'_>) -> PyResult<Py<PyAny>> {
    to_py(py, &Limits::default())
}

/// Parameter warnings for a private index (`sec_client::private_index_advice`).
#[pyfunction]
fn private_index_advice(
    py: Python<'_>,
    limits: &Bound<'_, PyAny>,
    params: &Bound<'_, PyAny>,
) -> PyResult<Vec<String>> {
    let l: Limits = from_py(py, limits)?;
    let p: PrivateIndexParams = from_py(py, params)?;
    sec_client::private_index_advice(&l, &p).map_err(sec_err)
}

/// An owner-signed private ANN manifest (`ManifestBuilder::private_ann`) as wire JSON.
#[pyfunction]
#[pyo3(signature = (owner, tenant_id, display_name, dimension, distance, params, ids_hidden=true, client_payloads=false, limits=None))]
#[allow(clippy::too_many_arguments)]
fn private_manifest(
    py: Python<'_>,
    owner: &PyOwnerKeys,
    tenant_id: &str,
    display_name: &str,
    dimension: u32,
    distance: &str,
    params: &Bound<'_, PyAny>,
    ids_hidden: bool,
    client_payloads: bool,
    limits: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let distance: Distance = parse(distance.into(), "distance")?;
    let params: PrivateIndexParams = from_py(py, params)?;
    let mut b = ManifestBuilder::new(
        TenantId::new(tenant_id).map_err(|_| invalid("invalid tenant id"))?,
        DisplayName::new(display_name).map_err(|_| invalid("invalid display name"))?,
        dimension,
        distance,
    );
    if let Some(l) = limits {
        b = b.limits(from_py(py, l)?);
    }
    let signed = b
        .private_ann(&owner.inner, ids_hidden, params, client_payloads)
        .map_err(sec_err)?;
    to_py(py, &signed)
}

/// A fresh request id with `prefix`.
#[pyfunction]
fn new_request_id(prefix: &str) -> PyResult<String> {
    Ok(sec_client::new_request_id(prefix)
        .map_err(sec_err)?
        .as_str()
        .to_owned())
}

#[pymodule]
fn qdrant_sec(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("SecError", m.py().get_type::<SecError>())?;
    m.add_class::<PyOwnerKeys>()?;
    m.add_class::<PyClient>()?;
    m.add_class::<PyPrivateCollection>()?;
    m.add_function(wrap_pyfunction!(private_params, m)?)?;
    m.add_function(wrap_pyfunction!(default_limits, m)?)?;
    m.add_function(wrap_pyfunction!(private_index_advice, m)?)?;
    m.add_function(wrap_pyfunction!(private_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(new_request_id, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
