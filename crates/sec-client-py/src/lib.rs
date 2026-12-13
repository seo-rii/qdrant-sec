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

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde::Serialize;
use serde::de::DeserializeOwned;

use sec_client::{
    ManifestBuilder, OwnerKeys, PrivateCollectionConfig, PrivateParamsBuilder, PrivateRecord,
    SecClient,
};
use sec_protocol::ids::{CollectionId, DisplayName, KeyEpoch, KeyId, LogicalId, TenantId};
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

/// Python object (dict/list/str/number) -> wire type, through JSON.
fn from_py<T: DeserializeOwned>(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<T> {
    let text: String = py
        .import("json")?
        .call_method1("dumps", (obj,))?
        .extract()?;
    serde_json::from_str(&text).map_err(|e| invalid(format!("invalid value: {e}")))
}

/// Wire type -> Python object, through JSON.
fn to_py<T: Serialize>(py: Python<'_>, v: &T) -> PyResult<Py<PyAny>> {
    let text = serde_json::to_string(v).map_err(|e| invalid(e.to_string()))?;
    Ok(py.import("json")?.call_method1("loads", (text,))?.unbind())
}

fn parse<T: DeserializeOwned>(value: serde_json::Value, what: &str) -> PyResult<T> {
    serde_json::from_value(value).map_err(|e| invalid(format!("invalid {what}: {e}")))
}

fn key_id(s: &str) -> PyResult<KeyId> {
    KeyId::new(s).map_err(|e| invalid(e.to_string()))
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
    #[pyo3(signature = (base_url, token=None, authority_key=None, trust_on_first_use=false, no_proxy=false))]
    fn new(
        py: Python<'_>,
        base_url: &str,
        token: Option<String>,
        authority_key: Option<&Bound<'_, PyAny>>,
        trust_on_first_use: bool,
        no_proxy: bool,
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
        let id: CollectionId = parse(collection_id.into(), "collection id")?;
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

    /// `POST .../search` with a `SearchRequest`.
    fn search(
        &self,
        py: Python<'_>,
        collection_id: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let id: CollectionId = parse(collection_id.into(), "collection id")?;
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
                logical_id: LogicalId::new(id).map_err(|e| invalid(e.to_string()))?,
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
        let id: CollectionId = parse(collection_id.into(), "collection id")?;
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

    /// Finish an interrupted operation (no-op when there is none).
    fn recover(&mut self, py: Python<'_>) -> PyResult<String> {
        let pc = self.get()?;
        let r = block_on(py, pc.recover())?;
        Ok(format!("{r:?}"))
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
        TenantId::new(tenant_id).map_err(|e| invalid(e.to_string()))?,
        DisplayName::new(display_name).map_err(|e| invalid(e.to_string()))?,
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
