//! Client-side CKKS: owner contexts and local encryption.

use std::path::PathBuf;

use pyo3::prelude::*;
use sec_client::{ClientCkksContext, LocalCkksEncryptor};
use sec_protocol::views::CkksPublicView;

use crate::convert::{block_on, digest, from_py, sec_err, to_py};

/// The public half of an owner's CKKS context (`sec_client::ClientCkksContext`).
#[pyclass(name = "ClientCkksContext", frozen)]
pub(crate) struct PyClientCkksContext {
    pub(crate) inner: ClientCkksContext,
}

#[pymethods]
impl PyClientCkksContext {
    /// From an owner key directory of `openfhe-ckks-worker keygen` (only its public files are
    /// read).
    #[staticmethod]
    fn load(key_dir: PathBuf) -> PyResult<Self> {
        Ok(PyClientCkksContext {
            inner: ClientCkksContext::load(&key_dir).map_err(sec_err)?,
        })
    }

    /// From serialized public material; the context digest is computed from it.
    #[staticmethod]
    fn from_public(
        profile_name: &str,
        crypto_context: Vec<u8>,
        public_key: Vec<u8>,
    ) -> PyResult<Self> {
        Ok(PyClientCkksContext {
            inner: ClientCkksContext::from_public(profile_name, crypto_context, public_key)
                .map_err(sec_err)?,
        })
    }

    /// From a `CkksPublicView` the owner handed over (`public_view()`), checked against the
    /// digest the writer expects (the collection's `context_digest`).
    #[staticmethod]
    fn from_view(
        py: Python<'_>,
        profile_name: &str,
        view: &Bound<'_, PyAny>,
        expected_digest: &str,
    ) -> PyResult<Self> {
        let v: CkksPublicView = from_py(py, view)?;
        Ok(PyClientCkksContext {
            inner: ClientCkksContext::from_view(profile_name, &v, digest(expected_digest)?)
                .map_err(sec_err)?,
        })
    }

    #[getter]
    fn profile_name(&self) -> &str {
        self.inner.profile_name()
    }

    #[getter]
    fn context_digest(&self) -> String {
        self.inner.context_digest().to_b64()
    }

    #[getter]
    fn max_dimension(&self) -> u32 {
        self.inner.max_dimension()
    }

    fn public_view(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        to_py(py, &self.inner.public_view())
    }
}

/// Local CKKS encryption through an OpenFHE worker in public-only mode
/// (`sec_client::LocalCkksEncryptor`). `worker` is the `openfhe-ckks-worker` executable and
/// `worker_sha256` its pinned digest (hex or base64url; see `sha256_file`).
#[pyclass(name = "LocalCkksEncryptor")]
pub(crate) struct PyLocalCkksEncryptor {
    inner: LocalCkksEncryptor,
}

#[pymethods]
impl PyLocalCkksEncryptor {
    /// With an owner key directory on this machine.
    #[staticmethod]
    #[pyo3(signature = (worker, worker_sha256, key_dir, expected_digest=None))]
    fn start(
        py: Python<'_>,
        worker: PathBuf,
        worker_sha256: &str,
        key_dir: PathBuf,
        expected_digest: Option<&str>,
    ) -> PyResult<Self> {
        let sha = digest(worker_sha256)?;
        let expected = expected_digest.map(digest).transpose()?;
        let inner = block_on(py, async move {
            LocalCkksEncryptor::start(&worker, sha, &key_dir, expected).await
        })?;
        Ok(PyLocalCkksEncryptor { inner })
    }

    /// With an owner's public context; `work_dir` receives the public material.
    #[staticmethod]
    fn from_client_context(
        py: Python<'_>,
        worker: PathBuf,
        worker_sha256: &str,
        work_dir: PathBuf,
        context: &PyClientCkksContext,
    ) -> PyResult<Self> {
        let sha = digest(worker_sha256)?;
        let ctx = context.inner.clone();
        let inner = block_on(py, async move {
            LocalCkksEncryptor::from_client_context(&worker, sha, &work_dir, &ctx).await
        })?;
        Ok(PyLocalCkksEncryptor { inner })
    }

    /// With the public material of a service context (`Client.ckks_public`), for trusted_ckks
    /// client ingest and queries. `expected_digest`: the collection's `context_digest`.
    #[staticmethod]
    fn from_public_material(
        py: Python<'_>,
        worker: PathBuf,
        worker_sha256: &str,
        work_dir: PathBuf,
        profile_name: String,
        public: &Bound<'_, PyAny>,
        expected_digest: &str,
    ) -> PyResult<Self> {
        let sha = digest(worker_sha256)?;
        let public: CkksPublicView = from_py(py, public)?;
        let expected = digest(expected_digest)?;
        let inner = block_on(py, async move {
            LocalCkksEncryptor::from_public_material(
                &worker,
                sha,
                &work_dir,
                &profile_name,
                &public,
                expected,
            )
            .await
        })?;
        Ok(PyLocalCkksEncryptor { inner })
    }

    #[getter]
    fn context_digest(&self) -> String {
        self.inner.context_digest().to_b64()
    }

    #[getter]
    fn max_dimension(&self) -> u32 {
        self.inner.max_dimension()
    }

    /// Encrypt vectors for a collection: its context and dimension are checked, cosine
    /// vectors normalized. Returns `CkksCiphertextWire` values in order.
    fn encrypt_for(
        &self,
        py: Python<'_>,
        manifest: &Bound<'_, PyAny>,
        vectors: Vec<Vec<f32>>,
    ) -> PyResult<Py<PyAny>> {
        let m = from_py(py, manifest)?;
        let e = &self.inner;
        let cts = block_on(py, async move { e.encrypt_for(&m, &vectors).await })?;
        to_py(py, &cts)
    }
}

/// SHA-256 of a file in hex (to pin a worker executable you built yourself).
#[pyfunction]
pub(crate) fn sha256_file(path: PathBuf) -> PyResult<String> {
    let d = sec_client::ckks::sha256_file(&path).map_err(sec_err)?;
    Ok(d.as_bytes().iter().map(|b| format!("{b:02x}")).collect())
}
