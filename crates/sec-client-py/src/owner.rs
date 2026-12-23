//! Owner keys and client payload AEAD.

use std::path::PathBuf;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sec_client::{CkksSearch, NonceBudgetStore, OwnerKeys, PayloadSealer};
use sec_protocol::ids::{KeyEpoch, LogicalId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::wire::SealedEnvelopeWire;

use crate::convert::{
    from_py, from_py_opt, invalid, key_id, logical_id, request_id, sec_err, to_py,
};

/// Owner keys (`sec_client::OwnerKeys`): signing key, client payload AEAD master and
/// private-index master, kept in a `0600` key file.
#[pyclass(name = "OwnerKeys", frozen)]
pub(crate) struct PyOwnerKeys {
    pub(crate) inner: Arc<OwnerKeys>,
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

    /// The owner's public signing key reference (`{"key_id", "alg", "public_key"}`).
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

    /// An owner-authorized search with a client-encrypted query (trusted_ckks) as a
    /// `SearchRequest`: `ciphertext` is one `CkksCiphertextWire` of
    /// `LocalCkksEncryptor.encrypt_for`. The signature covers every field, so send the request
    /// as it is; the service accepts it once, for `validity_ms`.
    #[pyo3(signature = (manifest, ciphertext, limit, request_id=None, filter=None, with_public=false, revision=None, validity_ms=None))]
    #[allow(clippy::too_many_arguments)]
    fn ckks_search_request(
        &self,
        py: Python<'_>,
        manifest: &Bound<'_, PyAny>,
        ciphertext: &Bound<'_, PyAny>,
        limit: u32,
        request_id: Option<&str>,
        filter: Option<&Bound<'_, PyAny>>,
        with_public: bool,
        revision: Option<u64>,
        validity_ms: Option<u64>,
    ) -> PyResult<Py<PyAny>> {
        let m: SecurityManifest = from_py(py, manifest)?;
        let ct = from_py(py, ciphertext)?;
        let rid = match request_id {
            Some(r) => self::request_id(r)?,
            None => sec_client::new_request_id("search").map_err(sec_err)?,
        };
        let mut search = CkksSearch::new(rid, limit);
        search.filter = from_py_opt(py, filter)?;
        search.with_public = with_public;
        search.revision = revision;
        if let Some(v) = validity_ms {
            search.expires_at_unix_ms = search
                .expires_at_unix_ms
                .saturating_sub(CkksSearch::DEFAULT_VALIDITY_MS)
                .saturating_add(v);
        }
        let r = self
            .inner
            .ckks_search_request(&m, ct, search)
            .map_err(sec_err)?;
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

/// Client payload AEAD of one collection (`sec_client::PayloadSealer`). The durable nonce
/// budget lives next to the owner's key file (`<key file>.nonce-budget`).
#[pyclass(name = "PayloadSealer", frozen)]
pub(crate) struct PyPayloadSealer {
    keys: Arc<OwnerKeys>,
    manifest: SecurityManifest,
    budget: NonceBudgetStore,
}

impl PyPayloadSealer {
    fn sealer(&self) -> PyResult<PayloadSealer<'_>> {
        PayloadSealer::new(&self.keys, &self.manifest, &self.budget).map_err(sec_err)
    }
}

#[pymethods]
impl PyPayloadSealer {
    /// `manifest`: the collection's (verified) manifest, with client payload protection.
    #[new]
    fn new(py: Python<'_>, owner: &PyOwnerKeys, manifest: &Bound<'_, PyAny>) -> PyResult<Self> {
        let path = owner
            .inner
            .path()
            .ok_or_else(|| invalid("the owner keys have no key file"))?;
        let s = PyPayloadSealer {
            keys: owner.inner.clone(),
            manifest: from_py(py, manifest)?,
            budget: NonceBudgetStore::next_to(path),
        };
        s.sealer()?;
        Ok(s)
    }

    /// Seal `[(logical_id, plaintext_bytes), ...]`: envelopes (`client_payload` of a record)
    /// in the same order.
    fn seal_many(&self, py: Python<'_>, items: Vec<(String, Vec<u8>)>) -> PyResult<Vec<Py<PyAny>>> {
        let items = items
            .into_iter()
            .map(|(id, p)| Ok((logical_id(&id)?, p)))
            .collect::<PyResult<Vec<(LogicalId, Vec<u8>)>>>()?;
        let refs: Vec<(&LogicalId, &[u8])> =
            items.iter().map(|(id, p)| (id, p.as_slice())).collect();
        let sealer = self.sealer()?;
        let sealed = py.detach(|| sealer.seal_many(&refs)).map_err(sec_err)?;
        sealed.iter().map(|e| to_py(py, &e.to_wire())).collect()
    }

    /// Seal the payload of one record.
    fn seal(&self, py: Python<'_>, logical_id: String, plaintext: Vec<u8>) -> PyResult<Py<PyAny>> {
        self.seal_many(py, vec![(logical_id, plaintext)])?
            .pop()
            .ok_or_else(|| invalid("sealing failed"))
    }

    /// Open the envelope of `logical_id`. An envelope of another record or collection, or a
    /// changed one, is an error.
    fn open(
        &self,
        py: Python<'_>,
        logical_id: &str,
        envelope: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyBytes>> {
        let id = self::logical_id(logical_id)?;
        let wire: SealedEnvelopeWire = from_py(py, envelope)?;
        let plain = self.sealer()?.open_wire(&id, &wire).map_err(sec_err)?;
        Ok(PyBytes::new(py, plain.expose()).unbind())
    }
}
