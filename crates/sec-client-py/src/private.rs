//! Owner-side private ANN collections.

use std::path::PathBuf;

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sec_client::{PrivateCollectionConfig, PrivateRecord, PrivateRecovery};
use sec_protocol::ids::LogicalId;

use crate::client::PyClient;
use crate::convert::{block_on, collection_id, from_py, invalid, to_py};
use crate::owner::PyOwnerKeys;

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

/// Owner-side private ANN collection (`sec_client::PrivateCollection`): owns the checkpoint
/// and journal in `state_dir`, recovers interrupted operations, returns results only after
/// the receipt is verified, the checkpoint promoted and the operation acknowledged.
#[pyclass(name = "PrivateCollection")]
pub(crate) struct PyPrivateCollection {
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

    /// The signed manifest pinned in the state directory.
    fn manifest(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        to_py(py, self.get()?.manifest())
    }

    /// Compare the local checkpoint with the service's signed head: `STALE_REVISION` when the
    /// service is ahead, `INTEGRITY_VIOLATION` for a rollback or a fork.
    fn check_head(&mut self, py: Python<'_>) -> PyResult<()> {
        let pc = self.get()?;
        block_on(py, pc.check_head(None))
    }

    /// Give up every unresolved private operation at this checkpoint's revision
    /// (`docs/RECOVERY.md` §7): for an operation whose journal was lost or that cannot be
    /// finished. The positions it revealed are refreshed before the next search. Returns the
    /// `AbandonSessionResponse`.
    fn abandon_unresolved(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let pc = self.get()?;
        let r = block_on(py, pc.abandon_unresolved())?;
        to_py(py, &r)
    }

    /// Release the local state (the checkpoint stays on disk).
    fn close(&mut self) {
        self.inner = None;
    }
}
