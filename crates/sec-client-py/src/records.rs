//! Record builders.

use pyo3::prelude::*;
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::Profile;

use crate::convert::sec_err;
use crate::convert::{from_py, from_py_opt, logical_id, to_py};
use crate::owner::PyOwnerKeys;

/// A managed_payload record (`RecordWrite`): plaintext `vector`, `protected` text fields
/// (`{path: str}`, sealed by the service) and `public` fields (`{path: value}`).
#[pyfunction]
#[pyo3(signature = (logical_id, vector, protected=None, public=None))]
pub(crate) fn managed_record(
    py: Python<'_>,
    logical_id: &str,
    vector: Vec<f32>,
    protected: Option<&Bound<'_, PyAny>>,
    public: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let r = sec_client::records::managed_record(
        self::logical_id(logical_id)?,
        vector,
        from_py_opt(py, protected)?.unwrap_or_default(),
        from_py_opt(py, public)?.unwrap_or_default(),
    );
    to_py(py, &r)
}

/// A trusted_ckks record with a plaintext vector that the service encrypts.
#[pyfunction]
#[pyo3(signature = (logical_id, vector, public=None))]
pub(crate) fn trusted_record(
    py: Python<'_>,
    logical_id: &str,
    vector: Vec<f32>,
    public: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let r = sec_client::records::trusted_plaintext_record(
        self::logical_id(logical_id)?,
        vector,
        from_py_opt(py, public)?.unwrap_or_default(),
    );
    to_py(py, &r)
}

/// An owner-signed record with a client-encrypted vector (client_ckks_storage, trusted_ckks
/// client ingest). `ciphertext`: from `LocalCkksEncryptor.encrypt_for`; `client_payload`: from
/// `PayloadSealer.seal`; `owner_version` (client_ckks_storage only) defaults to the current
/// time in microseconds.
#[pyfunction]
#[pyo3(signature = (owner, manifest, logical_id, ciphertext, client_payload=None, public=None, owner_version=None))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn ckks_record(
    py: Python<'_>,
    owner: &PyOwnerKeys,
    manifest: &Bound<'_, PyAny>,
    logical_id: &str,
    ciphertext: &Bound<'_, PyAny>,
    client_payload: Option<&Bound<'_, PyAny>>,
    public: Option<&Bound<'_, PyAny>>,
    owner_version: Option<u64>,
) -> PyResult<Py<PyAny>> {
    let m: SecurityManifest = from_py(py, manifest)?;
    let owner_version = owner_version
        .or_else(|| (m.profile == Profile::ClientCkksStorage).then(sec_client::owner_version_now));
    let r = sec_client::records::signed_ckks_record(
        &owner.inner,
        &m,
        self::logical_id(logical_id)?,
        from_py(py, ciphertext)?,
        from_py_opt(py, client_payload)?,
        from_py_opt(py, public)?.unwrap_or_default(),
        owner_version,
    )
    .map_err(sec_err)?;
    to_py(py, &r)
}
