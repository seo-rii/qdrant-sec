//! Manifest and private index parameter builders.

use pyo3::prelude::*;
use sec_client::{ManifestBuilder, PrivateParamsBuilder};
use sec_protocol::ids::{DisplayName, KeyEpoch, TenantId};
use sec_protocol::manifest::{Limits, PrivateIndexParams, PublicField, SigningKeyRef};
use sec_protocol::profile::Distance;
use sec_protocol::wire::CkksProfileInfo;

use crate::ckks::PyClientCkksContext;
use crate::convert::{from_py, from_py_opt, invalid, key_id, parse, sec_err, to_py};
use crate::owner::PyOwnerKeys;

/// Fields common to every profile. `public_fields`: `[{"path", "kind"}]`.
fn builder(
    py: Python<'_>,
    tenant_id: &str,
    display_name: &str,
    dimension: u32,
    distance: &str,
    public_fields: Option<&Bound<'_, PyAny>>,
    limits: Option<&Bound<'_, PyAny>>,
) -> PyResult<ManifestBuilder> {
    let distance: Distance = parse(distance.into(), "distance")?;
    let mut b = ManifestBuilder::new(
        TenantId::new(tenant_id).map_err(|_| invalid("invalid tenant id"))?,
        DisplayName::new(display_name).map_err(|_| invalid("invalid display name"))?,
        dimension,
        distance,
    );
    if let Some(l) = from_py_opt(py, limits)? {
        b = b.limits(l);
    }
    for f in from_py_opt::<Vec<PublicField>>(py, public_fields)?.unwrap_or_default() {
        b = b.public_field(f.path, f.kind);
    }
    Ok(b)
}

/// A managed_payload manifest (`ManifestBuilder::managed_payload`), unsigned: the service signs
/// it. `authority_key` and the managed key come from `Client.capabilities()`
/// (`authority_key`, `managed_keys`).
#[pyfunction]
#[pyo3(signature = (authority_key, key_id, key_epoch, tenant_id, display_name, dimension, distance, public_fields=None, limits=None))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn managed_manifest(
    py: Python<'_>,
    authority_key: &Bound<'_, PyAny>,
    key_id: &str,
    key_epoch: u64,
    tenant_id: &str,
    display_name: &str,
    dimension: u32,
    distance: &str,
    public_fields: Option<&Bound<'_, PyAny>>,
    limits: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let authority: SigningKeyRef = from_py(py, authority_key)?;
    let m = builder(
        py,
        tenant_id,
        display_name,
        dimension,
        distance,
        public_fields,
        limits,
    )?
    .managed_payload(&authority, self::key_id(key_id)?, KeyEpoch(key_epoch))
    .map_err(sec_err)?;
    to_py(py, &m)
}

/// A trusted_ckks manifest (`ManifestBuilder::trusted_ckks`), unsigned: the service signs it.
/// `ckks_profile` is an entry of the capabilities' `ckks_profiles`. `owner` (if given) may
/// ingest client ciphertexts and sign ciphertext queries.
#[pyfunction]
#[pyo3(signature = (authority_key, key_id, key_epoch, ckks_profile, tenant_id, display_name, dimension, distance, owner=None, plaintext_ingest=true, result_mask=true, public_fields=None, limits=None))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn trusted_ckks_manifest(
    py: Python<'_>,
    authority_key: &Bound<'_, PyAny>,
    key_id: &str,
    key_epoch: u64,
    ckks_profile: &Bound<'_, PyAny>,
    tenant_id: &str,
    display_name: &str,
    dimension: u32,
    distance: &str,
    owner: Option<&PyOwnerKeys>,
    plaintext_ingest: bool,
    result_mask: bool,
    public_fields: Option<&Bound<'_, PyAny>>,
    limits: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let authority: SigningKeyRef = from_py(py, authority_key)?;
    let ckks: CkksProfileInfo = from_py(py, ckks_profile)?;
    let m = builder(
        py,
        tenant_id,
        display_name,
        dimension,
        distance,
        public_fields,
        limits,
    )?
    .trusted_ckks(
        &authority,
        self::key_id(key_id)?,
        KeyEpoch(key_epoch),
        &ckks,
        owner.map(|o| o.inner.as_ref()),
        plaintext_ingest,
        result_mask,
    )
    .map_err(sec_err)?;
    to_py(py, &m)
}

/// An owner-signed client_ckks_storage manifest (`ManifestBuilder::client_ckks_storage`) under
/// the owner's own CKKS context.
#[pyfunction]
#[pyo3(signature = (owner, context, tenant_id, display_name, dimension, distance, public_fields=None, limits=None))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn client_ckks_manifest(
    py: Python<'_>,
    owner: &PyOwnerKeys,
    context: &PyClientCkksContext,
    tenant_id: &str,
    display_name: &str,
    dimension: u32,
    distance: &str,
    public_fields: Option<&Bound<'_, PyAny>>,
    limits: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let signed = builder(
        py,
        tenant_id,
        display_name,
        dimension,
        distance,
        public_fields,
        limits,
    )?
    .client_ckks_storage(&owner.inner, &context.inner)
    .map_err(sec_err)?;
    to_py(py, &signed)
}

/// Starting-point private index parameters (`PrivateParamsBuilder`) as wire JSON.
#[pyfunction]
#[pyo3(signature = (capacity, dimension, max_payload_bytes=0, fixed_result_k=10))]
pub(crate) fn private_params(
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
pub(crate) fn default_limits(py: Python<'_>) -> PyResult<Py<PyAny>> {
    to_py(py, &Limits::default())
}

/// Parameter warnings for a private index (`sec_client::private_index_advice`).
#[pyfunction]
pub(crate) fn private_index_advice(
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
#[pyo3(signature = (owner, tenant_id, display_name, dimension, distance, params, ids_hidden=true, client_payloads=false, limits=None, public_fields=None))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn private_manifest(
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
    public_fields: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let params: PrivateIndexParams = from_py(py, params)?;
    let b = builder(
        py,
        tenant_id,
        display_name,
        dimension,
        distance,
        public_fields,
        limits,
    )?;
    let signed = b
        .private_ann(&owner.inner, ids_hidden, params, client_payloads)
        .map_err(sec_err)?;
    to_py(py, &signed)
}
