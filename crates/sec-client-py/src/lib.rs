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
//! | `PagedExport` | `sec_client::PagedExport` (verified exports in pages) |
//! | `HeadFreshness`, `RecordFreshness` | the client-held freshness anchors |
//! | `PayloadSealer` | `sec_client::PayloadSealer` (client payload AEAD, nonce budget) |
//! | `ClientCkksContext`, `LocalCkksEncryptor` | client-side CKKS encryption |
//! | `PrivateCollection` | `sec_client::PrivateCollection` (checkpoint, journal, recovery) |
//! | `managed_manifest`, `trusted_ckks_manifest`, `client_ckks_manifest`, `private_manifest` | `ManifestBuilder` |
//! | `managed_record`, `trusted_record`, `ckks_record` | `sec_client::records` |
//! | `private_params` | `PrivateParamsBuilder` |
//! | `private_index_advice` | `sec_client::private_index_advice` |
//! | `SecError` (exception; `.code`, `.message`) | `sec_protocol::SecError` |
//!
//! Exception messages never carry input values: JSON conversion errors report only the error
//! category and position (serde's message can quote the offending value, e.g. a payload).

mod ckks;
mod client;
mod convert;
mod manifest;
mod owner;
mod private;
mod records;

use pyo3::prelude::*;

use convert::{SecError, sec_err};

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
    m.add_class::<owner::PyOwnerKeys>()?;
    m.add_class::<owner::PyPayloadSealer>()?;
    m.add_class::<client::PyClient>()?;
    m.add_class::<client::PyPagedExport>()?;
    m.add_class::<client::PyRecordFreshness>()?;
    m.add_class::<client::PyHeadFreshness>()?;
    m.add_class::<ckks::PyClientCkksContext>()?;
    m.add_class::<ckks::PyLocalCkksEncryptor>()?;
    m.add_class::<private::PyPrivateCollection>()?;
    m.add_function(wrap_pyfunction!(manifest::managed_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(manifest::trusted_ckks_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(manifest::client_ckks_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(manifest::private_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(manifest::private_params, m)?)?;
    m.add_function(wrap_pyfunction!(manifest::private_index_advice, m)?)?;
    m.add_function(wrap_pyfunction!(manifest::default_limits, m)?)?;
    m.add_function(wrap_pyfunction!(records::managed_record, m)?)?;
    m.add_function(wrap_pyfunction!(records::trusted_record, m)?)?;
    m.add_function(wrap_pyfunction!(records::ckks_record, m)?)?;
    m.add_function(wrap_pyfunction!(ckks::sha256_file, m)?)?;
    m.add_function(wrap_pyfunction!(new_request_id, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
