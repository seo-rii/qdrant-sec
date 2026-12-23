//! Conversions between Python objects and wire types, and the error mapping.

use std::sync::OnceLock;

use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

use sec_protocol::Digest32;
use sec_protocol::ids::{CollectionId, KeyId, LogicalId, RequestId};

pyo3::create_exception!(
    qdrant_sec,
    SecError,
    PyException,
    "qdrant-sec error: args = (code, message), e.g. ('STALE_REVISION', '...'), also as the \
     attributes `code` and `message`."
);

fn error(code: &str, message: String) -> PyErr {
    let e = SecError::new_err((code.to_owned(), message.clone()));
    Python::attach(|py| {
        let v = e.value(py);
        match v
            .setattr("code", code)
            .and_then(|()| v.setattr("message", message))
        {
            Ok(()) => e,
            Err(failed) => failed,
        }
    })
}

pub(crate) fn sec_err(e: sec_protocol::SecError) -> PyErr {
    error(e.code.as_str(), e.message)
}

pub(crate) fn invalid(msg: impl Into<String>) -> PyErr {
    error("INVALID_ARGUMENT", msg.into())
}

pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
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
pub(crate) fn block_on<F, T>(py: Python<'_>, fut: F) -> PyResult<T>
where
    F: std::future::Future<Output = sec_client::Result<T>> + Send,
    T: Send,
{
    py.detach(|| runtime().block_on(fut)).map_err(sec_err)
}

/// A JSON conversion error without serde's message (which can quote the offending value,
/// e.g. a secret payload): category and position only.
pub(crate) fn json_err(what: &str, e: &serde_json::Error) -> PyErr {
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
pub(crate) fn from_py<T: DeserializeOwned>(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<T> {
    let text: String = py
        .import("json")?
        .call_method1("dumps", (obj,))?
        .extract()?;
    serde_json::from_str(&text).map_err(|e| json_err("value", &e))
}

/// Wire type -> Python object, through JSON.
pub(crate) fn to_py<T: Serialize>(py: Python<'_>, v: &T) -> PyResult<Py<PyAny>> {
    let text = serde_json::to_string(v).map_err(|e| json_err("value", &e))?;
    Ok(py.import("json")?.call_method1("loads", (text,))?.unbind())
}

pub(crate) fn parse<T: DeserializeOwned>(value: serde_json::Value, what: &str) -> PyResult<T> {
    serde_json::from_value(value).map_err(|e| json_err(what, &e))
}

pub(crate) fn key_id(s: &str) -> PyResult<KeyId> {
    KeyId::new(s).map_err(|_| invalid("invalid key id"))
}

pub(crate) fn from_py_opt<T: DeserializeOwned>(
    py: Python<'_>,
    obj: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<T>> {
    obj.map(|o| from_py(py, o)).transpose()
}

pub(crate) fn logical_id(s: &str) -> PyResult<LogicalId> {
    LogicalId::new(s).map_err(|_| invalid("invalid logical id"))
}

/// A digest as the wire form (base64url) or as 64 hex digits (`sha256sum`).
pub(crate) fn digest(s: &str) -> PyResult<Digest32> {
    if s.len() == 64 {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = s
                .get(2 * i..2 * i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| invalid("invalid digest"))?;
        }
        return Ok(Digest32(out));
    }
    Digest32::from_b64(s).map_err(|_| invalid("invalid digest"))
}

pub(crate) fn request_id(s: &str) -> PyResult<RequestId> {
    parse(s.into(), "request id")
}

pub(crate) fn collection_id(s: &str) -> PyResult<CollectionId> {
    parse(s.into(), "collection id")
}
