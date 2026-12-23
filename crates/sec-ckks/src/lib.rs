//! qdrant-sec v2 CKKS execution (spec §12, design doc §6 and §13).
//!
//! - [`protocol`]: framed canonical protocol shared with `workers/openfhe-ckks`.
//! - [`pool`]: pinned, sandboxed, bounded worker process pool.
//! - [`backend`]: the [`CkksBackend`] trait and the real [`OpenFheWorkerBackend`].
//! - [`scan`]: authoritative full-scan top-k over a revision-pinned [`scan::RecordSource`].
//! - [`topk`]: exact top-k selection and the reference graph search (§4.1 regression).
//! - [`profile`]: accepted CKKS profiles and the context/query digests.
//! - `fake` (feature `testing`): plaintext stand-in, always reported as `real_backend = false`.
//!
//! This crate depends only on `sec-protocol` (not on `sec-crypto`), never sees Qdrant DTOs,
//! and never holds a CKKS secret key: decryption happens inside the worker, which only returns
//! plan-bound result slots.
//!
//! `unsafe` is denied crate-wide; the single exception is the `pre_exec` hardening hook in the
//! private `sandbox` module (design doc §0).
#![deny(unsafe_code)]

pub mod backend;
#[cfg(any(test, feature = "testing"))]
pub mod fake;
pub mod pool;
pub mod profile;
pub mod protocol;
mod sandbox;
pub mod scan;
pub mod topk;

pub use backend::{
    BackendPolicy, CkksBackend, ContextInfo, OpenFheWorkerBackend, ensure_backend_allowed,
};
pub use pool::{PoolStats, ResourceLimits, WorkerPool, WorkerPoolConfig};
pub use protocol::{EvalPlan, PublicMaterial};
pub use scan::{
    MultiRecordSource, RecordSource, ScanHit, ScanOutcome, ScanPlan, ScanQuery, SelectedRecord,
    SourceRecord, full_scan_top_k, multi_scan_top_k, score_to_f32,
};
