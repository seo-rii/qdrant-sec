//! qdrant-sec v2 client-side private ANN engine (design doc §7, §12; spec §13, §15).
//!
//! The client owns the HNSW graph, the Path ORAM position maps and stashes of the two ORAM
//! trees (`hnsw` and `result`), the bucket keys and the checkpoint. The server only stores
//! fixed-size encrypted buckets and answers fixed-shape read windows.
//!
//! - [`geometry`]: tree paths, unions, frontiers, leaf ranges.
//! - [`codec`]: HNSW node blocks, result blocks and `QSB2` bucket plaintexts (strict decoders).
//! - [`bucket`]: sealing/opening buckets with `sec_crypto::envelope` AAD (incl. write revision).
//! - [`hnsw`]: deterministic bulk HNSW build.
//! - [`oram`]: Path ORAM state, session overlay, access, deterministic eviction.
//! - [`search`]: fixed-budget search planner (design §12.3) shared by the encrypted and the
//!   plaintext runner.
//! - [`checkpoint`], [`journal`]: encrypted durable client state and per-operation journal.
//! - [`transport`]: the [`transport::PrivateTransport`] trait (implemented over HTTP by
//!   `sec-client`, in memory by [`testing`]).
//! - [`client`]: [`client::PrivateIndexClient`], the driver for bulk load, search and recovery.
//! - [`tuning`]: recommended HNSW and search-budget parameters (measured, PRIVATE_INDEX §13.2).
//!
//! This crate never depends on server crates (design doc §1).
#![forbid(unsafe_code)]

pub mod bucket;
pub mod checkpoint;
pub mod client;
pub mod codec;
pub mod error;
pub mod geometry;
pub mod hnsw;
pub mod journal;
pub mod keys;
pub mod oram;
pub mod rng;
pub mod search;
pub mod transport;
pub mod tuning;

#[cfg(feature = "testing")]
pub mod testing;

pub use client::{BulkRecord, ClientConfig, PrivateHit, PrivateIndexClient, RecoveryOutcome};
pub use keys::OwnerSecrets;
pub use transport::PrivateTransport;

use sec_protocol::ids::IndexName;

/// Name of the HNSW node ORAM index.
pub const HNSW_INDEX: &str = "hnsw";
/// Name of the result-record ORAM index.
pub const RESULT_INDEX: &str = "result";

/// `IndexName` of the HNSW node ORAM.
pub fn hnsw_index() -> IndexName {
    IndexName::new(HNSW_INDEX).expect("static index name is valid")
}

/// `IndexName` of the result ORAM.
pub fn result_index() -> IndexName {
    IndexName::new(RESULT_INDEX).expect("static index name is valid")
}
