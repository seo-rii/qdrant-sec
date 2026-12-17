//! qdrant-sec v2 Qdrant adapter (spec §11, §16; design doc §8).
//!
//! This is the only component that talks to Qdrant, and it does so exclusively through the
//! public REST API of Qdrant v1.20.x (`reqwest` + `serde`). No Qdrant crate is linked.
//!
//! - [`client`]: a thin, version-checked REST client ([`QdrantClient`]).
//! - [`filter`]: `PublicFilter` <-> Qdrant filter JSON.
//! - [`payload`]: nested JSON payloads built from dotted public field paths.
//! - [`projection`]: immutable projection generations (`secp_<collection>_g<generation>`),
//!   deterministic point ids, build/verify/search/retrieve/drop.
//! - [`compat`]: the Qdrant-compatible route support table and pure request/response
//!   translation used by `sec-service` (no HTTP server code lives here).
//!
//! The adapter never decides activation of a generation: that pointer lives in the security
//! database and is switched by the caller after [`ProjectionBuilder::build_generation`]
//! verified the generation.
#![forbid(unsafe_code)]

pub mod client;
pub mod compat;
mod errors;
pub mod filter;
pub mod payload;
pub mod projection;
pub mod transport;

pub use client::{
    Distance, PayloadIndexKind, QdrantClient, QdrantConfig, QdrantPoint, QdrantRecord,
    QdrantScoredPoint, QueryPoints, SUPPORTED_QDRANT_MAJOR_MINOR, ServerVersion,
    TESTED_QDRANT_COMMIT, TESTED_QDRANT_VERSION,
};
pub use projection::{
    GenerationName, GenerationReport, ProjectedHit, ProjectedPoint, ProjectedRecord,
    ProjectionBuilder, ProjectionQuery, ProjectionTarget, TENANT_TAG_LEN, projection_point_id,
    tenant_tag,
};
pub use transport::{check_transport, is_loopback_host};
