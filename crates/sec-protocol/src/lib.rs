//! qdrant-sec v2 wire protocol.
//!
//! This crate is the single source of truth for identifiers, the canonical binary encoding
//! used for every signature/digest/AAD input, the closed set of security profiles and
//! operations, the capability table, manifests, state heads, request bindings and the
//! stable public error codes (spec §8, §10, §11).
//!
//! It must not depend on Qdrant, HTTP servers or databases.
#![forbid(unsafe_code)]

pub mod b64;
pub mod canonical;
pub mod capability;
pub mod digest;
pub mod domains;
pub mod error;
pub mod head;
pub mod ids;
pub mod manifest;
pub mod profile;
pub mod request;
pub mod routes;
pub mod views;
pub mod wire;

pub use digest::{Digest32, sha256};
pub use error::{ErrorCode, ProtocolError, SecError};

/// Wire/canonical schema version of this protocol generation.
pub const SCHEMA_VERSION: u32 = 2;

/// Semantic version of the REST/gRPC API namespace (`/sec/v1`, `qdrant_sec.v1`).
pub const API_VERSION: &str = "v1";
