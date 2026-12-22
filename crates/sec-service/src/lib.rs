//! qdrant-sec v2 service (spec §7, §11, §16–§19; design §9).
//!
//! Layout:
//!
//! - [`config`]: TOML configuration (secrets only through 0600/0400 files).
//! - [`auth`]: bearer token -> [`sec_policy::Principal`] (constant-time hash comparison).
//! - [`error`]: the single `ErrorCode` -> HTTP status / gRPC status mapping.
//! - [`audit`], [`telemetry`]: redacted audit events and logs (spec §17).
//! - [`app`]: [`app::AppState`], the assembled service (store, authority, keyring, CKKS,
//!   Qdrant, projector, limits).
//! - [`commands`]: the one command layer. REST ([`rest`]) and gRPC both call
//!   [`commands::execute`]; transports only decode input and encode output ([`api`]).
//! - [`keyring`], [`nonce_floor`]: managed AEAD keys, durable nonce writers and the
//!   restore floor of design §14.
//! - [`ckks`]: configured CKKS backends (real OpenFHE workers, or the test-only fake).
//! - [`projector`]: the outbox-driven Qdrant projection worker (spec §16).
#![forbid(unsafe_code)]

pub mod admin;
pub mod api;
pub mod app;
pub mod audit;
pub mod auth;
pub mod ckks;
pub mod clock;
pub mod commands;
pub mod compat;
pub mod config;
pub mod error;
pub mod grpc;
pub mod keyring;
pub mod metrics;
pub mod nonce_floor;
pub mod projector;
/// Generated gRPC types (`proto/qdrant_sec/v1/sec.proto`).
#[allow(clippy::all, clippy::pedantic, missing_docs)]
pub mod proto {
    tonic::include_proto!("qdrant_sec.v1");
}
pub mod rest;
pub mod signer;
pub mod sweeper;
pub mod telemetry;

pub use app::{AppState, ServiceBuilder};
pub use commands::{Command, CommandOutput, execute};
pub use config::Config;
