//! qdrant-sec v2 Rust SDK — the reference client implementation (spec §8, design doc §10).
//!
//! Other language bindings wrap this crate; they never re-implement signing, canonical
//! encoding, AEAD envelopes or ORAM recovery (spec §8).
//!
//! - [`SecClient`]: REST client for every `/sec/v1` route with the `sec-protocol` wire DTOs.
//!   A state-changing request is serialized **once** into a [`PreparedRequest`]; every retry
//!   sends the same request id and the same body bytes (spec §11, §15). Transport failures
//!   after a request may have reached the server are `OUTCOME_PENDING`, never an abort
//!   (spec §13.3 (7)).
//! - [`RequestMetaBuilder`]: fresh request nonce, expiry, policy digest of the cached
//!   (verified) manifest and expected revision.
//! - [`Verifier`] / [`AuthorityTrust`]: every manifest, head, receipt, session grant and
//!   export manifest is verified against the service authority key **pinned by the caller**
//!   (trust on first use only when explicitly enabled).
//! - [`OwnerKeys`]: owner signing key, client payload AEAD master and private-index master,
//!   stored in a `0600` key file; [`NonceBudgetStore`] persists the client AEAD usage next to
//!   it; [`PayloadSealer`] seals client payload envelopes.
//! - [`ManifestBuilder`]: manifests of every profile (client-keyed ones owner-signed).
//! - [`records`]: record builders (managed / trusted plaintext, owner-signed CKKS and
//!   client-payload records) and CKKS query authorization.
//! - [`LocalCkksEncryptor`]: client-side CKKS encryption through a local OpenFHE worker in
//!   `--public-only` mode.
//! - [`HeadFreshness`], [`RecordFreshness`]: client-held freshness anchors (whole collections;
//!   client_ckks_storage records).
//! - [`PagedExport`]: verified exports in pages, for collections larger than one response.
//! - [`private`]: [`HttpPrivateTransport`] (the `sec-private-index` transport over REST) and
//!   [`PrivateCollection`], the owner-side private ANN collection with automatic recovery.
#![forbid(unsafe_code)]

mod anchor_file;
pub mod budget;
pub mod ckks;
pub mod client;
pub mod error;
pub mod export;
pub mod freshness;
pub mod head_freshness;
pub mod keys;
pub mod manifest;
pub mod meta;
pub mod payload;
pub mod private;
pub mod records;
mod routes;
pub mod verify;
pub mod views;

pub use budget::NonceBudgetStore;
pub use ckks::{ClientCkksContext, ContextOrigin, LocalCkksEncryptor};
pub use client::{PreparedRequest, RetryPolicy, SecClient, SecClientBuilder};
pub use error::{Result, outcome_unknown};
pub use export::PagedExport;
pub use freshness::{RecordFreshness, owner_version_now};
pub use head_freshness::HeadFreshness;
pub use keys::{CkksSearch, OwnerKeys};
pub use manifest::{
    ManifestBuilder, PrivateParamsBuilder, fit_private_limits, private_index_advice,
    private_window_response_worst_case, private_writeback_worst_case,
};
pub use meta::{RequestMetaBuilder, new_request_id};
pub use payload::PayloadSealer;
pub use private::{
    HttpPrivateTransport, PrivateCollection, PrivateCollectionConfig, PrivateHit, PrivateRecord,
    PrivateRecovery,
};
pub use verify::{AuthorityTrust, Verifier};

pub use sec_protocol::{ErrorCode, SecError};
