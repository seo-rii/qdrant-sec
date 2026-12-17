//! qdrant-sec v2 migration tool (spec §21).
//!
//! Pipeline: [`scroll`] (read a legacy collection by scrolling the legacy REST API or scroll
//! JSON files) → [`inventory`] (providers, keys, contexts, capabilities, verdict) →
//! [`verify`] (legacy envelopes and signatures with `sec_crypto::legacy`) → [`extract`]
//! (owner side / trusted worker: legacy envelopes to verified plaintext) → [`import`]
//! (through `sec-client` into a new v2 collection) → [`validate`] → [`certificate`]
//! (owner-signed migration certificate, spec §21.2 step 7). [`run`] chains the steps.
//!
//! The service operator never transforms client-keyed data (spec §21.1): everything that
//! needs a client key runs here, in the owner's process, with the owner's keys.

#![forbid(unsafe_code)]

pub mod certificate;
pub mod classify;
pub mod descriptor;
pub mod error;
pub mod extract;
pub mod import;
pub mod inventory;
pub mod keys;
pub mod owner;
pub mod plan;
pub mod run;
pub mod scroll;
pub mod validate;
pub mod verify;
