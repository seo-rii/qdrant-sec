//! Owner-side inputs (spec §21.1: client-keyed data is never re-encrypted with the service
//! operator's authority alone).
//!
//! - [`LegacyClientPayloadOpener`]: the owner's legacy client payload decryption. The legacy
//!   fork never specified the client-side key derivation or AAD of `$qdrant_client_aead`
//!   (porting notes 01 §4), so the owner's own legacy SDK supplies it; the envelope's legacy
//!   signature is verified before it is used.
//! - [`LegacyCkksDecryptor`]: the owner's legacy CKKS secret key (client CKKS) or the old
//!   bridge's trusted re-encryption input (trusted CKKS). Legacy CKKS ciphertexts cannot be
//!   re-bound to a v2 context without one of these.
//! - [`PlaintextSource`]: the owner's plaintext export (vectors and payload fields), which
//!   implements both traits and is the only input for private ORAM rebuilds.
//! - [`CkksEncrypt`]: encryption under the destination CKKS context
//!   ([`sec_client::LocalCkksEncryptor`]).

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use async_trait::async_trait;
use sec_crypto::legacy::payload::LegacyClientPayloadEnvelope;
use sec_protocol::ErrorCode;
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::wire::CkksCiphertextWire;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, err, fail, io, json};

pub const PLAINTEXT_SOURCE_FORMAT: &str = "qdrant-sec-migrate/plaintext-source/v1";
const MAX_SOURCE_FILE: u64 = 4 << 30;

/// Where a legacy CKKS ciphertext came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyCkksKind {
    /// `vector/openfhe-ckks@v1` (trusted bridge; opened by the trusted worker first).
    Trusted,
    /// `vector/client-ckks@v1` (owner key).
    Client,
}

/// A legacy CKKS ciphertext to turn back into a plaintext vector.
#[derive(Debug, Clone)]
pub struct LegacyCkksInput<'a> {
    pub kind: LegacyCkksKind,
    pub crypto_collection_id: &'a str,
    pub point_id: &'a str,
    pub vector_name: &'a str,
    pub context_digest: &'a str,
    pub slots: u64,
    pub ciphertext: &'a [u8],
}

pub trait LegacyClientPayloadOpener: Send + Sync {
    /// Plaintext of a verified legacy client payload envelope.
    fn open(
        &self,
        crypto_collection_id: &str,
        point_id: &str,
        field_path: &str,
        envelope: &LegacyClientPayloadEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>>;
}

pub trait LegacyCkksDecryptor: Send + Sync {
    /// Plaintext vector of a legacy CKKS ciphertext (`slots` values).
    fn decrypt(&self, input: &LegacyCkksInput<'_>) -> Result<Vec<f32>>;
}

/// Encrypt plaintext vectors under the destination collection's CKKS context.
#[async_trait]
pub trait CkksEncrypt: Send + Sync {
    async fn encrypt_for(
        &self,
        manifest: &SecurityManifest,
        vectors: &[Vec<f32>],
    ) -> Result<Vec<CkksCiphertextWire>>;
}

#[async_trait]
impl CkksEncrypt for sec_client::LocalCkksEncryptor {
    async fn encrypt_for(
        &self,
        manifest: &SecurityManifest,
        vectors: &[Vec<f32>],
    ) -> Result<Vec<CkksCiphertextWire>> {
        sec_client::LocalCkksEncryptor::encrypt_for(self, manifest, vectors).await
    }
}

/// The checkpoint of a legacy private collection the plaintext export was taken at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyCheckpointRef {
    pub hnsw_index_epoch: u64,
    pub hnsw_root_hash: String,
    #[serde(default)]
    pub result_index_epoch: Option<u64>,
    #[serde(default)]
    pub result_root_hash: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaintextRecord {
    /// Legacy point id as a string (decimal or UUID).
    pub id: String,
    #[serde(default)]
    pub vector: Option<Vec<f32>>,
    /// field path -> plaintext.
    #[serde(default)]
    pub payload: BTreeMap<String, String>,
}

impl fmt::Debug for PlaintextRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlaintextRecord")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Drop for PlaintextRecord {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.payload.values_mut() {
            v.zeroize();
        }
        if let Some(v) = &mut self.vector {
            v.zeroize();
        }
    }
}

/// The owner's plaintext export.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaintextSource {
    pub format: String,
    /// Legacy crypto collection id the export belongs to.
    pub crypto_collection_id: String,
    /// Private collections: the legacy checkpoint the export reflects.
    #[serde(default)]
    pub checkpoint: Option<LegacyCheckpointRef>,
    pub records: Vec<PlaintextRecord>,
    #[serde(skip)]
    index: BTreeMap<String, usize>,
}

impl fmt::Debug for PlaintextSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlaintextSource")
            .field("crypto_collection_id", &self.crypto_collection_id)
            .field("records", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl PlaintextSource {
    pub fn new(
        crypto_collection_id: impl Into<String>,
        checkpoint: Option<LegacyCheckpointRef>,
        records: Vec<PlaintextRecord>,
    ) -> Result<Self> {
        let mut s = PlaintextSource {
            format: PLAINTEXT_SOURCE_FORMAT.into(),
            crypto_collection_id: crypto_collection_id.into(),
            checkpoint,
            records,
            index: BTreeMap::new(),
        };
        s.build_index()?;
        Ok(s)
    }

    fn build_index(&mut self) -> Result<()> {
        self.index.clear();
        for (i, r) in self.records.iter().enumerate() {
            if self.index.insert(r.id.clone(), i).is_some() {
                return fail(
                    ErrorCode::InvalidArgument,
                    format!("plaintext source lists point {} twice", r.id),
                );
            }
        }
        Ok(())
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let mut s: Self = serde_json::from_slice(bytes).map_err(json("plaintext source"))?;
        if s.format != PLAINTEXT_SOURCE_FORMAT {
            return fail(
                ErrorCode::InvalidArgument,
                "unsupported plaintext source format",
            );
        }
        s.build_index()?;
        Ok(s)
    }

    /// Load an owner plaintext export (must not be group/other readable).
    pub fn load(path: &Path) -> Result<Self> {
        crate::keys::check_private_file(path)?;
        if fs_err::metadata(path).map_err(io)?.len() > MAX_SOURCE_FILE {
            return fail(ErrorCode::LimitExceeded, "plaintext source too large");
        }
        let bytes = Zeroizing::new(fs_err::read(path).map_err(io)?);
        Self::from_json(&bytes)
    }

    pub fn record(&self, id: &str) -> Option<&PlaintextRecord> {
        self.index.get(id).map(|i| &self.records[*i])
    }

    fn check_collection(&self, c: &str) -> Result<()> {
        if self.crypto_collection_id != c {
            return fail(
                ErrorCode::ContextMismatch,
                "plaintext source belongs to another legacy collection",
            );
        }
        Ok(())
    }
}

impl LegacyClientPayloadOpener for PlaintextSource {
    fn open(
        &self,
        crypto_collection_id: &str,
        point_id: &str,
        field_path: &str,
        _envelope: &LegacyClientPayloadEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check_collection(crypto_collection_id)?;
        let v = self
            .record(point_id)
            .and_then(|r| r.payload.get(field_path))
            .ok_or_else(|| {
                err(
                    ErrorCode::NotFound,
                    format!("plaintext source lacks point {point_id} field {field_path}"),
                )
            })?;
        Ok(Zeroizing::new(v.as_bytes().to_vec()))
    }
}

impl LegacyCkksDecryptor for PlaintextSource {
    fn decrypt(&self, input: &LegacyCkksInput<'_>) -> Result<Vec<f32>> {
        self.check_collection(input.crypto_collection_id)?;
        let v = self
            .record(input.point_id)
            .and_then(|r| r.vector.clone())
            .ok_or_else(|| {
                err(
                    ErrorCode::NotFound,
                    format!(
                        "plaintext source lacks the vector of point {}",
                        input.point_id
                    ),
                )
            })?;
        if v.len() as u64 != input.slots {
            return fail(
                ErrorCode::ContextMismatch,
                format!(
                    "plaintext vector of point {} does not match the legacy slot count",
                    input.point_id
                ),
            );
        }
        Ok(v)
    }
}
