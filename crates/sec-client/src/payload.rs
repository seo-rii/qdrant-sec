//! Client payload AEAD envelopes (client-keyed profiles, spec §9, §18).
//!
//! Key: `HKDF(owner payload master, KdfContext(ClientPayload, collection, incarnation,
//! manifest.key_id, manifest.key_epoch))`. Envelope binding: profile, collection, incarnation,
//! `object = Logical { logical_id, field_path: None }`, key id/epoch, `writer_epoch = 0` and
//! the manifest's context digest. Nonces are random; each one is charged to the durable
//! [`NonceBudgetStore`] **before** use.

use std::fmt;

use sec_crypto::SecretBytes;
use sec_crypto::aead::{AeadKey, Nonce};
use sec_crypto::envelope::{EnvelopeBinding, EnvelopeScope, ObjectRef, SealedEnvelope};
use sec_crypto::kdf::{KdfContext, KdfPurpose, derive_aead_key};
use sec_protocol::ErrorCode;
use sec_protocol::ids::LogicalId;
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::PayloadProtection;
use sec_protocol::wire::SealedEnvelopeWire;

use crate::budget::{BudgetScope, NonceBudgetStore};
use crate::error::{Result, err};
use crate::keys::OwnerKeys;

/// Seals and opens client payload envelopes of one collection.
pub struct PayloadSealer<'a> {
    key: AeadKey,
    manifest: SecurityManifest,
    budget: &'a NonceBudgetStore,
    max_plaintext: u32,
}

impl fmt::Debug for PayloadSealer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PayloadSealer")
            .field("collection_id", &self.manifest.collection_id)
            .finish_non_exhaustive()
    }
}

impl<'a> PayloadSealer<'a> {
    /// The collection must use client payload AEAD.
    pub fn new(
        keys: &OwnerKeys,
        manifest: &SecurityManifest,
        budget: &'a NonceBudgetStore,
    ) -> Result<Self> {
        if manifest.payload_protection != PayloadProtection::ClientAead {
            return Err(err(
                ErrorCode::PolicyMismatch,
                "collection does not use client payload AEAD",
            ));
        }
        if manifest.key_id != *keys.data_key_id() || manifest.key_epoch != keys.data_key_epoch() {
            return Err(err(
                ErrorCode::ContextMismatch,
                "collection key id or epoch does not match the owner keys",
            ));
        }
        let ctx = KdfContext::new(
            KdfPurpose::ClientPayload,
            manifest.collection_id,
            manifest.incarnation_id,
            manifest.key_id.clone(),
            manifest.key_epoch,
        );
        Ok(PayloadSealer {
            key: derive_aead_key(keys.payload_master(), &ctx)?,
            manifest: manifest.clone(),
            budget,
            max_plaintext: manifest.limits.max_record_bytes,
        })
    }

    fn scope(&self) -> BudgetScope {
        BudgetScope {
            collection_id: self.manifest.collection_id,
            incarnation_id: self.manifest.incarnation_id,
            key_id: self.manifest.key_id.clone(),
            key_epoch: self.manifest.key_epoch,
        }
    }

    /// Binding of the envelope of `logical_id`.
    pub fn binding(&self, logical_id: &LogicalId) -> EnvelopeBinding {
        EnvelopeBinding::from_scope(
            EnvelopeScope {
                profile: self.manifest.profile,
                collection_id: self.manifest.collection_id,
                incarnation_id: self.manifest.incarnation_id,
                object: ObjectRef::Logical {
                    logical_id: logical_id.clone(),
                    field_path: None,
                },
                context_digest: self.manifest.context_digest,
            },
            self.manifest.key_id.clone(),
            self.manifest.key_epoch,
            0,
        )
    }

    /// Seal several payloads; one durable budget reservation for the batch.
    pub fn seal_many(&self, items: &[(&LogicalId, &[u8])]) -> Result<Vec<SealedEnvelope>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        self.budget.reserve(&self.scope(), items.len() as u64)?;
        items
            .iter()
            .map(|(id, pt)| {
                Ok(SealedEnvelope::seal(
                    &self.key,
                    self.binding(id),
                    Nonce::random()?,
                    pt,
                    self.max_plaintext,
                )?)
            })
            .collect()
    }

    pub fn seal(&self, logical_id: &LogicalId, plaintext: &[u8]) -> Result<SealedEnvelope> {
        let mut v = self.seal_many(&[(logical_id, plaintext)])?;
        v.pop()
            .ok_or_else(|| err(ErrorCode::Internal, "sealing failed"))
    }

    /// Wire form for `RecordWrite::client_payload`.
    pub fn seal_wire(
        &self,
        logical_id: &LogicalId,
        plaintext: &[u8],
    ) -> Result<SealedEnvelopeWire> {
        Ok(self.seal(logical_id, plaintext)?.to_wire())
    }

    /// Open a wire envelope of `logical_id` (bound to this collection; `CONTEXT_MISMATCH` or
    /// `INTEGRITY_VIOLATION` otherwise).
    pub fn open_wire(
        &self,
        logical_id: &LogicalId,
        wire: &SealedEnvelopeWire,
    ) -> Result<SecretBytes> {
        let scope = EnvelopeScope {
            profile: self.manifest.profile,
            collection_id: self.manifest.collection_id,
            incarnation_id: self.manifest.incarnation_id,
            object: ObjectRef::Logical {
                logical_id: logical_id.clone(),
                field_path: None,
            },
            context_digest: self.manifest.context_digest,
        };
        let env = SealedEnvelope::from_wire(wire, scope, self.max_plaintext)?;
        Ok(env.open_expecting(&self.key, &self.binding(logical_id), self.max_plaintext)?)
    }

    /// Open a self-describing envelope (`SealedEnvelope::to_bytes`, used inside the private
    /// result ORAM) that must belong to `logical_id`.
    pub fn open_bytes(&self, logical_id: &LogicalId, bytes: &[u8]) -> Result<SecretBytes> {
        let env = SealedEnvelope::from_bytes(bytes, self.max_plaintext)?;
        Ok(env.open_expecting(&self.key, &self.binding(logical_id), self.max_plaintext)?)
    }
}
