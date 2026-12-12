//! Signing client-encrypted CKKS queries for the trusted OpenFHE scoring provider.

use std::fmt;

use data_encoding::BASE64URL_NOPAD;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::Ed25519KeyPair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    CKKS_PROFILE_OPENFHE_128_N16384_D4_SCALE50, CKKS_SCHEME, CkksError, CkksParameters,
    CkksPublicMaterial, validate_vector_name,
};
use crate::aead::{EncryptionError, validate_key_id, validate_resource_key_id};

const SIGNATURE_ALGORITHM: &str = "ed25519";

/// Trusted client configuration for one encrypted vector. Use the empty name for
/// the default vector and the same batch size and public material used for encryption.
#[derive(Clone, Copy)]
pub struct ClientCkksQueryContext<'a> {
    pub collection_id: Uuid,
    pub vector_name: &'a str,
    pub key_id: &'a str,
    pub rk_id: &'a str,
    pub rk_epoch: u64,
    pub parameters: CkksParameters,
    pub public_material: &'a CkksPublicMaterial,
}

impl fmt::Debug for ClientCkksQueryContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCkksQueryContext")
            .finish_non_exhaustive()
    }
}

impl ClientCkksQueryContext<'_> {
    /// Wrap already encrypted OpenFHE bytes in a signed REST `$qdrant_sec_ckks_query`.
    ///
    /// Call once per example and again on every retry. The ciphertext is opaque to
    /// this helper, so the caller must supply its actual context and slot count.
    pub fn sign_encrypted_query(
        &self,
        ciphertext: &[u8],
        slots: usize,
        signing_key_id: &str,
        signing_key: &Ed25519KeyPair,
    ) -> Result<Value, CkksError> {
        self.parameters.validate()?;
        self.parameters
            .validate_pre_encrypted_query_input(ciphertext, slots)?;
        validate_vector_name(self.vector_name)?;
        validate_key_id(self.key_id)?;
        validate_resource_key_id(self.rk_id)?;
        validate_resource_key_id(signing_key_id)?;
        if self.rk_epoch == 0 {
            return Err(CkksError::InvalidContext(
                "rk_epoch must be positive".into(),
            ));
        }

        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| EncryptionError::RandomFailure)?;
        let query_nonce = BASE64URL_NOPAD.encode(&nonce);
        let collection_id = self.collection_id.to_string();
        let context_digest = self.public_material.digest_for(&self.parameters);
        let (message, ciphertext_sha256) = QueryMetadata {
            collection_id: &collection_id,
            vector_name: self.vector_name,
            key_id: self.key_id,
            rk_id: self.rk_id,
            rk_epoch: self.rk_epoch,
            query_nonce: &query_nonce,
            context_digest: &context_digest,
            slots,
        }
        .signature_message(ciphertext, SIGNATURE_ALGORITHM, signing_key_id);
        let signature = signing_key.sign(&message);
        drop(message);

        Ok(json!({
            "$qdrant_sec_ckks_query": {
                "version": 1,
                "scheme": CKKS_SCHEME,
                "security_profile": CKKS_PROFILE_OPENFHE_128_N16384_D4_SCALE50,
                "collection_id": collection_id,
                "vector_name": self.vector_name,
                "key_id": self.key_id,
                "rk_id": self.rk_id,
                "rk_epoch": self.rk_epoch,
                "query_nonce": query_nonce,
                "context_digest": context_digest,
                "slots": slots,
                "ciphertext_sha256": ciphertext_sha256,
                "ciphertext": BASE64URL_NOPAD.encode(ciphertext),
                "signature": {
                    "alg": SIGNATURE_ALGORITHM,
                    "key_id": signing_key_id,
                    "sig": BASE64URL_NOPAD.encode(signature.as_ref()),
                },
            }
        }))
    }
}

/// Canonical v1 bytes for verification and SDK interoperability. This low-level
/// encoder does not validate metadata or generate nonces. Use
/// [`ClientCkksQueryContext::sign_encrypted_query`] to create a request.
#[allow(clippy::too_many_arguments)]
pub fn ckks_client_query_signature_message(
    collection_id: &str,
    vector_name: &str,
    key_id: &str,
    rk_id: &str,
    rk_epoch: u64,
    query_nonce: &str,
    context_digest: &str,
    slots: usize,
    encrypted_query: &[u8],
    signature_alg: &str,
    signature_key_id: &str,
) -> Vec<u8> {
    QueryMetadata {
        collection_id,
        vector_name,
        key_id,
        rk_id,
        rk_epoch,
        query_nonce,
        context_digest,
        slots,
    }
    .signature_message(encrypted_query, signature_alg, signature_key_id)
    .0
}

struct QueryMetadata<'a> {
    collection_id: &'a str,
    vector_name: &'a str,
    key_id: &'a str,
    rk_id: &'a str,
    rk_epoch: u64,
    query_nonce: &'a str,
    context_digest: &'a str,
    slots: usize,
}

impl QueryMetadata<'_> {
    // Compute the digest once for both the signed message and the wire envelope.
    fn signature_message(
        self,
        encrypted_query: &[u8],
        signature_alg: &str,
        signature_key_id: &str,
    ) -> (Vec<u8>, String) {
        fn append_field(message: &mut Vec<u8>, value: &[u8]) {
            message.extend_from_slice(&(value.len() as u64).to_be_bytes());
            message.extend_from_slice(value);
        }

        let ciphertext_sha256 = BASE64URL_NOPAD.encode(&Sha256::digest(encrypted_query));
        let mut message = b"qdrant-sec/client-ckks-query-signature/v1\0".to_vec();
        for value in [
            "1",
            CKKS_SCHEME,
            CKKS_PROFILE_OPENFHE_128_N16384_D4_SCALE50,
            self.collection_id,
            self.vector_name,
            self.key_id,
            self.rk_id,
            &self.rk_epoch.to_string(),
            self.query_nonce,
            self.context_digest,
            &self.slots.to_string(),
            &ciphertext_sha256,
            signature_alg,
            signature_key_id,
        ] {
            append_field(&mut message, value.as_bytes());
        }
        append_field(&mut message, encrypted_query);
        (message, ciphertext_sha256)
    }
}
