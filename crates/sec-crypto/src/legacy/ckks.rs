//! Legacy CKKS client query signature (family C), client CKKS vector signature (family A) and
//! the OpenFHE public-material digest (notes 01 §1, §3).

use serde::{Deserialize, Serialize};

use super::encoding::{LegacyWriter, b64_decode_exact, sha256_b64};
use super::verify_ed25519;
use crate::{CryptoError, Result};

pub const CKKS_QUERY_SIGNATURE_DOMAIN: &str = "qdrant-sec/client-ckks-query-signature/v1";
pub const CKKS_VECTOR_SIGNATURE_DOMAIN: &str = "qdrant-sec/client-ckks-vector-signature/v1";
pub const OPENFHE_CONTEXT_DIGEST_DOMAIN: &str = "qdrant-sec-openfhe-context-v1";

/// Inputs of `ckks_client_query_signature_message()` (legacy `src/common/crypto.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyCkksQuery {
    pub scheme: String,
    pub security_profile: String,
    pub collection_id: String,
    pub vector_name: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    /// b64url string (16 chars → 12 bytes).
    pub query_nonce: String,
    pub context_digest: String,
    pub slots: u64,
    /// Raw ciphertext bytes.
    pub ciphertext: Vec<u8>,
    pub signature_alg: String,
    pub signature_key_id: String,
}

impl LegacyCkksQuery {
    /// Family C message. Version is the hard-coded string `"1"`; the ciphertext SHA-256 is
    /// recomputed (never taken from the request); the raw ciphertext is appended last.
    pub fn signature_message(&self) -> Vec<u8> {
        let mut w = LegacyWriter::family_c(CKKS_QUERY_SIGNATURE_DOMAIN);
        w.str("1")
            .str(&self.scheme)
            .str(&self.security_profile)
            .str(&self.collection_id)
            .str(&self.vector_name)
            .str(&self.key_id)
            .str(&self.rk_id)
            .str(self.rk_epoch.to_string())
            .str(&self.query_nonce)
            .str(&self.context_digest)
            .str(self.slots.to_string())
            .str(sha256_b64(&self.ciphertext))
            .str(&self.signature_alg)
            .str(&self.signature_key_id)
            .str(&self.ciphertext);
        w.finish()
    }

    /// Legacy verifier: nonce shape, algorithm, then Ed25519.
    pub fn verify(&self, public_key: &[u8], signature: &[u8]) -> Result<()> {
        b64_decode_exact(&self.query_nonce, 12)
            .map_err(|_| CryptoError::InvalidInput("invalid query nonce"))?;
        if self.signature_alg != super::ED25519 {
            return Err(CryptoError::SignatureInvalid);
        }
        verify_ed25519(public_key, &self.signature_message(), signature)
    }
}

/// Signature reference embedded in legacy client envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacySignatureRef {
    pub alg: String,
    pub key_id: String,
    /// b64url, 86 chars (64 bytes).
    pub sig: String,
}

/// `$qdrant_sec_client_ckks_vector` envelope (legacy `lib/crypto/src/vector.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyClientCkksVector {
    pub version: u8,
    pub scheme: String,
    pub security_profile: String,
    pub collection_id: String,
    pub point_id: String,
    pub vector_name: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    pub context_digest: String,
    pub slots: u64,
    pub ciphertext_sha256: String,
    /// b64url string; the message signs the string, not the decoded bytes.
    pub ciphertext: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<LegacySignatureRef>,
}

impl LegacyClientCkksVector {
    /// Family A message (`client_ckks_vector_signature_message_for_envelope`).
    pub fn signature_message(&self) -> Vec<u8> {
        let mut w = LegacyWriter::family_a(CKKS_VECTOR_SIGNATURE_DOMAIN);
        w.u8(self.version)
            .str(&self.scheme)
            .str(&self.security_profile)
            .str(&self.collection_id)
            .str(&self.point_id)
            .str(&self.vector_name)
            .str(&self.key_id)
            .str(&self.rk_id)
            .u64(self.rk_epoch)
            .str(&self.context_digest)
            .u64(self.slots)
            .str(&self.ciphertext_sha256)
            .str(&self.ciphertext);
        match &self.signature {
            Some(s) => {
                w.str(&s.alg).str(&s.key_id);
            }
            None => {
                w.u32(0).u32(0);
            }
        }
        w.finish()
    }

    /// Legacy runtime checks: digests are 32-byte b64url, the ciphertext digest matches the
    /// decoded ciphertext, the signature is present/Ed25519 and verifies.
    pub fn verify(&self, public_key: &[u8], expected_signature_key_id: &str) -> Result<()> {
        b64_decode_exact(&self.context_digest, 32)?;
        let ct = super::encoding::b64_decode(&self.ciphertext)?;
        if sha256_b64(&ct) != self.ciphertext_sha256 {
            return Err(CryptoError::IntegrityViolation(
                "ciphertext digest mismatch",
            ));
        }
        let sig = self
            .signature
            .as_ref()
            .ok_or(CryptoError::SignatureInvalid)?;
        if sig.alg != super::ED25519 || sig.key_id != expected_signature_key_id {
            return Err(CryptoError::SignatureInvalid);
        }
        let sig_bytes =
            b64_decode_exact(&sig.sig, 64).map_err(|_| CryptoError::SignatureInvalid)?;
        verify_ed25519(public_key, &self.signature_message(), &sig_bytes)
    }
}

/// Parameters of the legacy OpenFHE context digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyCkksContextParams {
    pub poly_modulus_degree: u32,
    pub multiplicative_depth: u32,
    pub scaling_mod_size: u32,
    pub first_mod_size: u32,
    pub batch_size: u32,
}

/// `b64url(SHA-256("qdrant-sec-openfhe-context-v1" || params u32be… || u64-len crypto_context ||
/// u64-len public_key))` (`CkksPublicMaterial::digest_for`).
pub fn openfhe_context_digest(
    params: &LegacyCkksContextParams,
    crypto_context: &[u8],
    public_key: &[u8],
) -> String {
    let mut w = LegacyWriter::family_a_bare();
    w.raw(OPENFHE_CONTEXT_DIGEST_DOMAIN.as_bytes())
        .u32(params.poly_modulus_degree)
        .u32(params.multiplicative_depth)
        .u32(params.scaling_mod_size)
        .u32(params.first_mod_size)
        .u32(params.batch_size)
        .u64(crypto_context.len() as u64)
        .raw(crypto_context)
        .u64(public_key.len() as u64)
        .raw(public_key);
    sha256_b64(w.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_digest_layout() {
        let p = LegacyCkksContextParams {
            poly_modulus_degree: 16384,
            multiplicative_depth: 4,
            scaling_mod_size: 50,
            first_mod_size: 60,
            batch_size: 8192,
        };
        let mut manual = OPENFHE_CONTEXT_DIGEST_DOMAIN.as_bytes().to_vec();
        for v in [16384u32, 4, 50, 60, 8192] {
            manual.extend_from_slice(&v.to_be_bytes());
        }
        manual.extend_from_slice(&2u64.to_be_bytes());
        manual.extend_from_slice(b"cc");
        manual.extend_from_slice(&1u64.to_be_bytes());
        manual.extend_from_slice(b"k");
        assert_eq!(openfhe_context_digest(&p, b"cc", b"k"), sha256_b64(&manual));
    }
}
