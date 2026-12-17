//! Legacy client payload AEAD envelope (`$qdrant_client_aead`), its signature message and the
//! client blind-index token (notes 01 §2, §4).
//!
//! The legacy server never decrypted client payloads: the client-side key derivation and AAD
//! were never specified, so only the envelope format, validation and signature are ported.

use ring::hmac;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use super::ckks::LegacySignatureRef;
use super::encoding::{LegacyWriter, b64_decode_bounded, b64_decode_exact};
use super::verify_ed25519;
use crate::{CryptoError, Result};

pub const CLIENT_PAYLOAD_MARKER: &str = "$qdrant_client_aead";
pub const CLIENT_PAYLOAD_SIGNATURE_DOMAIN: &str = "qdrant-sec/client-payload-signature/v1";
pub const CLIENT_PAYLOAD_KDF_DOMAIN: &str = "qdrant-sec/client-payload-text/v1";
pub const BLIND_INDEX_DOMAIN: &str = "qdrant-sec/client-payload-blind-index/v1";
pub const BLIND_INDEX_NORMALIZATION: &str = "unicode-nfc-trim-lowercase-v1";
/// Decoded ciphertext upper bound (1 MiB).
pub const MAX_CLIENT_PAYLOAD_CIPHERTEXT: usize = 1 << 20;

fn default_schema_version() -> u16 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyClientPayloadAad {
    pub collection_id: String,
    pub point_id: String,
    pub field_path: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyBlindIndex {
    pub field_path: String,
    pub token: String,
}

/// `{"$qdrant_client_aead": {...}}` body (legacy `payload.rs`, field order preserved).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyClientPayloadEnvelope {
    pub version: u16,
    pub kind: String,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rk_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rk_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_domain: Option<String>,
    pub aad: LegacyClientPayloadAad,
    pub nonce: String,
    pub ciphertext: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_indexes: Vec<LegacyBlindIndex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<LegacySignatureRef>,
}

/// What the legacy server required of a client payload envelope at write time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyClientPayloadExpectation<'a> {
    pub collection_id: &'a str,
    pub point_id: &'a str,
    pub field_path: &'a str,
    pub min_rk_epoch: u64,
    pub max_rk_epoch: u64,
    pub signature_key_id: &'a str,
}

impl LegacyClientPayloadEnvelope {
    /// Parse a JSON value that must be exactly `{"$qdrant_client_aead": {...}}`.
    pub fn from_marker_value(value: &serde_json::Value) -> Result<Self> {
        let obj = value
            .as_object()
            .filter(|o| o.len() == 1)
            .ok_or(CryptoError::InvalidInput("not a client payload marker"))?;
        let inner = obj
            .get(CLIENT_PAYLOAD_MARKER)
            .ok_or(CryptoError::InvalidInput("not a client payload marker"))?;
        serde_json::from_value(inner.clone())
            .map_err(|_| CryptoError::InvalidInput("malformed client payload envelope"))
    }

    /// Family A signature message (`client_payload_signature_message_for_envelope`).
    /// Blind indexes are sorted by `(field_path, token)` bytewise; the signature value itself
    /// is never part of the message.
    pub fn signature_message(&self) -> Vec<u8> {
        let mut w = LegacyWriter::family_a(CLIENT_PAYLOAD_SIGNATURE_DOMAIN);
        w.u16(self.version)
            .str(&self.kind)
            .str(&self.algorithm)
            .opt_str(self.key_id.as_deref())
            .opt_str(self.rk_id.as_deref())
            .opt_u64(self.rk_epoch)
            .opt_str(self.kdf_domain.as_deref())
            .str(&self.aad.collection_id)
            .str(&self.aad.point_id)
            .str(&self.aad.field_path)
            .u16(self.aad.schema_version);
        let mut bi: Vec<&LegacyBlindIndex> = self.blind_indexes.iter().collect();
        bi.sort_by(|a, b| {
            (a.field_path.as_bytes(), a.token.as_bytes())
                .cmp(&(b.field_path.as_bytes(), b.token.as_bytes()))
        });
        w.u32(u32::try_from(bi.len()).expect("blind index count fits u32"));
        for b in bi {
            w.str(&b.field_path).str(&b.token);
        }
        w.str(&self.nonce).str(&self.ciphertext);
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

    /// Legacy server-side validation (`payload.rs:1188-1305`) followed by signature
    /// verification with the owner's public key.
    pub fn validate(
        &self,
        expect: &LegacyClientPayloadExpectation<'_>,
        public_key: &[u8],
    ) -> Result<()> {
        if self.version != 1 || self.kind != "payload_text" || self.algorithm != "AES-256-GCM" {
            return Err(CryptoError::InvalidInput(
                "unsupported client payload envelope",
            ));
        }
        let epoch = match (&self.rk_id, self.rk_epoch) {
            (Some(_), Some(e)) => e,
            _ => {
                return Err(CryptoError::InvalidInput(
                    "client payload envelope lacks key metadata",
                ));
            }
        };
        if epoch < expect.min_rk_epoch || epoch > expect.max_rk_epoch {
            return Err(CryptoError::ContextMismatch(
                "client payload key epoch outside policy",
            ));
        }
        if self.kdf_domain.as_deref() != Some(CLIENT_PAYLOAD_KDF_DOMAIN) {
            return Err(CryptoError::InvalidInput(
                "unsupported client payload KDF domain",
            ));
        }
        if self.aad.collection_id != expect.collection_id
            || self.aad.point_id != expect.point_id
            || self.aad.field_path != expect.field_path
            || self.aad.schema_version != 1
        {
            return Err(CryptoError::ContextMismatch(
                "client payload AAD does not match write context",
            ));
        }
        b64_decode_exact(&self.nonce, 12)?;
        b64_decode_bounded(&self.ciphertext, 16, MAX_CLIENT_PAYLOAD_CIPHERTEXT)?;
        let mut seen = std::collections::HashSet::new();
        for b in &self.blind_indexes {
            b64_decode_exact(&b.token, 32)?;
            if !seen.insert(b.field_path.as_str()) {
                return Err(CryptoError::InvalidInput("duplicate blind index field"));
            }
        }
        let sig = self
            .signature
            .as_ref()
            .ok_or(CryptoError::SignatureInvalid)?;
        if sig.alg != super::ED25519 || sig.key_id != expect.signature_key_id {
            return Err(CryptoError::SignatureInvalid);
        }
        let sig_bytes =
            b64_decode_exact(&sig.sig, 64).map_err(|_| CryptoError::SignatureInvalid)?;
        verify_ed25519(public_key, &self.signature_message(), &sig_bytes)
    }
}

/// NFC, then trim Unicode `White_Space`, then full Unicode lowercase
/// (`unicode-nfc-trim-lowercase-v1`; the legacy test omitted NFC, which is identical for the
/// ASCII fixture).
pub fn normalize_blind_index_plaintext(plaintext: &str) -> String {
    let nfc: String = plaintext.nfc().collect();
    nfc.trim().to_lowercase()
}

/// Inputs of a legacy blind-index token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyBlindIndexInput<'a> {
    pub version: u32,
    pub tenant_id: &'a str,
    pub collection_id: &'a str,
    pub field_path: &'a str,
    pub key_id: &'a str,
    pub rk_id: &'a str,
    pub rk_epoch: u64,
}

/// Family A token message; numbers as decimal strings; plaintext normalized first.
pub fn blind_index_message(input: &LegacyBlindIndexInput<'_>, plaintext: &str) -> Vec<u8> {
    let mut w = LegacyWriter::family_a(BLIND_INDEX_DOMAIN);
    w.str(input.version.to_string())
        .str(input.tenant_id)
        .str(input.collection_id)
        .str(input.field_path)
        .str(input.key_id)
        .str(input.rk_id)
        .str(input.rk_epoch.to_string())
        .str(normalize_blind_index_plaintext(plaintext));
    w.finish()
}

/// `HMAC-SHA256(blind_index_key, message)`.
pub fn blind_index_token(
    key: &[u8; 32],
    input: &LegacyBlindIndexInput<'_>,
    plaintext: &str,
) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, &blind_index_message(input, plaintext));
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_applies_nfc_trim_lowercase() {
        // Decomposed "Ångström" with surrounding Unicode whitespace (NBSP is White_Space).
        let input = "\u{00a0} A\u{030a}ngstro\u{0308}m\t";
        assert_eq!(
            normalize_blind_index_plaintext(input),
            "\u{00e5}ngstr\u{00f6}m"
        );
        assert_eq!(
            normalize_blind_index_plaintext(" Hello World "),
            "hello world"
        );
        // Precomposed and decomposed inputs give the same token.
        let inp = LegacyBlindIndexInput {
            version: 1,
            tenant_id: "t",
            collection_id: "c",
            field_path: "f",
            key_id: "k",
            rk_id: "r",
            rk_epoch: 1,
        };
        assert_eq!(
            blind_index_token(&[1; 32], &inp, "\u{00c5}NGSTR\u{00d6}M"),
            blind_index_token(&[1; 32], &inp, "A\u{030a}ngstro\u{0308}m")
        );
    }

    #[test]
    fn marker_must_be_only_key() {
        let env = serde_json::json!({
            "version": 1, "kind": "payload_text", "algorithm": "AES-256-GCM",
            "aad": {"collection_id": "c", "point_id": "p", "field_path": "f"},
            "nonce": "AAAAAAAAAAAAAAAA", "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA"
        });
        let ok = serde_json::json!({ CLIENT_PAYLOAD_MARKER: env.clone() });
        let parsed = LegacyClientPayloadEnvelope::from_marker_value(&ok).unwrap();
        assert_eq!(parsed.aad.schema_version, 1);
        let two = serde_json::json!({ CLIENT_PAYLOAD_MARKER: env.clone(), "x": 1 });
        assert!(LegacyClientPayloadEnvelope::from_marker_value(&two).is_err());
        let mut unknown = env.clone();
        unknown["extra"] = serde_json::json!(1);
        assert!(
            LegacyClientPayloadEnvelope::from_marker_value(
                &serde_json::json!({ CLIENT_PAYLOAD_MARKER: unknown })
            )
            .is_err()
        );
    }
}
