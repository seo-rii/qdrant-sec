//! Legacy server-managed AEAD envelope (`$qdrant_sec`) — open only (notes 01 §6).
//!
//! ```text
//! data key = HKDF-SHA256(salt = "qdrant-sec-aead-master-key-v1", IKM = resource key,
//!                        info = purpose domain bytes)                         (derive_subkey)
//! AAD = u32-str each of ["qdrant-sec", aad_version, purpose, collection, point_id|"",
//!                        field_path|"", vector_name|"", algorithm, key_id,
//!                        material_fingerprint, nonce_b64_string]
//!       [aad_version == "v2": u32-str rk_id, u32-str decimal(rk_epoch)]
//!       u8 envelope.version
//!       u32-len suffix || suffix
//! aad_version = "v1" iff rk_id == "" and rk_epoch is None, else "v2"
//! payload suffix = u32-str kind || u16be schema_version || u64be encryption_epoch
//! ckks suffix    = u8 1 || u32-str "openfhe-ckks"
//! ```
//!
//! `sec-migrate` uses this to decrypt legacy managed payloads with the old resource keys and
//! re-encrypt them under v2 envelopes. There is deliberately no legacy *seal* function.

use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::encoding::{LegacyWriter, b64_decode_bounded, b64_decode_exact};
use crate::aead::{self, AeadKey, Nonce};
use crate::{CryptoError, Result, SecretBytes, SecretKey32};

pub const PAYLOAD_MARKER: &str = "$qdrant_sec";
pub const HKDF_SALT: &[u8] = b"qdrant-sec-aead-master-key-v1";
pub const HKDF_CONTEXT_INFO_DOMAIN: &[u8] = b"qdrant-sec/hkdf-context-info/v1";
pub const PAYLOAD_TEXT_DOMAIN: &str = "qdrant-sec/payload-text/v1";
pub const METADATA_VALUE_DOMAIN: &str = "qdrant-sec/metadata-value/v1";
pub const VECTOR_ENVELOPE_DOMAIN: &str = "qdrant-sec/vector-envelope/v1";
pub const ALGORITHM: &str = "AES-256-GCM";
/// Legacy plaintext bound: 16 MiB − 16.
pub const MAX_PLAINTEXT: usize = (16 << 20) - 16;

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf(ikm: &[u8], info: &[u8]) -> Result<SecretKey32> {
    let prk = Salt::new(HKDF_SHA256, HKDF_SALT).extract(ikm);
    let parts = [info];
    let okm = prk
        .expand(&parts, Len32)
        .map_err(|_| CryptoError::Internal)?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(&mut out[..]).map_err(|_| CryptoError::Internal)?;
    Ok(SecretKey32::from_bytes(*out))
}

/// `SecretKey::derive_subkey(domain)`: info = raw domain bytes.
pub fn derive_subkey(resource_key: &SecretKey32, domain: &str) -> Result<SecretKey32> {
    hkdf(resource_key.expose(), domain.as_bytes())
}

/// `derive_subkey_with_context(domain, context_domain, fields)`: info = u64-len-prefixed
/// [`HKDF_CONTEXT_INFO_DOMAIN`, domain, context_domain, fields...].
pub fn derive_subkey_with_context(
    resource_key: &SecretKey32,
    domain: &str,
    context_domain: &str,
    fields: &[&[u8]],
) -> Result<SecretKey32> {
    let mut info = Vec::new();
    for part in [
        HKDF_CONTEXT_INFO_DOMAIN,
        domain.as_bytes(),
        context_domain.as_bytes(),
    ]
    .into_iter()
    .chain(fields.iter().copied())
    {
        info.extend_from_slice(&(part.len() as u64).to_be_bytes());
        info.extend_from_slice(part);
    }
    hkdf(resource_key.expose(), &info)
}

/// `EncryptedEnvelope` (legacy `aead.rs`, field order preserved).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyEncryptedEnvelope {
    pub version: u8,
    pub algorithm: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub material_fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rk_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rk_epoch: Option<u64>,
    pub nonce: String,
    pub ciphertext: String,
}

fn default_schema_version() -> u16 {
    1
}

/// `{"$qdrant_sec": {kind, schema_version, encryption_epoch, envelope}}` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyStoredPayload {
    pub kind: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u16,
    #[serde(default)]
    pub encryption_epoch: u64,
    pub envelope: LegacyEncryptedEnvelope,
}

impl LegacyStoredPayload {
    /// Parse a JSON value that must be exactly `{"$qdrant_sec": {...}}`.
    pub fn from_marker_value(value: &serde_json::Value) -> Result<Self> {
        let obj = value
            .as_object()
            .filter(|o| o.len() == 1)
            .ok_or(CryptoError::InvalidInput("not a managed payload marker"))?;
        let inner = obj
            .get(PAYLOAD_MARKER)
            .ok_or(CryptoError::InvalidInput("not a managed payload marker"))?;
        serde_json::from_value(inner.clone())
            .map_err(|_| CryptoError::InvalidInput("malformed managed payload envelope"))
    }
}

/// Legacy AAD purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyPurpose {
    PayloadText,
    MetadataValue,
    CkksVector,
}

impl LegacyPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            LegacyPurpose::PayloadText => "payload_text",
            LegacyPurpose::MetadataValue => "metadata_value",
            LegacyPurpose::CkksVector => "ckks_vector",
        }
    }

    pub fn kdf_domain(self) -> &'static str {
        match self {
            LegacyPurpose::PayloadText => PAYLOAD_TEXT_DOMAIN,
            LegacyPurpose::MetadataValue => METADATA_VALUE_DOMAIN,
            LegacyPurpose::CkksVector => VECTOR_ENVELOPE_DOMAIN,
        }
    }

    fn from_kind(kind: &str) -> Result<Self> {
        match kind {
            "payload_text" => Ok(LegacyPurpose::PayloadText),
            "metadata_value" => Ok(LegacyPurpose::MetadataValue),
            _ => Err(CryptoError::InvalidInput(
                "unsupported managed payload kind",
            )),
        }
    }
}

/// Where a legacy envelope lived. Payloads use `field_path`, CKKS vectors `vector_name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyAadContext<'a> {
    pub purpose: LegacyPurpose,
    /// Collection crypto id (stable UUID string), not the display name.
    pub collection: &'a str,
    pub point_id: &'a str,
    pub field_path: &'a str,
    pub vector_name: &'a str,
}

/// `EncryptionContext::aad_bytes_with_suffix`.
pub fn envelope_aad(
    ctx: &LegacyAadContext<'_>,
    env: &LegacyEncryptedEnvelope,
    suffix: &[u8],
) -> Vec<u8> {
    let v2 = !(env.rk_id.is_empty() && env.rk_epoch.is_none());
    let mut w = LegacyWriter::family_a_bare();
    w.str("qdrant-sec")
        .str(if v2 { "v2" } else { "v1" })
        .str(ctx.purpose.as_str())
        .str(ctx.collection)
        .str(ctx.point_id)
        .str(ctx.field_path)
        .str(ctx.vector_name)
        .str(&env.algorithm)
        .str(&env.key_id)
        .str(&env.material_fingerprint)
        .str(&env.nonce);
    if v2 {
        w.str(&env.rk_id)
            .str(env.rk_epoch.map(|e| e.to_string()).unwrap_or_default());
    }
    w.u8(env.version).str(suffix);
    w.finish()
}

/// Suffix of payload/metadata envelopes (`payload_metadata_aad`).
pub fn payload_suffix(kind: &str, schema_version: u16, encryption_epoch: u64) -> Vec<u8> {
    let mut w = LegacyWriter::family_a_bare();
    w.str(kind).u16(schema_version).u64(encryption_epoch);
    w.finish()
}

/// Suffix of CKKS vector envelopes (`vector_metadata_aad`).
pub fn ckks_vector_suffix() -> Vec<u8> {
    let mut w = LegacyWriter::family_a_bare();
    w.u8(1).str("openfhe-ckks");
    w.finish()
}

/// Decrypt one legacy envelope with an already derived data key (`AeadCipher::decrypt` +
/// suffix). Validates the header shape and bounds the ciphertext before decoding it.
pub fn open_envelope(
    data_key: &SecretKey32,
    ctx: &LegacyAadContext<'_>,
    env: &LegacyEncryptedEnvelope,
    suffix: &[u8],
) -> Result<SecretBytes> {
    if env.version != 1 || env.algorithm != ALGORITHM {
        return Err(CryptoError::InvalidInput("unsupported legacy envelope"));
    }
    if env.rk_id.is_empty() != env.rk_epoch.is_none() {
        return Err(CryptoError::InvalidInput(
            "legacy envelope key metadata incomplete",
        ));
    }
    if env.key_id.is_empty() {
        return Err(CryptoError::InvalidInput("legacy envelope lacks key id"));
    }
    let nonce = Nonce::from_slice(&b64_decode_exact(&env.nonce, 12)?)?;
    let ct = b64_decode_bounded(
        &env.ciphertext,
        aead::TAG_LEN,
        MAX_PLAINTEXT + aead::TAG_LEN,
    )?;
    aead::open(
        &AeadKey::from_bytes(*data_key.expose()),
        &nonce,
        &envelope_aad(ctx, env, suffix),
        &ct,
    )
}

/// Decrypt a stored `$qdrant_sec` payload/metadata value with the legacy resource key.
///
/// `expected_encryption_epoch`/`expected_schema_version` mirror the legacy decryptor, which
/// rejects a stale envelope before opening it (`payload.rs:953-964`); pass `None` to accept
/// whatever the envelope declares (migration reads every historical epoch).
pub fn open_stored_payload(
    resource_key: &SecretKey32,
    stored: &LegacyStoredPayload,
    collection: &str,
    point_id: &str,
    field_path: &str,
    expected_encryption_epoch: Option<u64>,
    expected_schema_version: Option<u16>,
) -> Result<SecretBytes> {
    if expected_encryption_epoch.is_some_and(|e| e != stored.encryption_epoch)
        || expected_schema_version.is_some_and(|v| v != stored.schema_version)
    {
        return Err(CryptoError::ContextMismatch(
            "legacy envelope epoch mismatch",
        ));
    }
    let purpose = LegacyPurpose::from_kind(&stored.kind)?;
    let data_key = derive_subkey(resource_key, purpose.kdf_domain())?;
    let ctx = LegacyAadContext {
        purpose,
        collection,
        point_id,
        field_path,
        vector_name: "",
    };
    let suffix = payload_suffix(&stored.kind, stored.schema_version, stored.encryption_epoch);
    open_envelope(&data_key, &ctx, &stored.envelope, &suffix)
}

/// Decrypt a legacy server CKKS vector envelope (`EncryptedCkksVector.envelope`). Returns the
/// JSON plaintext of `VerifiedCkksVector`.
pub fn open_ckks_vector(
    resource_key: &SecretKey32,
    env: &LegacyEncryptedEnvelope,
    collection: &str,
    point_id: &str,
    vector_name: &str,
) -> Result<SecretBytes> {
    let data_key = derive_subkey(resource_key, VECTOR_ENVELOPE_DOMAIN)?;
    let ctx = LegacyAadContext {
        purpose: LegacyPurpose::CkksVector,
        collection,
        point_id,
        field_path: "",
        vector_name,
    };
    open_envelope(&data_key, &ctx, env, &ckks_vector_suffix())
}
