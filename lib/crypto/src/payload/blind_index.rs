use std::fmt;

use data_encoding::BASE64URL_NOPAD;
use ring::hmac;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{PayloadEncryptionError, PayloadEncryptionPolicy, SecretKey, validate_resource_key_id};

const BLIND_INDEX_DOMAIN: &str = "qdrant-sec/client-payload-blind-index/v1";

/// Client-owned identifiers for exact matching within a single field and key epoch.
#[derive(Clone, Copy)]
pub struct ClientPayloadBlindIndexContext<'a> {
    pub tenant_id: &'a str,
    pub collection_id: &'a str,
    /// Path of the encrypted plaintext field, distinct from the token's storage path.
    pub field_path: &'a str,
    pub key_id: &'a str,
    pub rk_id: &'a str,
    pub rk_epoch: u64,
}

impl fmt::Debug for ClientPayloadBlindIndexContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientPayloadBlindIndexContext")
            .finish_non_exhaustive()
    }
}

/// Compute a deterministic exact-match token using a dedicated client HMAC key.
///
/// Use a separate key from payload encryption. The token reveals equality of values
/// after Unicode NFC normalization, whitespace trimming and lowercasing.
pub fn client_payload_blind_index_token(
    key: &SecretKey,
    context: ClientPayloadBlindIndexContext<'_>,
    plaintext: &str,
) -> Result<String, PayloadEncryptionError> {
    if context.tenant_id.trim().is_empty() {
        return Err(PayloadEncryptionError::ClientEnvelopeAadMismatch(
            "tenant_id".into(),
        ));
    }
    if !Uuid::parse_str(context.collection_id)
        .is_ok_and(|id| id.to_string() == context.collection_id)
    {
        return Err(PayloadEncryptionError::ClientEnvelopeAadMismatch(
            "collection_id".into(),
        ));
    }
    PayloadEncryptionPolicy::new([context.field_path])?;
    validate_resource_key_id(context.key_id)?;
    validate_resource_key_id(context.rk_id)?;
    if context.rk_epoch == 0 {
        return Err(PayloadEncryptionError::ClientResourceKeyEpochMismatch);
    }

    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    let mut mac = hmac::Context::with_key(&key);
    let nfc = Zeroizing::new(plaintext.nfc().collect::<String>());
    let normalized = Zeroizing::new(nfc.trim().to_lowercase());
    // Stream the v1 message to avoid another copy of the normalized plaintext.
    for field in [
        BLIND_INDEX_DOMAIN,
        "1",
        context.tenant_id,
        context.collection_id,
        context.field_path,
        context.key_id,
        context.rk_id,
        &context.rk_epoch.to_string(),
        normalized.as_str(),
    ] {
        let len = u32::try_from(field.len())
            .map_err(|_| PayloadEncryptionError::MalformedEnvelope("blind index".into()))?;
        mac.update(&len.to_be_bytes());
        mac.update(field.as_bytes());
    }
    Ok(BASE64URL_NOPAD.encode(mac.sign().as_ref()))
}
