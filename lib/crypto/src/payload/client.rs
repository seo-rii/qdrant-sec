//! Client-only encryption and authenticated reads of raw `$qdrant_client_aead` values.

use std::fmt;
use std::sync::Arc;

use data_encoding::BASE64URL_NOPAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::Ed25519KeyPair;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    CLIENT_ENCRYPTED_PAYLOAD_MARKER, CLIENT_PAYLOAD_ALGORITHM, CLIENT_PAYLOAD_CIPHERTEXT_MAX_BYTES,
    CLIENT_PAYLOAD_KDF_DOMAIN, CLIENT_PAYLOAD_SIGNATURE_ALGORITHM, CRYPTO_SCHEMA_VERSION,
    ClientPayloadAad, ClientPayloadBlindIndexBinding, ClientPayloadEnvelope,
    ClientPayloadSignature, ClientPayloadSignatureVerification, ClientPayloadValidationContext,
    PAYLOAD_TEXT_ENVELOPE_KIND, PayloadEncryptionError, PayloadEncryptionPolicy,
    client_payload_message_prefix, client_payload_signature_message_for_envelope,
    push_client_payload_signer, validate_client_payload_blind_indexes,
    validate_client_payload_value_inner,
};
use crate::aead::{
    AeadInvocationBudget, EncryptionError, SecretKey, shared_aead_invocation_budget,
    validate_resource_key_id,
};

const CLIENT_PAYLOAD_KEY_CONTEXT: &[u8] = b"qdrant-sec/client-payload-key/v1";
const CLIENT_PAYLOAD_AAD_DOMAIN: &str = "qdrant-sec/client-payload-aad/v1";

/// Client-side payload key for one persisted collection UUID and resource-key epoch.
///
/// Keep this cipher, the resource key and the signing key outside the Qdrant server.
/// The collection write guard requires `key_id` and `rk_id` to be identical.
pub struct ClientPayloadCipher {
    collection_id: String,
    key_id: String,
    rk_epoch: u64,
    key: SecretKey,
    invocations: Arc<AeadInvocationBudget>,
}

impl fmt::Debug for ClientPayloadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientPayloadCipher")
            .finish_non_exhaustive()
    }
}

impl ClientPayloadCipher {
    /// Pin the trusted collection and key metadata before processing any server response.
    pub fn new(
        collection_id: Uuid,
        key_id: &str,
        rk_epoch: u64,
        resource_key: &SecretKey,
    ) -> Result<Self, PayloadEncryptionError> {
        validate_resource_key_id(key_id)?;
        if rk_epoch == 0 {
            return Err(PayloadEncryptionError::ClientResourceKeyEpochMismatch);
        }
        let collection_id = collection_id.to_string();
        let key = resource_key.derive_subkey_with_context(
            CLIENT_PAYLOAD_KDF_DOMAIN.as_bytes(),
            CLIENT_PAYLOAD_KEY_CONTEXT,
            &[
                collection_id.as_bytes(),
                key_id.as_bytes(),
                &rk_epoch.to_be_bytes(),
            ],
        )?;
        let invocations = shared_aead_invocation_budget(&key);
        Ok(Self {
            collection_id,
            key_id: key_id.to_owned(),
            rk_epoch,
            key,
            invocations,
        })
    }

    /// Encrypt and sign one UTF-8 field. Call again for every retry to obtain a fresh nonce.
    ///
    /// Each blind index is a pair of (token field path, base64url token). Include the same
    /// tokens at those paths in the surrounding payload when writing them.
    pub fn seal(
        &self,
        point_id: &str,
        field_path: &str,
        plaintext: &str,
        signing_key_id: &str,
        signing_key: &Ed25519KeyPair,
        blind_indexes: &[(&str, &str)],
    ) -> Result<Value, PayloadEncryptionError> {
        validate_location(point_id, field_path)?;
        validate_resource_key_id(signing_key_id)?;
        if plaintext.len() > CLIENT_PAYLOAD_CIPHERTEXT_MAX_BYTES - AES_256_GCM.tag_len() {
            return Err(PayloadEncryptionError::ClientCiphertextTooLarge(
                field_path.to_owned(),
            ));
        }
        let mut envelope = ClientPayloadEnvelope {
            version: CRYPTO_SCHEMA_VERSION,
            kind: PAYLOAD_TEXT_ENVELOPE_KIND.to_owned(),
            algorithm: CLIENT_PAYLOAD_ALGORITHM.to_owned(),
            key_id: Some(self.key_id.clone()),
            rk_id: Some(self.key_id.clone()),
            rk_epoch: Some(self.rk_epoch),
            kdf_domain: Some(CLIENT_PAYLOAD_KDF_DOMAIN.to_owned()),
            aad: ClientPayloadAad {
                collection_id: self.collection_id.clone(),
                point_id: point_id.to_owned(),
                field_path: field_path.to_owned(),
                schema_version: CRYPTO_SCHEMA_VERSION,
            },
            blind_indexes: blind_indexes
                .iter()
                .map(|&(path, token)| ClientPayloadBlindIndexBinding {
                    field_path: path.to_owned(),
                    token: token.to_owned(),
                })
                .collect(),
            signature: Some(ClientPayloadSignature {
                alg: CLIENT_PAYLOAD_SIGNATURE_ALGORITHM.to_owned(),
                key_id: signing_key_id.to_owned(),
                sig: String::new(),
            }),
            nonce: String::new(),
            ciphertext: String::new(),
        };
        validate_client_payload_blind_indexes(&envelope)?;
        for &(path, _) in blind_indexes {
            PayloadEncryptionPolicy::new([path])?;
        }

        self.invocations.reserve("client payload key")?;
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| EncryptionError::RandomFailure)?;
        envelope.nonce = BASE64URL_NOPAD.encode(&nonce);
        let key = UnboundKey::new(&AES_256_GCM, self.key.as_bytes())
            .map_err(|_| EncryptionError::SealFailed)?;
        let mut buffer =
            Zeroizing::new(Vec::with_capacity(plaintext.len() + AES_256_GCM.tag_len()));
        buffer.extend_from_slice(plaintext.as_bytes());
        LessSafeKey::new(key)
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(client_payload_aad(&envelope)),
                &mut *buffer,
            )
            .map_err(|_| EncryptionError::SealFailed)?;
        envelope.ciphertext = BASE64URL_NOPAD.encode(&buffer);
        let signature = signing_key.sign(&client_payload_signature_message_for_envelope(&envelope));
        envelope
            .signature
            .as_mut()
            .ok_or(PayloadEncryptionError::MissingClientSignature)?
            .sig = BASE64URL_NOPAD.encode(signature.as_ref());
        Ok(json!({CLIENT_ENCRYPTED_PAYLOAD_MARKER: envelope}))
    }

    /// Verify the expected location, key lineage and trusted Ed25519 signer before opening.
    /// Supply the requested point and field independently of the returned marker.
    pub fn open(
        &self,
        point_id: &str,
        field_path: &str,
        value: &Value,
        verification: ClientPayloadSignatureVerification<'_>,
    ) -> Result<Zeroizing<String>, PayloadEncryptionError> {
        validate_location(point_id, field_path)?;
        let validated = validate_client_payload_value_inner(
            value,
            ClientPayloadValidationContext {
                collection_id: &self.collection_id,
                point_id,
                field_path,
                expected_key_id: Some(&self.key_id),
                expected_rk_id: Some(&self.key_id),
                min_rk_epoch: Some(self.rk_epoch),
                max_rk_epoch: Some(self.rk_epoch),
                key_id_required: true,
                signature_required: true,
                signature_verification: Some(verification),
            },
        )?;
        if !validated.signature_verified {
            return Err(PayloadEncryptionError::InvalidClientSignature);
        }
        let envelope = validated.envelope;
        let nonce = BASE64URL_NOPAD
            .decode(envelope.nonce.as_bytes())
            .map_err(|_| EncryptionError::InvalidEncoding)?
            .try_into()
            .map_err(|_| EncryptionError::InvalidNonceLength)?;
        let mut buffer = Zeroizing::new(
            BASE64URL_NOPAD
                .decode(envelope.ciphertext.as_bytes())
                .map_err(|_| EncryptionError::InvalidEncoding)?,
        );
        let key = UnboundKey::new(&AES_256_GCM, self.key.as_bytes())
            .map_err(|_| EncryptionError::OpenFailed)?;
        let plaintext = LessSafeKey::new(key)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(client_payload_aad(&envelope)),
                &mut buffer,
            )
            .map_err(|_| EncryptionError::OpenFailed)?;
        let text = std::str::from_utf8(plaintext)
            .map_err(|_| PayloadEncryptionError::InvalidUtf8(field_path.to_owned()))?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

fn client_payload_aad(envelope: &ClientPayloadEnvelope) -> Vec<u8> {
    let mut aad = client_payload_message_prefix(envelope, CLIENT_PAYLOAD_AAD_DOMAIN);
    push_client_payload_signer(&mut aad, envelope);
    aad
}

fn validate_location(point_id: &str, field_path: &str) -> Result<(), PayloadEncryptionError> {
    // Match the server's string representation of numeric and UUID point IDs.
    if !point_id
        .parse::<u64>()
        .is_ok_and(|id| id.to_string() == point_id)
        && !Uuid::parse_str(point_id).is_ok_and(|id| id.to_string() == point_id)
    {
        return Err(PayloadEncryptionError::ClientEnvelopeAadMismatch(
            "point_id".into(),
        ));
    }
    PayloadEncryptionPolicy::new([field_path])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use ring::signature::Ed25519KeyPair;

    use super::*;
    use crate::aead::AES_GCM_RANDOM_NONCE_INVOCATION_LIMIT;
    use crate::payload::extract_client_envelope;

    #[test]
    fn derived_key_and_aad_match_the_interoperability_vector() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../docs/qdrant-sec-client-payload-aead-test-vector.json"
        ))
        .unwrap();
        let envelope = extract_client_envelope(&fixture["value"], "document.body")
            .unwrap()
            .unwrap();
        let secret = BASE64URL_NOPAD
            .decode(fixture["resource_key_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let client = ClientPayloadCipher::new(
            envelope.aad.collection_id.parse().unwrap(),
            envelope.key_id.as_deref().unwrap(),
            envelope.rk_epoch.unwrap(),
            &SecretKey::try_from_slice(&secret).unwrap(),
        )
        .unwrap();
        assert_eq!(
            BASE64URL_NOPAD.encode(client.key.as_bytes()),
            fixture["derived_key_b64"]
        );
        assert_eq!(
            BASE64URL_NOPAD.encode(&client_payload_aad(&envelope)),
            fixture["aad_b64"]
        );
    }

    #[test]
    fn rebuilding_the_cipher_does_not_reset_the_nonce_budget() {
        let rk = SecretKey::generate().unwrap();
        let new = |epoch| {
            ClientPayloadCipher::new(Uuid::from_u128(1), "tenant/client-rk", epoch, &rk).unwrap()
        };
        let key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let seal =
            |client: &ClientPayloadCipher| client.seal("42", "body", "text", "signer", &key, &[]);
        let first = new(3);
        first
            .invocations
            .set_for_test(AES_GCM_RANDOM_NONCE_INVOCATION_LIMIT - 1);
        let _ = seal(&first).unwrap();
        assert!(matches!(
            seal(&new(3)),
            Err(PayloadEncryptionError::Crypto(
                EncryptionError::KeyUsageExhausted
            ))
        ));
        assert!(seal(&new(4)).is_ok());
    }
}
