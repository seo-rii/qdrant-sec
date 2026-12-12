use data_encoding::BASE64URL_NOPAD;
use qdrant_sec::{
    CLIENT_ENCRYPTED_PAYLOAD_MARKER as MARKER, ClientPayloadCipher,
    ClientPayloadSignatureVerification, ClientPayloadValidationContext, EncryptionError,
    PayloadEncryptionError, SecretKey, client_payload_nonce_replay_key,
    client_payload_signature_message, validate_client_payload_value_after_runtime_verification,
    validate_client_payload_value_for_runtime,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;

const COLLECTION: &str = "32345678-90ab-cdef-1234-567890abcdef";
const KEY_ID: &str = "tenant-a/client-rk-2026-04";
const SIGNER: &str = "tenant-a/client-signing-v1";
const FIELD: &str = "document.body";

fn cipher() -> ClientPayloadCipher {
    ClientPayloadCipher::new(
        COLLECTION.parse().unwrap(),
        KEY_ID,
        3,
        &SecretKey::from_bytes([5; 32]),
    )
    .unwrap()
}

fn verification(key: &Ed25519KeyPair) -> ClientPayloadSignatureVerification<'_> {
    ClientPayloadSignatureVerification {
        expected_key_id: SIGNER,
        public_key: key.public_key().as_ref(),
    }
}

#[test]
fn rejects_untrusted_location_lineage_and_signer_before_opening() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let client = cipher();
    let value = client
        .seal("42", FIELD, "secret", SIGNER, &key, &[])
        .unwrap();
    let verifier = verification(&key);
    for (point, field) in [("43", FIELD), ("42", "other")] {
        assert!(matches!(
            client.open(point, field, &value, verifier),
            Err(PayloadEncryptionError::ClientEnvelopeAadMismatch(_))
        ));
    }
    let id = COLLECTION.parse().unwrap();
    for (collection, name, epoch) in [
        (Uuid::from_u128(1), KEY_ID, 3),
        (id, "tenant-a/other", 3),
        (id, KEY_ID, 4),
    ] {
        let other =
            ClientPayloadCipher::new(collection, name, epoch, &SecretKey::from_bytes([5; 32]))
                .unwrap();
        assert!(other.open("42", FIELD, &value, verifier).is_err());
    }
    let wrong = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    assert!(matches!(
        client.open("42", FIELD, &value, verification(&wrong)),
        Err(PayloadEncryptionError::InvalidClientSignature)
    ));
    let wrong_id = ClientPayloadSignatureVerification {
        expected_key_id: "other",
        ..verifier
    };
    assert!(matches!(
        client.open("42", FIELD, &value, wrong_id),
        Err(PayloadEncryptionError::ClientSignatureKeyIdMismatch)
    ));
    let mut unsigned = value;
    unsigned[MARKER]
        .as_object_mut()
        .unwrap()
        .remove("signature");
    assert!(matches!(
        client.open("42", FIELD, &unsigned, verifier),
        Err(PayloadEncryptionError::MissingClientSignature)
    ));
}

#[test]
fn fresh_seals_survive_runtime_and_collection_validation_and_raw_read() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let client = cipher();
    let token = BASE64URL_NOPAD.encode(&[1; 32]);
    let bindings = [("body__blind_eq", token.as_str())];
    let seal = || {
        client
            .seal("42", FIELD, "비밀 🗝", SIGNER, &key, &bindings)
            .unwrap()
    };
    let first = seal();
    let retry = seal();
    assert_ne!(
        client_payload_nonce_replay_key(&first, FIELD)
            .unwrap()
            .unwrap(),
        client_payload_nonce_replay_key(&retry, FIELD)
            .unwrap()
            .unwrap()
    );
    let context = ClientPayloadValidationContext {
        collection_id: COLLECTION,
        point_id: "42",
        field_path: FIELD,
        expected_key_id: Some(KEY_ID),
        expected_rk_id: Some(KEY_ID),
        min_rk_epoch: Some(3),
        max_rk_epoch: Some(3),
        key_id_required: true,
        signature_required: true,
        signature_verification: Some(verification(&key)),
    };
    for value in [first, retry] {
        let proof = validate_client_payload_value_for_runtime(&value, context).unwrap();
        assert!(proof.binds_blind_index(COLLECTION, "42", "body__blind_eq", &token));
        let raw = serde_json::to_string(&value).unwrap();
        assert!(!raw.contains("비밀"));
        let stored = serde_json::from_str(&raw).unwrap();
        validate_client_payload_value_after_runtime_verification(
            &stored,
            ClientPayloadValidationContext {
                signature_verification: None,
                ..context
            },
            &proof,
        )
        .unwrap();
        let opened = client
            .open("42", FIELD, &stored, verification(&key))
            .unwrap();
        assert_eq!(opened.as_str(), "비밀 🗝");
    }
}

#[test]
fn opens_independent_interoperability_vector_and_authenticates_the_manifest() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../docs/qdrant-sec-client-payload-aead-test-vector.json"
    ))
    .unwrap();
    let decode = |name: &str| {
        BASE64URL_NOPAD
            .decode(fixture[name].as_str().unwrap().as_bytes())
            .unwrap()
    };
    let client = ClientPayloadCipher::new(
        "32345678-90ab-4def-9234-567890abcdef".parse().unwrap(),
        KEY_ID,
        3,
        &SecretKey::try_from_slice(&decode("resource_key_b64")).unwrap(),
    )
    .unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&decode("signing_seed_b64")).unwrap();
    assert_eq!(key.public_key().as_ref(), decode("signing_public_key_b64"));
    let mut raw = fixture["value"].clone();
    assert_eq!(
        client_payload_signature_message(&raw, FIELD).unwrap(),
        decode("signature_message_b64")
    );
    let open = |value: &Value| client.open("42", FIELD, value, verification(&key));
    for _ in 0..2 {
        assert_eq!(
            open(&raw).unwrap().as_str(),
            fixture["plaintext"].as_str().unwrap()
        );
        raw[MARKER]["blind_indexes"]
            .as_array_mut()
            .unwrap()
            .reverse();
    }

    raw[MARKER]["blind_indexes"][0]["token"] = json!(BASE64URL_NOPAD.encode(&[42; 32]));
    assert!(matches!(
        open(&raw),
        Err(PayloadEncryptionError::InvalidClientSignature)
    ));
    // An authorized signer without the resource key cannot change the authenticated manifest.
    resign(&mut raw, &key);
    assert!(matches!(
        open(&raw),
        Err(PayloadEncryptionError::Crypto(EncryptionError::OpenFailed))
    ));
}

fn resign(raw: &mut Value, key: &Ed25519KeyPair) {
    let message = client_payload_signature_message(raw, FIELD).unwrap();
    raw[MARKER]["signature"]["sig"] = json!(BASE64URL_NOPAD.encode(key.sign(&message).as_ref()));
}

#[test]
fn a_valid_signature_does_not_replace_aead_authentication() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let client = cipher();
    let mut raw = client
        .seal("42", FIELD, "secret", SIGNER, &key, &[])
        .unwrap();
    let wrong = ClientPayloadCipher::new(
        COLLECTION.parse().unwrap(),
        KEY_ID,
        3,
        &SecretKey::from_bytes([7; 32]),
    )
    .unwrap();
    assert!(matches!(
        wrong.open("42", FIELD, &raw, verification(&key)),
        Err(PayloadEncryptionError::Crypto(EncryptionError::OpenFailed))
    ));
    raw[MARKER]["aad"]["point_id"] = json!("99");
    resign(&mut raw, &key);
    assert!(matches!(
        client.open("99", FIELD, &raw, verification(&key)),
        Err(PayloadEncryptionError::Crypto(EncryptionError::OpenFailed))
    ));
    raw[MARKER]["aad"]["point_id"] = json!("42");
    raw[MARKER]["ciphertext"] = json!(BASE64URL_NOPAD.encode(&[0; 22]));
    resign(&mut raw, &key);
    assert!(matches!(
        client.open("42", FIELD, &raw, verification(&key)),
        Err(PayloadEncryptionError::Crypto(EncryptionError::OpenFailed))
    ));
}

#[test]
fn validates_write_policy_and_bounds_utf8_bytes_including_the_gcm_tag() {
    let resource_key = SecretKey::from_bytes([5; 32]);
    for (name, epoch) in [("bad id", 1), (KEY_ID, 0)] {
        assert!(
            ClientPayloadCipher::new(COLLECTION.parse().unwrap(), name, epoch, &resource_key)
                .is_err()
        );
    }
    let key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let client = cipher();
    let token = BASE64URL_NOPAD.encode(&[4; 32]);
    let binding = ("body__blind_eq", token.as_str());
    for bad in [
        vec![binding, binding],
        vec![("", &token)],
        vec![("body__blind_eq", "not-a-token")],
    ] {
        assert!(
            client
                .seal("42", FIELD, "secret", SIGNER, &key, &bad)
                .is_err()
        );
    }
    for (point, field, signer) in [("", FIELD, SIGNER), ("42", "..", SIGNER), ("42", FIELD, "")] {
        assert!(
            client
                .seal(point, field, "secret", signer, &key, &[])
                .is_err()
        );
    }
    let seal = |text| client.seal("42", FIELD, text, SIGNER, &key, &[]);
    let max = "é".repeat((1024 * 1024 - 16) / 2);
    for text in ["", max.as_str()] {
        let raw = seal(text).unwrap();
        assert_eq!(
            client
                .open("42", FIELD, &raw, verification(&key))
                .unwrap()
                .as_str(),
            text
        );
    }
    assert!(matches!(
        seal(&format!("{max}x")),
        Err(PayloadEncryptionError::ClientCiphertextTooLarge(_))
    ));
}
