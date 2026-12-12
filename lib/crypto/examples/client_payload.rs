//! Run locally with `cargo run --locked -p qdrant-sec --example client_payload`.
//! This example uses ephemeral keys and an in-memory JSON round trip.

use std::error::Error;

use qdrant_sec::{
    ClientPayloadBlindIndexContext, ClientPayloadCipher, ClientPayloadSignatureVerification,
    SecretKey, client_payload_blind_index_token,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

fn main() -> Result<(), Box<dyn Error>> {
    // In production load these from client key storage. Pin the persisted collection UUID
    // and the verifier from trusted configuration before reading any response.
    let resource_key = SecretKey::generate()?;
    let index_key = SecretKey::generate()?;
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "signing key generation failed")?;
    let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "invalid signing key")?;
    let signer_id = "tenant-a/client-signing-v1";
    let key_id = "tenant-a/client-rk-2026-04";
    let collection_id = "32345678-90ab-4def-9234-567890abcdef";
    let epoch = 3;
    let cipher = ClientPayloadCipher::new(collection_id.parse()?, key_id, epoch, &resource_key)?;
    let index = ClientPayloadBlindIndexContext {
        tenant_id: "tenant-a",
        collection_id,
        field_path: "body",
        key_id,
        rk_id: key_id,
        rk_epoch: epoch,
    };

    let plaintext = " Café 서울 ";
    let token = client_payload_blind_index_token(&index_key, index, plaintext)?;
    // Rebuild the marker on every write attempt, including retries.
    let marker = cipher.seal(
        "42",
        "body",
        plaintext,
        signer_id,
        &signer,
        &[("body__blind_eq", &token)],
    )?;
    let payload = json!({ "body": marker, "body__blind_eq": token });

    // Send only the payload. A filter on body__blind_eq uses the independently computed token.
    let query_token = client_payload_blind_index_token(&index_key, index, "café 서울")?;
    let raw: Value = serde_json::from_slice(&serde_json::to_vec(&payload)?)?;
    assert_eq!(raw["body__blind_eq"], query_token);
    let opened = cipher.open(
        "42",
        "body",
        &raw["body"],
        ClientPayloadSignatureVerification {
            expected_key_id: signer_id,
            public_key: signer.public_key().as_ref(),
        },
    )?;
    assert!(opened.as_str() == plaintext);
    println!("Verified the signed payload, exact-match token and decrypted text.");
    Ok(())
}
