use data_encoding::BASE64URL_NOPAD;
use qdrant_sec::{
    CkksParameters, CkksPublicMaterial, ClientCkksQueryContext, ckks_client_query_signature_message,
};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MARKER: &str = "$qdrant_sec_ckks_query";
const SIGNER: &str = "tenant-a/query-signing-v1";
const CIPHERTEXT: &[u8] = b"\0\xff\xfbciphertext";

fn context(material: &CkksPublicMaterial) -> ClientCkksQueryContext<'_> {
    ClientCkksQueryContext {
        collection_id: "32345678-90ab-4def-9234-567890abcdef".parse().unwrap(),
        vector_name: "embedding",
        key_id: "tenant-a:vector",
        rk_id: "tenant-a/vector-rk",
        rk_epoch: 3,
        parameters: CkksParameters {
            batch_size: 4,
            ..CkksParameters::default()
        },
        public_material: material,
    }
}

#[test]
fn signature_message_matches_sdk_test_vector() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../docs/ckks-client-query-signature-test-vector.json"
    ))
    .unwrap();
    let field = |name: &str| fixture[name].as_str().unwrap();
    let ciphertext = BASE64URL_NOPAD
        .decode(field("ciphertext_b64").as_bytes())
        .unwrap();
    let message = ckks_client_query_signature_message(
        field("collection_id"),
        field("vector_name"),
        field("key_id"),
        field("rk_id"),
        fixture["rk_epoch"].as_u64().unwrap(),
        field("query_nonce"),
        field("context_digest"),
        fixture["slots"].as_u64().unwrap().try_into().unwrap(),
        &ciphertext,
        field("signature_alg"),
        field("signature_key_id"),
    );
    assert_eq!(
        BASE64URL_NOPAD.encode(&message),
        field("signature_message_b64")
    );
}

#[test]
fn fresh_rest_queries_bind_the_active_context_and_ciphertext() {
    let material = CkksPublicMaterial::new(vec![1], vec![2]).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let verifier = UnparsedPublicKey::new(&ED25519, key.public_key().as_ref());
    for vector_name in ["embedding", ""] {
        let ctx = ClientCkksQueryContext {
            vector_name,
            ..context(&material)
        };
        let collection_id = ctx.collection_id.to_string();
        let digest = material.digest_for(&ctx.parameters);
        let sign = || {
            ctx.sign_encrypted_query(CIPHERTEXT, 4, SIGNER, &key)
                .unwrap()
        };
        let first = sign();
        let retry = sign();
        assert_ne!(first[MARKER]["query_nonce"], retry[MARKER]["query_nonce"]);
        for value in [first, retry] {
            let nonce = value[MARKER]["query_nonce"].as_str().unwrap();
            let signature = value[MARKER]["signature"]["sig"].as_str().unwrap();
            assert_eq!(BASE64URL_NOPAD.decode(nonce.as_bytes()).unwrap().len(), 12);
            assert_eq!(
                value,
                json!({ MARKER: {
                    "version": 1, "scheme": "openfhe-ckks",
                    "security_profile": "ckks-128-n16384-d4-scale50",
                    "collection_id": collection_id, "vector_name": vector_name,
                    "key_id": ctx.key_id, "rk_id": ctx.rk_id, "rk_epoch": ctx.rk_epoch,
                    "query_nonce": nonce, "context_digest": digest, "slots": 4,
                    "ciphertext_sha256": BASE64URL_NOPAD.encode(&Sha256::digest(CIPHERTEXT)),
                    "ciphertext": BASE64URL_NOPAD.encode(CIPHERTEXT),
                    "signature": { "alg": "ed25519", "key_id": SIGNER, "sig": signature }
                }})
            );
            let message = ckks_client_query_signature_message(
                &collection_id,
                vector_name,
                ctx.key_id,
                ctx.rk_id,
                ctx.rk_epoch,
                nonce,
                &digest,
                4,
                CIPHERTEXT,
                "ed25519",
                SIGNER,
            );
            verifier
                .verify(
                    &message,
                    &BASE64URL_NOPAD.decode(signature.as_bytes()).unwrap(),
                )
                .unwrap();
        }
    }
}

#[test]
fn rejects_invalid_identity_parameters_and_query_inputs() {
    let material = CkksPublicMaterial::new(vec![1], vec![2]).unwrap();
    let ctx = context(&material);
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let debug = format!("{ctx:?}");
    for secret in [
        ctx.collection_id.to_string().as_str(),
        ctx.vector_name,
        ctx.key_id,
        ctx.rk_id,
    ] {
        assert!(!debug.contains(secret));
    }
    let rejects = |invalid: ClientCkksQueryContext<'_>| {
        assert!(
            invalid
                .sign_encrypted_query(CIPHERTEXT, 4, SIGNER, &key)
                .is_err()
        );
    };
    rejects(ClientCkksQueryContext {
        key_id: "bad key",
        ..ctx
    });
    rejects(ClientCkksQueryContext { rk_id: "", ..ctx });
    rejects(ClientCkksQueryContext { rk_epoch: 0, ..ctx });
    rejects(ClientCkksQueryContext {
        vector_name: "bad\0name",
        ..ctx
    });
    let mut oversized_batch = ctx;
    oversized_batch.parameters.batch_size = 8193;
    rejects(oversized_batch);
    let mut unsupported_profile = ctx;
    unsupported_profile.parameters.scaling_mod_size = 49;
    rejects(unsupported_profile);

    let sign = |bytes: &[u8], slots, id: &str| ctx.sign_encrypted_query(bytes, slots, id, &key);
    assert!(sign(CIPHERTEXT, 4, "bad key").is_err());
    assert!(sign(CIPHERTEXT, 0, SIGNER).is_err());
    assert!(sign(CIPHERTEXT, 5, SIGNER).is_err());
    assert!(sign(&[], 4, SIGNER).is_err());
    assert!(sign(&vec![0; 16 * 1024 * 1024 + 1], 4, SIGNER).is_err());
}
