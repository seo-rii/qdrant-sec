//! Byte-exact regression against the legacy (v1) test vectors in `testdata/legacy/*.json`
//! (spec §20, §22 "protocol canonical bytes·서명 vector"; porting notes 01).

use sec_crypto::SecretKey32;
use sec_crypto::aead::{self, AeadKey, Nonce};
use sec_crypto::legacy::activation::{self, LegacyActivationBundle, PeerUriScheme};
use sec_crypto::legacy::ckks::{LegacyCkksQuery, LegacyClientCkksVector, LegacySignatureRef};
use sec_crypto::legacy::encoding::{b64_decode, b64_encode, sha256_b64};
use sec_crypto::legacy::managed::{
    self, LegacyAadContext, LegacyEncryptedEnvelope, LegacyPurpose, LegacyStoredPayload,
};
use sec_crypto::legacy::mutation::{
    self, LegacyAppendMutationV1, LegacyAppendReadTranscriptV1, LegacyImmutableManifestV2,
    LegacySignedStateV2, LegacyVisiblePointRecordV1,
};
use sec_crypto::legacy::oram::{
    self, LegacyAppendCheckpoint, LegacyHnswOramManifest, LegacyHnswReadPaths, LegacyOramCommit,
    LegacyOramIdentity, LegacyResultOramManifest, LegacyResultReadBuckets,
};
use sec_crypto::legacy::payload::{
    self, LegacyBlindIndexInput, LegacyClientPayloadAad, LegacyClientPayloadEnvelope,
    LegacyClientPayloadExpectation,
};
use sec_crypto::legacy::resource_key::{self, LegacyWrapContext, LegacyWrappedKeyBlob};
use sec_crypto::legacy::{verify_ed25519, verify_ed25519_b64};
use sec_crypto::sign::SigningKey;
use serde_json::Value;

macro_rules! fixture {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!("../../../testdata/legacy/", $name)))
            .unwrap()
    };
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str()
        .unwrap_or_else(|| panic!("missing string {k}"))
        .to_string()
}

fn u(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("missing u64 {k}"))
}

fn d(text: &str) -> Vec<u8> {
    b64_decode(text).unwrap()
}

fn seed_from_hex(v: &Value) -> [u8; 32] {
    data_encoding::HEXLOWER
        .decode(v["deterministic_seed_hex"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap()
}

fn b64_32(b: u8) -> String {
    b64_encode(&[b; 32])
}

/// Message, its length, SHA-256 and the deterministic Ed25519 signature of a signed case.
fn assert_signed_case(case: &Value, msg: &[u8], key: &SigningKey) {
    let name = case["name"].as_str().unwrap();
    assert_eq!(
        b64_encode(msg),
        s(case, "signature_message_b64"),
        "{name}: message"
    );
    assert_eq!(
        msg.len() as u64,
        u(case, "signature_message_len"),
        "{name}: length"
    );
    assert_eq!(
        sha256_b64(msg),
        s(case, "signature_message_sha256_b64"),
        "{name}: sha256"
    );
    let sig = key.sign(msg);
    assert_eq!(
        b64_encode(&sig),
        s(case, "signature_b64"),
        "{name}: signature"
    );
    verify_ed25519(key.verifying_key().as_bytes(), msg, &sig).unwrap();
    let mut tampered = msg.to_vec();
    tampered[msg.len() / 2] ^= 1;
    assert!(verify_ed25519(key.verifying_key().as_bytes(), &tampered, &sig).is_err());
}

/// Message, length and digest of an unsigned (digest-only) case.
fn assert_digest_case(case: &Value, msg: &[u8]) -> String {
    let name = case["name"].as_str().unwrap();
    assert_eq!(
        b64_encode(msg),
        s(case, "digest_message_b64"),
        "{name}: message"
    );
    assert_eq!(
        msg.len() as u64,
        u(case, "digest_message_len"),
        "{name}: length"
    );
    let digest = sha256_b64(msg);
    assert_eq!(digest, s(case, "digest_b64"), "{name}: digest");
    digest
}

fn case<'a>(f: &'a Value, name: &str) -> &'a Value {
    f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("case {name}"))
}

// -------------------------------------------------------------------------------------------
// §1 CKKS client query signature (family C)
// -------------------------------------------------------------------------------------------

#[test]
fn ckks_client_query_signature_message() {
    let f = fixture!("ckks-client-query-signature-test-vector.json");
    assert_eq!(
        s(&f, "signature_message_domain"),
        format!(
            "{}\\0",
            sec_crypto::legacy::ckks::CKKS_QUERY_SIGNATURE_DOMAIN
        )
    );
    let q = LegacyCkksQuery {
        scheme: s(&f, "scheme"),
        security_profile: s(&f, "security_profile"),
        collection_id: s(&f, "collection_id"),
        vector_name: s(&f, "vector_name"),
        key_id: s(&f, "key_id"),
        rk_id: s(&f, "rk_id"),
        rk_epoch: u(&f, "rk_epoch"),
        query_nonce: s(&f, "query_nonce"),
        context_digest: s(&f, "context_digest"),
        slots: u(&f, "slots"),
        ciphertext: d(&s(&f, "ciphertext_b64")),
        signature_alg: s(&f, "signature_alg"),
        signature_key_id: s(&f, "signature_key_id"),
    };
    assert_eq!(sha256_b64(&q.ciphertext), s(&f, "ciphertext_sha256_b64"));
    let msg = q.signature_message();
    assert_eq!(b64_encode(&msg), s(&f, "signature_message_b64"));
    assert_eq!(msg.len(), 388);

    let key = SigningKey::from_seed(&[1; 32]).unwrap();
    let sig = key.sign(&msg);
    q.verify(key.verifying_key().as_bytes(), &sig).unwrap();
    let mut other = q.clone();
    other.ciphertext.push(0);
    assert!(other.verify(key.verifying_key().as_bytes(), &sig).is_err());
    let mut bad_nonce = q.clone();
    bad_nonce.query_nonce.pop();
    assert!(
        bad_nonce
            .verify(key.verifying_key().as_bytes(), &sig)
            .is_err()
    );
}

// -------------------------------------------------------------------------------------------
// §2 Blind index token
// -------------------------------------------------------------------------------------------

#[test]
fn client_blind_index_token() {
    let f = fixture!("qdrant-sec-client-blind-index-test-vector.json");
    assert_eq!(s(&f, "blind_index_domain"), payload::BLIND_INDEX_DOMAIN);
    assert_eq!(s(&f, "normalization"), payload::BLIND_INDEX_NORMALIZATION);
    assert_eq!(
        payload::normalize_blind_index_plaintext(&s(&f, "plaintext")),
        s(&f, "normalized_plaintext")
    );
    let (tenant, coll, field, key_id, rk_id) = (
        s(&f, "tenant_id"),
        s(&f, "collection_id"),
        s(&f, "field_path"),
        s(&f, "key_id"),
        s(&f, "rk_id"),
    );
    let input = LegacyBlindIndexInput {
        version: u(&f, "version") as u32,
        tenant_id: &tenant,
        collection_id: &coll,
        field_path: &field,
        key_id: &key_id,
        rk_id: &rk_id,
        rk_epoch: u(&f, "rk_epoch"),
    };
    let msg = payload::blind_index_message(&input, &s(&f, "plaintext"));
    assert_eq!(b64_encode(&msg), s(&f, "token_message_b64"));
    assert_eq!(msg.len() as u64, u(&f, "token_message_len"));
    let key: [u8; 32] = d(&s(&f, "blind_index_key_b64")).try_into().unwrap();
    assert_eq!(
        b64_encode(&payload::blind_index_token(
            &key,
            &input,
            &s(&f, "plaintext")
        )),
        s(&f, "token_b64")
    );
}

// -------------------------------------------------------------------------------------------
// §3 Client CKKS vector signature (family A)
// -------------------------------------------------------------------------------------------

#[test]
fn client_ckks_vector_signature_message() {
    let f = fixture!("qdrant-sec-client-ckks-vector-signature-test-vector.json");
    assert_eq!(
        s(&f, "vector_signature_domain"),
        sec_crypto::legacy::ckks::CKKS_VECTOR_SIGNATURE_DOMAIN
    );
    let mut v = LegacyClientCkksVector {
        version: u(&f, "version") as u8,
        scheme: s(&f, "scheme"),
        security_profile: s(&f, "security_profile"),
        collection_id: s(&f, "collection_id"),
        point_id: s(&f, "point_id"),
        vector_name: s(&f, "vector_name"),
        key_id: s(&f, "key_id"),
        rk_id: s(&f, "rk_id"),
        rk_epoch: u(&f, "rk_epoch"),
        context_digest: s(&f, "context_digest"),
        slots: u(&f, "slots"),
        ciphertext_sha256: s(&f, "ciphertext_sha256"),
        ciphertext: s(&f, "ciphertext"),
        signature: Some(LegacySignatureRef {
            alg: s(&f, "signature_alg"),
            key_id: s(&f, "signature_key_id"),
            sig: b64_encode(&[0; 64]),
        }),
    };
    assert_eq!(d(&v.ciphertext), b"client-ckks-stored-ciphertext");
    let msg = v.signature_message();
    assert_eq!(b64_encode(&msg), s(&f, "signature_message_b64"));
    assert_eq!(msg.len() as u64, u(&f, "signature_message_len"));

    let key = SigningKey::from_seed(&[2; 32]).unwrap();
    v.signature.as_mut().unwrap().sig = b64_encode(&key.sign(&msg));
    v.verify(key.verifying_key().as_bytes(), &s(&f, "signature_key_id"))
        .unwrap();
    assert!(
        v.verify(key.verifying_key().as_bytes(), "other-key")
            .is_err()
    );
    let mut t = v.clone();
    t.ciphertext_sha256 = b64_encode(&[0; 32]);
    assert!(
        t.verify(key.verifying_key().as_bytes(), &s(&f, "signature_key_id"))
            .is_err()
    );
    // JSON round trip of the marker body.
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(
        serde_json::from_value::<LegacyClientCkksVector>(json).unwrap(),
        v
    );
}

// -------------------------------------------------------------------------------------------
// §4 Client payload signature + envelope format
// -------------------------------------------------------------------------------------------

#[test]
fn client_payload_signature_and_envelope() {
    let f = fixture!("qdrant-sec-client-payload-signature-test-vector.json");
    assert_eq!(
        s(&f, "payload_signature_domain"),
        payload::CLIENT_PAYLOAD_SIGNATURE_DOMAIN
    );
    assert_eq!(s(&f, "kdf_domain"), payload::CLIENT_PAYLOAD_KDF_DOMAIN);
    let mut env = LegacyClientPayloadEnvelope {
        version: u(&f, "version") as u16,
        kind: s(&f, "kind"),
        algorithm: s(&f, "algorithm"),
        key_id: Some(s(&f, "key_id")),
        rk_id: Some(s(&f, "rk_id")),
        rk_epoch: Some(u(&f, "rk_epoch")),
        kdf_domain: Some(s(&f, "kdf_domain")),
        aad: LegacyClientPayloadAad {
            collection_id: s(&f, "collection_id"),
            point_id: s(&f, "point_id"),
            field_path: s(&f, "field_path"),
            schema_version: u(&f, "schema_version") as u16,
        },
        nonce: s(&f, "nonce"),
        ciphertext: s(&f, "ciphertext"),
        blind_indexes: vec![],
        signature: Some(LegacySignatureRef {
            alg: s(&f, "signature_alg"),
            key_id: s(&f, "signature_key_id"),
            sig: b64_encode(&[0; 64]),
        }),
    };
    let msg = env.signature_message();
    assert_eq!(b64_encode(&msg), s(&f, "signature_message_b64"));
    assert_eq!(msg.len() as u64, u(&f, "signature_message_len"));

    // Envelope format: marker JSON round trip, validation and signature.
    let key = SigningKey::from_seed(&[3; 32]).unwrap();
    env.signature.as_mut().unwrap().sig = b64_encode(&key.sign(&msg));
    let marker =
        serde_json::json!({ payload::CLIENT_PAYLOAD_MARKER: serde_json::to_value(&env).unwrap() });
    let parsed = LegacyClientPayloadEnvelope::from_marker_value(&marker).unwrap();
    assert_eq!(parsed, env);
    let (coll, point, field, sk_id) = (
        s(&f, "collection_id"),
        s(&f, "point_id"),
        s(&f, "field_path"),
        s(&f, "signature_key_id"),
    );
    let expect = LegacyClientPayloadExpectation {
        collection_id: &coll,
        point_id: &point,
        field_path: &field,
        min_rk_epoch: 3,
        max_rk_epoch: 3,
        signature_key_id: &sk_id,
    };
    parsed
        .validate(&expect, key.verifying_key().as_bytes())
        .unwrap();
    let wrong_point = LegacyClientPayloadExpectation {
        point_id: "point-2",
        ..expect.clone()
    };
    assert!(
        parsed
            .validate(&wrong_point, key.verifying_key().as_bytes())
            .is_err()
    );
    let wrong_epoch = LegacyClientPayloadExpectation {
        min_rk_epoch: 4,
        max_rk_epoch: 4,
        ..expect.clone()
    };
    assert!(
        parsed
            .validate(&wrong_epoch, key.verifying_key().as_bytes())
            .is_err()
    );
    let mut t = parsed.clone();
    t.ciphertext = b64_encode(b"ciphertext-bytez");
    assert!(t.validate(&expect, key.verifying_key().as_bytes()).is_err());
    let other = SigningKey::from_seed(&[4; 32]).unwrap();
    assert!(
        parsed
            .validate(&expect, other.verifying_key().as_bytes())
            .is_err()
    );

    // Blind indexes are sorted inside the message regardless of input order.
    let mut a = env.clone();
    a.blind_indexes = vec![
        payload::LegacyBlindIndex {
            field_path: "b".into(),
            token: b64_encode(&[1; 32]),
        },
        payload::LegacyBlindIndex {
            field_path: "a".into(),
            token: b64_encode(&[2; 32]),
        },
    ];
    let mut b = a.clone();
    b.blind_indexes.reverse();
    assert_eq!(a.signature_message(), b.signature_message());
    assert_ne!(a.signature_message(), msg);
}

// -------------------------------------------------------------------------------------------
// §5 Resource key rotation (wrap / unwrap / rewrap)
// -------------------------------------------------------------------------------------------

#[test]
fn resource_key_rotation() {
    let f = fixture!("qdrant-sec-resource-key-rotation-test-vector.json");
    let (name, scope, alg, old_mk_id, new_mk_id) = (
        s(&f, "material_name"),
        s(&f, "scope"),
        s(&f, "wrap_algorithm"),
        s(&f, "old_mk_id"),
        s(&f, "new_mk_id"),
    );
    let old_ctx = LegacyWrapContext {
        material_name: &name,
        rk_epoch: Some(u(&f, "rk_epoch")),
        scope: Some(&scope),
        wrapped_by: &old_mk_id,
        wrap_algorithm: &alg,
    };
    let new_ctx = LegacyWrapContext {
        wrapped_by: &new_mk_id,
        ..old_ctx.clone()
    };
    let old_aad = resource_key::wrap_aad(&old_ctx);
    assert_eq!(b64_encode(&old_aad), s(&f, "old_aad_b64"));
    assert_eq!(old_aad.len() as u64, u(&f, "old_aad_len"));
    assert_eq!(
        b64_encode(&resource_key::wrap_aad(&new_ctx)),
        s(&f, "new_aad_b64")
    );

    let old_mk = SecretKey32::from_slice(&d(&s(&f, "old_mk_b64"))).unwrap();
    let new_mk = SecretKey32::from_slice(&d(&s(&f, "new_mk_b64"))).unwrap();
    let rk = SecretKey32::from_slice(&d(&s(&f, "resource_key_b64"))).unwrap();
    let old_nonce = Nonce::from_slice(&d(&s(&f, "old_wrapped_nonce"))).unwrap();
    let new_nonce = Nonce::from_slice(&d(&s(&f, "new_wrapped_nonce"))).unwrap();

    let wrapped = resource_key::wrap_resource_key(&old_mk, &old_nonce, &old_ctx, &rk).unwrap();
    assert_eq!(b64_encode(&wrapped), s(&f, "old_wrapped_key_b64"));

    let old_blob = LegacyWrappedKeyBlob {
        version: 1,
        algorithm: alg.clone(),
        mk_id: old_mk_id.clone(),
        nonce: s(&f, "old_wrapped_nonce"),
        wrapped_key: s(&f, "old_wrapped_key_b64"),
    };
    // Decrypt old → re-encrypt new → compare bytes.
    let unwrapped = resource_key::unwrap_blob(&old_mk, &old_blob, &old_ctx).unwrap();
    assert_eq!(unwrapped, rk);
    let new_blob = resource_key::rewrap_resource_key(
        &old_mk, &old_blob, &old_ctx, &new_mk, &new_nonce, &new_ctx,
    )
    .unwrap();
    assert_eq!(new_blob.wrapped_key, s(&f, "new_wrapped_key_b64"));
    assert_eq!(new_blob.nonce, s(&f, "new_wrapped_nonce"));
    assert_eq!(new_blob.mk_id, new_mk_id);
    assert_eq!(
        resource_key::unwrap_blob(&new_mk, &new_blob, &new_ctx).unwrap(),
        rk
    );

    // Wrong master key / wrong binding fail closed.
    assert!(resource_key::unwrap_blob(&new_mk, &old_blob, &old_ctx).is_err());
    assert!(resource_key::unwrap_blob(&old_mk, &old_blob, &new_ctx).is_err());
    let other_scope = LegacyWrapContext {
        scope: Some("collection:other"),
        ..old_ctx.clone()
    };
    assert!(resource_key::unwrap_blob(&old_mk, &old_blob, &other_scope).is_err());
}

// -------------------------------------------------------------------------------------------
// §7 Private HNSW ORAM v1 (seed [7;32])
// -------------------------------------------------------------------------------------------

fn hnsw_identity() -> LegacyOramIdentity {
    LegacyOramIdentity {
        collection_id: "collection-uuid-1".into(),
        vector_name: Some("text".into()),
        key_id: "tenant-a/vector-private-rk".into(),
        rk_id: "tenant-a/vector-private-rk".into(),
        rk_epoch: 7,
    }
}

#[test]
fn private_hnsw_oram_signatures() {
    let f = fixture!("qdrant-sec-private-hnsw-oram-signature-test-vector.json");
    let key = SigningKey::from_seed(&seed_from_hex(&f)).unwrap();
    assert_eq!(seed_from_hex(&f), [7; 32]);
    assert_eq!(case(&f, "manifest")["domain"], oram::HNSW_MANIFEST_DOMAIN);
    assert_eq!(case(&f, "commit")["domain"], oram::HNSW_COMMIT_DOMAIN);
    assert_eq!(
        case(&f, "read_paths")["domain"],
        oram::HNSW_READ_PATHS_DOMAIN
    );
    let id = hnsw_identity();
    let manifest = LegacyHnswOramManifest {
        version: 1,
        provider: s(&f, "provider"),
        binding: s(&f, "binding"),
        collection_id: id.collection_id.clone(),
        vector_name: "text".into(),
        key_id: id.key_id.clone(),
        rk_id: id.rk_id.clone(),
        rk_epoch: 7,
        dim: 1536,
        distance: "cosine".into(),
        m: 32,
        ef_construction: 128,
        max_layers: 16,
        fixed_neighbor_slots: 64,
        oram_kind: "path_oram".into(),
        bucket_size: 4,
        block_size_bytes: 16384,
        tree_height: 24,
        path_batch_size: 8,
        fixed_budget_enabled: true,
        upper_layer_steps: 32,
        base_layer_steps: 256,
        paths_per_round: 8,
        fixed_result_k: 10,
        index_epoch: 42,
        root_hash: b64_32(42),
        bucket_count: (1 << 25) - 1,
        logical_node_count: 500_000,
        dummy_node_count: 24_288,
        result_privacy: "ids_visible".into(),
    };
    assert_signed_case(case(&f, "manifest"), &manifest.signature_message(), &key);

    let sig_key_id = s(case(&f, "commit"), "signature_key_id");
    let commit = LegacyOramCommit {
        identity: id.clone(),
        old_epoch: 42,
        new_epoch: 43,
        old_root_hash: b64_32(42),
        new_root_hash: b64_32(43),
        buckets: vec![(9, b64_32(9)), (27, b64_32(27))],
        signature_alg: "ed25519".into(),
        signature_key_id: sig_key_id.clone(),
    };
    let msg = commit.signature_message().unwrap();
    assert_signed_case(case(&f, "commit"), &msg, &key);
    assert_eq!(
        commit.writeback_digest().unwrap(),
        s(case(&f, "commit"), "signature_message_sha256_b64")
    );

    let read = LegacyHnswReadPaths {
        identity: id,
        index_epoch: 42,
        root_hash: b64_32(42),
        leaves: vec![0, 1],
        requested_paths: 2,
        dummy_paths_included: true,
        signature_alg: "ed25519".into(),
        signature_key_id: sig_key_id,
    };
    assert_signed_case(
        case(&f, "read_paths"),
        &read.signature_message().unwrap(),
        &key,
    );
}

// -------------------------------------------------------------------------------------------
// §8 Private result ORAM v1 (seed [11;32])
// -------------------------------------------------------------------------------------------

#[test]
fn private_result_oram_signatures() {
    let f = fixture!("qdrant-sec-private-result-oram-signature-test-vector.json");
    assert_eq!(seed_from_hex(&f), [11; 32]);
    let key = SigningKey::from_seed(&seed_from_hex(&f)).unwrap();
    assert_eq!(case(&f, "manifest")["domain"], oram::RESULT_MANIFEST_DOMAIN);
    assert_eq!(case(&f, "commit")["domain"], oram::RESULT_COMMIT_DOMAIN);
    assert_eq!(
        case(&f, "read_buckets")["domain"],
        oram::RESULT_READ_BUCKETS_DOMAIN
    );
    let rk = "tenant-a/payload-private-rk".to_string();
    let signer = s(case(&f, "commit"), "signature_key_id");
    let manifest = LegacyResultOramManifest {
        version: 1,
        provider: s(&f, "provider"),
        binding: s(&f, "binding"),
        collection_id: "collection-uuid-1".into(),
        key_id: rk.clone(),
        rk_id: rk.clone(),
        rk_epoch: 7,
        oram_kind: "path_oram".into(),
        bucket_size: 4,
        block_size_bytes: 8192,
        tree_height: 24,
        path_batch_size: 8,
        index_epoch: 42,
        root_hash: b64_32(42),
        bucket_count: (1 << 25) - 1,
        logical_result_count: 700,
        dummy_result_count: 324,
        owner_signing_key_id: signer.clone(),
    };
    assert_signed_case(case(&f, "manifest"), &manifest.signature_message(), &key);

    let id = LegacyOramIdentity {
        collection_id: "collection-uuid-1".into(),
        vector_name: None,
        key_id: rk.clone(),
        rk_id: rk,
        rk_epoch: 7,
    };
    let commit = LegacyOramCommit {
        identity: id.clone(),
        old_epoch: 42,
        new_epoch: 43,
        old_root_hash: b64_32(42),
        new_root_hash: b64_32(43),
        buckets: vec![(9, b64_32(9)), (27, b64_32(27))],
        signature_alg: "ed25519".into(),
        signature_key_id: signer.clone(),
    };
    assert_signed_case(
        case(&f, "commit"),
        &commit.signature_message().unwrap(),
        &key,
    );

    let read = LegacyResultReadBuckets {
        identity: id,
        index_epoch: 42,
        root_hash: b64_32(42),
        bucket_count: 7,
        bucket_ids: vec![0, 1, 3, 0, 1, 4],
        signature_alg: "ed25519".into(),
        signature_key_id: signer,
    };
    assert_signed_case(
        case(&f, "read_buckets"),
        &read.signature_message().unwrap(),
        &key,
    );
    let mut bad = read.clone();
    bad.bucket_ids.push(7);
    assert!(bad.signature_message().is_err());
}

// -------------------------------------------------------------------------------------------
// §11 Append client checkpoint digest v2
// -------------------------------------------------------------------------------------------

#[test]
fn append_checkpoint_digest_v2() {
    let f = fixture!("qdrant-sec-private-oram-append-checkpoint-test-vector.json");
    assert_eq!(s(&f, "domain"), oram::APPEND_CHECKPOINT_DIGEST_DOMAIN);
    let i = &f["input"];
    let raw = d(&s(i, "ciphertext"));
    assert_eq!(sha256_b64(&raw), s(i, "ciphertext_sha256"));
    // 0x01 || nonce 00..0b || 16-byte tag of an empty plaintext.
    assert_eq!(raw[0], 1);
    assert_eq!(&raw[1..13], &(0u8..12).collect::<Vec<_>>()[..]);
    let c = LegacyAppendCheckpoint {
        version: u(i, "version") as u16,
        collection_id: s(i, "collection_id"),
        manifest_digest: s(i, "manifest_digest"),
        layout_generation: u(i, "layout_generation"),
        state_sequence: u(i, "state_sequence"),
        ciphertext_sha256: s(i, "ciphertext_sha256"),
    };
    let msg = c.digest_message();
    assert_eq!(b64_encode(&msg), s(&f, "digest_message_b64"));
    assert_eq!(msg.len() as u64, u(&f, "digest_message_len"));
    assert_eq!(c.digest(), s(&f, "digest_b64"));
}

// -------------------------------------------------------------------------------------------
// §9 Private ORAM v2 append contract (seed 0x25)
// -------------------------------------------------------------------------------------------

#[test]
fn private_oram_mutation_v2_contract() {
    let f = fixture!("qdrant-sec-private-oram-mutation-signature-test-vector.json");
    let key = SigningKey::from_seed(&seed_from_hex(&f)).unwrap();
    assert_eq!(
        b64_encode(key.verifying_key().as_bytes()),
        s(&f, "public_key_b64")
    );
    let inputs = &f["inputs"];

    let manifest: LegacyImmutableManifestV2 =
        serde_json::from_value(inputs["immutable_manifest_v2"].clone()).unwrap();
    let c = case(&f, "immutable_manifest_v2");
    assert_eq!(c["domain"], mutation::MANIFEST_V2_DOMAIN);
    let mmsg = manifest.signature_message().unwrap();
    assert_signed_case(c, &mmsg, &key);
    let manifest_digest = manifest.digest().unwrap();

    let old_state: LegacySignedStateV2 =
        serde_json::from_value(inputs["signed_state_v2"].clone()).unwrap();
    let c = case(&f, "signed_state_v2");
    assert_eq!(c["domain"], mutation::SIGNED_STATE_V2_DOMAIN);
    assert_signed_case(c, &old_state.signature_message().unwrap(), &key);
    assert_eq!(old_state.manifest_digest, manifest_digest);

    let m: LegacyAppendMutationV1 =
        serde_json::from_value(inputs["append_mutation_v1"].clone()).unwrap();
    assert_eq!(m.manifest_digest, manifest_digest);
    assert_eq!(m.old_state.state, old_state);
    // Embedded state signatures are the fixture signatures and verify.
    assert_eq!(
        m.old_state.signature.sig,
        s(case(&f, "signed_state_v2"), "signature_b64")
    );
    assert_eq!(
        m.new_state.signature.sig,
        s(case(&f, "new_signed_state_v2"), "signature_b64")
    );
    m.old_state.verify(key.verifying_key().as_bytes()).unwrap();
    m.new_state.verify(key.verifying_key().as_bytes()).unwrap();
    let mut forged = m.new_state.clone();
    forged.state.state_sequence += 1;
    assert!(forged.verify(key.verifying_key().as_bytes()).is_err());

    let c = case(&f, "new_signed_state_v2");
    assert_signed_case(c, &m.new_state.state.signature_message().unwrap(), &key);

    let c = case(&f, "append_mutation_v1");
    assert_eq!(c["domain"], mutation::MUTATION_V1_DOMAIN);
    assert_signed_case(c, &m.signature_message().unwrap(), &key);

    let old_digest = m.old_state.state.digest().unwrap();
    let transcripts: Vec<LegacyAppendReadTranscriptV1> =
        serde_json::from_value(inputs["append_read_transcripts_v1"].clone()).unwrap();
    for (name, t) in [
        "append_read_transcript_v1_hnsw",
        "append_read_transcript_v1_result",
    ]
    .iter()
    .zip(&transcripts)
    {
        let c = case(&f, name);
        assert_eq!(c["domain"], mutation::APPEND_READ_TRANSCRIPT_V1_DOMAIN);
        let digest = assert_digest_case(c, &t.digest_message().unwrap());
        assert_eq!(t.old_state_digest, old_digest);
        assert_eq!(t.digest().unwrap(), digest);
        let wb = m
            .writebacks
            .iter()
            .find(|w| w.index_name == t.index_name)
            .unwrap();
        assert_eq!(
            wb.read_transcript_digest, digest,
            "{name}: transcript digest bound by mutation"
        );
    }
    let mut bad = transcripts[0].clone();
    bad.windows[0].paths[1] = bad.windows[0].paths[0].clone();
    assert!(bad.digest_message().is_err());

    for (i, name) in ["append_writeback_v1_hnsw", "append_writeback_v1_result"]
        .iter()
        .enumerate()
    {
        let c = case(&f, name);
        assert_eq!(c["domain"], mutation::APPEND_WRITEBACK_V1_DOMAIN);
        let digest = assert_digest_case(c, &m.writeback_message(i).unwrap());
        assert_eq!(m.new_state.state.indexes[i].last_writeback_digest, digest);
    }

    let c = case(&f, "no_server_point_record_v1");
    assert_eq!(c["domain"], mutation::NO_SERVER_POINT_RECORD_V1_DOMAIN);
    let digest = assert_digest_case(
        c,
        &mutation::no_server_point_record_message(
            &m.collection_id,
            &m.manifest_digest,
            &m.mutation_id,
        ),
    );
    assert_eq!(digest, m.point_operation_digest);

    let v: LegacyVisiblePointRecordV1 =
        serde_json::from_value(inputs["visible_point_record_v1"].clone()).unwrap();
    let c = case(&f, "visible_point_record_v1");
    assert_eq!(c["domain"], mutation::VISIBLE_POINT_RECORD_V1_DOMAIN);
    assert_digest_case(c, &v.digest_message());

    // Index ordering rule.
    let mut unordered = manifest.clone();
    unordered.indexes.reverse();
    assert!(unordered.signature_message().is_err());
}

// -------------------------------------------------------------------------------------------
// §10 Activation authority v1 (authority seed [10;32], peers [21],[22],[23])
// -------------------------------------------------------------------------------------------

#[test]
fn activation_authority_v1() {
    let f = fixture!("private_oram_activation_authority_v1.json");
    let authority = SigningKey::from_seed(&[10; 32]).unwrap();
    let pk = *authority.verifying_key().as_bytes();
    let ta = &f["trust_anchor_authority"];
    assert_eq!(b64_encode(&pk), s(ta, "public_key"));
    assert_eq!(activation::authority_key_id(&pk), s(ta, "key_id"));
    assert_eq!(
        s(ta, "key_id"),
        "zoRruUWVsWrAKTpB7MCZKB4dqcOUv8V1QYDARAchHnQ"
    );

    let genesis: LegacyActivationBundle =
        serde_json::from_value(f["genesis"]["bundle"].clone()).unwrap();
    let successor: LegacyActivationBundle =
        serde_json::from_value(f["successor"]["bundle"].clone()).unwrap();
    assert_eq!(
        activation::cluster_identity_digest(&genesis.manifest.cluster_identity_nonce, 11).unwrap(),
        s(&f, "cluster_identity_digest")
    );
    for (name, bundle) in [("genesis", &genesis), ("successor", &successor)] {
        let msg = bundle.manifest.signature_message().unwrap();
        assert_eq!(
            b64_encode(&msg),
            s(&f[name], "canonical_message_base64url"),
            "{name}"
        );
        assert_eq!(
            bundle.manifest.digest().unwrap(),
            s(&f[name], "manifest_digest"),
            "{name}"
        );
        // Deterministic Ed25519: re-signing gives the fixture signature.
        assert_eq!(
            b64_encode(&authority.sign(&msg)),
            bundle.signature.sig,
            "{name}"
        );
        bundle.verify(&pk).unwrap();
        verify_ed25519_b64(&s(ta, "public_key"), &msg, &bundle.signature.sig).unwrap();
        // JSON round trip keeps decimal-string u64s.
        let back = serde_json::to_value(bundle).unwrap();
        assert_eq!(back, f[name]["bundle"]);
    }
    assert_eq!(
        successor.manifest.parent_manifest_digest.as_deref(),
        Some(s(&f["genesis"], "manifest_digest").as_str())
    );
    assert_eq!(
        genesis.signature.sig,
        "x1FzN01cNZKkP5WW8yEtf_UBKwGCP0wAYAkw4gELbbdx2_QV-Xv3Nrl9paTCds4cQGGADBih69TBRkyaY2VoCw"
    );

    // Peer signer keys (seeds 21, 22, 23 for peers 11, 13, 17) and peer URI digests.
    for (seed, peer_id, host) in [
        (21u8, 11u64, "10.0.0.11"),
        (22, 13, "10.0.0.13"),
        (23, 17, "10.0.0.17"),
    ] {
        let peer = successor
            .manifest
            .peers
            .iter()
            .find(|p| p.peer_id == peer_id)
            .unwrap();
        let sk = SigningKey::from_seed(&[seed; 32]).unwrap();
        assert_eq!(
            b64_encode(sk.verifying_key().as_bytes()),
            peer.signer.public_key
        );
        assert_eq!(
            activation::peer_recovery_key_id(sk.verifying_key().as_bytes()),
            peer.signer.key_id
        );
        assert_ne!(
            activation::authority_key_id(sk.verifying_key().as_bytes()),
            peer.signer.key_id
        );
        assert_eq!(
            activation::peer_uri_digest(PeerUriScheme::Http, host, 6335).unwrap(),
            peer.peer_uri_digest,
            "peer {peer_id}"
        );
    }

    // Tampering fails closed.
    let other = SigningKey::from_seed(&[9; 32]).unwrap();
    assert!(genesis.verify(other.verifying_key().as_bytes()).is_err());
    let mut t = genesis.clone();
    t.manifest.registry_generation = 2;
    assert!(t.verify(&pk).is_err());
    let mut t = genesis.clone();
    t.manifest.peers[0].peer_uri_digest = b64_32(0);
    assert!(t.verify(&pk).is_err());
    assert!(activation::peer_uri_digest(PeerUriScheme::Http, "Host", 1).is_err());
    assert!(activation::peer_uri_digest(PeerUriScheme::Http, "[::1]", 6335).is_ok());
    assert!(activation::peer_uri_digest(PeerUriScheme::Http, "[::0001]", 6335).is_err());
}

// -------------------------------------------------------------------------------------------
// §6 Legacy server-managed AEAD envelope ($qdrant_sec) — open only.
// KATs from notes 01 §13, generated independently and cross-checked against the legacy Rust
// crate. No repo JSON vector covers them.
// -------------------------------------------------------------------------------------------

const KAT_RK: [u8; 32] = [0x4d; 32];

#[test]
fn legacy_managed_kdf_known_answers() {
    let rk = SecretKey32::from_bytes(KAT_RK);
    for (domain, expect) in [
        (
            managed::PAYLOAD_TEXT_DOMAIN,
            "QfbtEx9h1Z_AeZRFWbWvAviu6HdFxSfSQjCDQd9LI04",
        ),
        (
            managed::METADATA_VALUE_DOMAIN,
            "_EzLV7sNzNIrNBzRmo7inroUsH0CSBO_zVv6SiRP2W8",
        ),
        (
            managed::VECTOR_ENVELOPE_DOMAIN,
            "3I9i6k7jrfOmOdqN5RFwe0_TLpBiji1DTSzt2elw7kg",
        ),
        (
            "qdrant-sec/private-result-oram-bucket-aead/v1",
            "SL4hgm_EQ7-w00GpwvHy2KpxVgU5GWHukbBy5WjOXN4",
        ),
    ] {
        assert_eq!(
            b64_encode(managed::derive_subkey(&rk, domain).unwrap().expose()),
            expect,
            "{domain}"
        );
    }
    let k = managed::derive_subkey_with_context(
        &rk,
        "qdrant-sec/private-result-oram-bucket-aead/v1",
        "qdrant-sec/private-result-oram-client-kdf-context/v1",
        &[
            b"collection-uuid-1",
            b"tenant-a/payload-private-rk",
            &7u64.to_be_bytes(),
        ],
    )
    .unwrap();
    assert_eq!(
        b64_encode(k.expose()),
        "zvYk7bGBFP9kV5xMN2XycW4OZ9KeU0KPvNSwyADJIy8"
    );
}

const KAT_PAYLOAD_AAD: &str = "AAAACnFkcmFudC1zZWMAAAACdjIAAAAMcGF5bG9hZF90ZXh0AAAABGRvY3MAAAAHcG9pbnQtMQAAAARib2R5AAAAAAAAAAtBRVMtMjU2LUdDTQAAAA10ZW5hbnQtYTpkb2NzAAAAE3RlbmFudC1hL3BheWxvYWRAdjEAAAAQQUFFQ0F3UUZCZ2NJQ1FvTAAAABN0ZW5hbnQtYS9wYXlsb2FkLXJrAAAAATMBAAAAGgAAAAxwYXlsb2FkX3RleHQAAQAAAAAAAAAF";

#[test]
fn legacy_managed_payload_known_answer_opens() {
    let marker = serde_json::json!({"$qdrant_sec":{"kind":"payload_text","schema_version":1,"encryption_epoch":5,"envelope":{"version":1,"algorithm":"AES-256-GCM","key_id":"tenant-a:docs","material_fingerprint":"tenant-a/payload@v1","rk_id":"tenant-a/payload-rk","rk_epoch":3,"nonce":"AAECAwQFBgcICQoL","ciphertext":"hfmeZlSNg4cPB780w3HQbh0n6IjTNwFOP4p-"}}});
    let stored = LegacyStoredPayload::from_marker_value(&marker).unwrap();
    // Re-serialization reproduces the legacy field order and omissions.
    assert_eq!(
        serde_json::to_value(&stored).unwrap(),
        marker["$qdrant_sec"]
    );
    let ctx = LegacyAadContext {
        purpose: LegacyPurpose::PayloadText,
        collection: "docs",
        point_id: "point-1",
        field_path: "body",
        vector_name: "",
    };
    let suffix = managed::payload_suffix("payload_text", 1, 5);
    assert_eq!(
        b64_encode(&managed::envelope_aad(&ctx, &stored.envelope, &suffix)),
        KAT_PAYLOAD_AAD
    );

    let rk = SecretKey32::from_bytes(KAT_RK);
    let pt =
        managed::open_stored_payload(&rk, &stored, "docs", "point-1", "body", Some(5), Some(1))
            .unwrap();
    assert_eq!(pt.expose(), b"hello world");
    let pt =
        managed::open_stored_payload(&rk, &stored, "docs", "point-1", "body", None, None).unwrap();
    assert_eq!(pt.expose(), b"hello world");

    // Every binding fails closed.
    for (c, p, fp) in [
        ("docs2", "point-1", "body"),
        ("docs", "point-2", "body"),
        ("docs", "point-1", "title"),
    ] {
        assert!(managed::open_stored_payload(&rk, &stored, c, p, fp, None, None).is_err());
    }
    assert!(
        managed::open_stored_payload(&rk, &stored, "docs", "point-1", "body", Some(6), None)
            .is_err()
    );
    assert!(
        managed::open_stored_payload(
            &SecretKey32::from_bytes([1; 32]),
            &stored,
            "docs",
            "point-1",
            "body",
            None,
            None
        )
        .is_err()
    );
    let mut t = stored.clone();
    t.encryption_epoch = 6;
    assert!(managed::open_stored_payload(&rk, &t, "docs", "point-1", "body", None, None).is_err());
    let mut t = stored.clone();
    t.envelope.rk_epoch = None;
    assert!(managed::open_stored_payload(&rk, &t, "docs", "point-1", "body", None, None).is_err());
    let mut t = stored.clone();
    t.envelope.nonce = "AAECAwQFBgcICQo".into();
    assert!(managed::open_stored_payload(&rk, &t, "docs", "point-1", "body", None, None).is_err());
    // Marker must be the only key.
    let mut two = marker.clone();
    two["x"] = serde_json::json!(1);
    assert!(LegacyStoredPayload::from_marker_value(&two).is_err());
}

#[test]
fn legacy_managed_v1_aad_known_answer_opens() {
    let env: LegacyEncryptedEnvelope = serde_json::from_value(serde_json::json!({"version":1,"algorithm":"AES-256-GCM","key_id":"tenant-a:docs","material_fingerprint":"tenant-a/payload@v1","nonce":"AAECAwQFBgcICQoL","ciphertext":"hfmeZlSNg4cPB79xow8q_89UWarq_2jSd-P1"})).unwrap();
    let ctx = LegacyAadContext {
        purpose: LegacyPurpose::PayloadText,
        collection: "docs",
        point_id: "point-1",
        field_path: "body",
        vector_name: "",
    };
    let aad = managed::envelope_aad(&ctx, &env, b"");
    assert!(b64_encode(&aad).ends_with("QUFFQ0F3UUZCZ2NJQ1FvTAEAAAAA"));
    let key = managed::derive_subkey(
        &SecretKey32::from_bytes(KAT_RK),
        managed::PAYLOAD_TEXT_DOMAIN,
    )
    .unwrap();
    assert_eq!(
        managed::open_envelope(&key, &ctx, &env, b"")
            .unwrap()
            .expose(),
        b"hello world"
    );
}

/// Independent reference implementation of the legacy seal (byte layout written out by hand,
/// not via the library's AAD builder) → the library must open it.
fn reference_legacy_seal(
    rk: &[u8; 32],
    kind: &str,
    ckks: Option<&str>,
    nonce: [u8; 12],
    plaintext: &[u8],
) -> Value {
    fn p32(out: &mut Vec<u8>, v: &[u8]) {
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(v);
    }
    let domain = match (kind, ckks) {
        (_, Some(_)) => "qdrant-sec/vector-envelope/v1",
        ("metadata_value", None) => "qdrant-sec/metadata-value/v1",
        _ => "qdrant-sec/payload-text/v1",
    };
    let mut dk = [0u8; 32];
    {
        use ring::hkdf::{HKDF_SHA256, Salt};
        struct L;
        impl ring::hkdf::KeyType for L {
            fn len(&self) -> usize {
                32
            }
        }
        Salt::new(HKDF_SHA256, b"qdrant-sec-aead-master-key-v1")
            .extract(rk)
            .expand(&[domain.as_bytes()], L)
            .unwrap()
            .fill(&mut dk)
            .unwrap();
    }
    let nonce_b64 = b64_encode(&nonce);
    let mut aad = Vec::new();
    let (purpose, field, vector) = match ckks {
        Some(v) => ("ckks_vector", "", v),
        None => (kind, "f.g", ""),
    };
    for v in [
        "qdrant-sec",
        "v2",
        purpose,
        "coll-uuid",
        "p-9",
        field,
        vector,
        "AES-256-GCM",
        "kid",
        "fp/1",
        &nonce_b64,
    ] {
        p32(&mut aad, v.as_bytes());
    }
    p32(&mut aad, b"rk/1");
    p32(&mut aad, b"12");
    aad.push(1);
    let mut suffix = Vec::new();
    if ckks.is_some() {
        suffix.push(1);
        p32(&mut suffix, b"openfhe-ckks");
    } else {
        p32(&mut suffix, kind.as_bytes());
        suffix.extend_from_slice(&2u16.to_be_bytes());
        suffix.extend_from_slice(&9u64.to_be_bytes());
    }
    p32(&mut aad, &suffix);
    let ct = aead::seal(&AeadKey::from_bytes(dk), &Nonce(nonce), &aad, plaintext).unwrap();
    let env = serde_json::json!({"version":1,"algorithm":"AES-256-GCM","key_id":"kid","material_fingerprint":"fp/1","rk_id":"rk/1","rk_epoch":12,"nonce":nonce_b64,"ciphertext":b64_encode(&ct)});
    if ckks.is_some() {
        env
    } else {
        serde_json::json!({"$qdrant_sec":{"kind":kind,"schema_version":2,"encryption_epoch":9,"envelope":env}})
    }
}

#[test]
fn legacy_managed_reference_seal_roundtrip() {
    let rk_bytes = [0x33u8; 32];
    let rk = SecretKey32::from_bytes(rk_bytes);
    for kind in ["payload_text", "metadata_value"] {
        let marker = reference_legacy_seal(&rk_bytes, kind, None, [7; 12], b"legacy secret");
        let stored = LegacyStoredPayload::from_marker_value(&marker).unwrap();
        let pt =
            managed::open_stored_payload(&rk, &stored, "coll-uuid", "p-9", "f.g", Some(9), Some(2))
                .unwrap();
        assert_eq!(pt.expose(), b"legacy secret", "{kind}");
        assert!(
            managed::open_stored_payload(&rk, &stored, "coll-uuid", "p-9", "f.h", None, None)
                .is_err()
        );
    }
    let env_json =
        reference_legacy_seal(&rk_bytes, "", Some("embedding"), [8; 12], b"{\"ckks\":1}");
    let env: LegacyEncryptedEnvelope = serde_json::from_value(env_json).unwrap();
    let pt = managed::open_ckks_vector(&rk, &env, "coll-uuid", "p-9", "embedding").unwrap();
    assert_eq!(pt.expose(), b"{\"ckks\":1}");
    assert!(managed::open_ckks_vector(&rk, &env, "coll-uuid", "p-9", "other").is_err());
    // Unsupported kind is refused before any key use.
    let mut marker = reference_legacy_seal(&rk_bytes, "payload_text", None, [7; 12], b"x");
    marker["$qdrant_sec"]["kind"] = serde_json::json!("ckks_vector");
    let stored = LegacyStoredPayload::from_marker_value(&marker).unwrap();
    assert!(
        managed::open_stored_payload(&rk, &stored, "coll-uuid", "p-9", "f.g", None, None).is_err()
    );
}
