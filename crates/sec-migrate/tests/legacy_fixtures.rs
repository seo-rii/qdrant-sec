//! Fixtures built from the legacy test vectors in `testdata/legacy`: resource-key unwrap for
//! the trusted migration worker, the managed payload KAT, client payload and client CKKS
//! signatures under a trust policy, and the private HNSW/result ORAM manifest signatures.

mod common;

use std::collections::BTreeMap;

use common::*;
use sec_crypto::legacy::ckks::{LegacyClientCkksVector, LegacySignatureRef};
use sec_crypto::legacy::encoding::b64_encode;
use sec_crypto::legacy::managed::LegacyStoredPayload;
use sec_crypto::legacy::payload::{LegacyClientPayloadAad, LegacyClientPayloadEnvelope};
use sec_crypto::sign::SigningKey;
use sec_migrate::descriptor::{
    LegacyFixedBudgetDoc, LegacyHnswDoc, LegacyHnswManifestDoc, LegacyOramDoc,
    LegacyResultManifestDoc,
};
use sec_migrate::keys::{
    ClientCkksPolicy, ClientPayloadPolicy, LegacyKeyring, TRUSTED_WORKER_ACK,
    TrustedMigrationWorker, WorkerAuthorization,
};
use sec_migrate::verify::{verify_client_ckks, verify_client_payload};
use sec_protocol::ErrorCode;
use serde_json::{Value, json};

macro_rules! fixture {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!("../../../testdata/legacy/", $name)))
            .expect("fixture json")
    };
}

fn s(f: &Value, k: &str) -> String {
    f[k].as_str().unwrap_or_else(|| panic!("{k}")).to_owned()
}
fn u(f: &Value, k: &str) -> u64 {
    f[k].as_u64().unwrap_or_else(|| panic!("{k}"))
}
fn case<'a>(f: &'a Value, name: &str) -> &'a Value {
    f["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["name"] == name)
        .expect("case")
}

/// The managed KAT of porting notes 01 §13 (resource key `"M" * 32`).
fn kat_marker() -> Value {
    json!({"$qdrant_sec":{"kind":"payload_text","schema_version":1,"encryption_epoch":5,"envelope":{"version":1,"algorithm":"AES-256-GCM","key_id":"tenant-a:docs","material_fingerprint":"tenant-a/payload@v1","rk_id":"tenant-a/payload-rk","rk_epoch":3,"nonce":"AAECAwQFBgcICQoL","ciphertext":"hfmeZlSNg4cPB780w3HQbh0n6IjTNwFOP4p-"}}})
}

fn rotation_keyring(f: &Value, which: &str) -> Value {
    json!({
        "format": "qdrant-sec-legacy-keyring/v1",
        "master_keys": [
            {"name": s(f, "old_mk_id"), "key_b64": s(f, "old_mk_b64")},
            {"name": s(f, "new_mk_id"), "key_b64": s(f, "new_mk_b64")}
        ],
        "resource_keys": [{
            "key_id": "tenant-a:docs",
            "material_fingerprint": "tenant-a/payload@v1",
            "rk_id": "tenant-a/payload-rk",
            "rk_epoch": u(f, "rk_epoch"),
            "wrapped": {
                "blob": {
                    "version": 1,
                    "algorithm": s(f, "wrap_algorithm"),
                    "mk_id": s(f, &format!("{which}_mk_id")),
                    "nonce": s(f, &format!("{which}_wrapped_nonce")),
                    "wrapped_key": s(f, &format!("{which}_wrapped_key_b64")),
                },
                "material_name": s(f, "material_name"),
                "scope": s(f, "scope"),
                "wrap_algorithm": s(f, "wrap_algorithm"),
            }
        }]
    })
}

fn auth(coll: &str) -> WorkerAuthorization {
    WorkerAuthorization {
        crypto_collection_id: coll.into(),
        operator: "operator".into(),
        ack: TRUSTED_WORKER_ACK.into(),
    }
}

#[test]
fn rotated_wrapped_resource_key_opens_the_managed_kat() {
    let f = fixture!("qdrant-sec-resource-key-rotation-test-vector.json");
    let stored = LegacyStoredPayload::from_marker_value(&kat_marker()).expect("kat");
    for which in ["old", "new"] {
        let ring = LegacyKeyring::from_json(
            &serde_json::to_vec(&rotation_keyring(&f, which)).expect("json"),
        )
        .expect("keyring");
        let w = TrustedMigrationWorker::authorize(ring, auth("docs")).expect("authorize");
        let pt = w
            .open_payload("docs", "point-1", "body", &stored)
            .expect("open");
        assert_eq!(pt.as_slice(), b"hello world");
        // Every binding fails closed.
        assert!(w.open_payload("docs", "point-2", "body", &stored).is_err());
        assert!(w.open_payload("docs", "point-1", "title", &stored).is_err());
        // The worker is authorized for exactly one collection.
        let e = w
            .open_payload("docs2", "point-1", "body", &stored)
            .expect_err("other collection");
        assert_eq!(e.code, ErrorCode::PermissionDenied);
    }
    // Wrong master key: the wrapped resource key does not unwrap.
    let mut bad = rotation_keyring(&f, "old");
    bad["master_keys"][0]["key_b64"] = json!(s(&f, "new_mk_b64"));
    assert!(LegacyKeyring::from_json(&serde_json::to_vec(&bad).expect("json")).is_err());
    // Wrong scope (AAD) as well.
    let mut bad = rotation_keyring(&f, "old");
    bad["resource_keys"][0]["wrapped"]["scope"] = json!("collection:other/payload:body");
    assert!(LegacyKeyring::from_json(&serde_json::to_vec(&bad).expect("json")).is_err());
    // A keyring under another envelope reference does not match.
    let mut other = rotation_keyring(&f, "old");
    other["resource_keys"][0]["rk_id"] = json!("tenant-a/other-rk");
    let w = TrustedMigrationWorker::authorize(
        LegacyKeyring::from_json(&serde_json::to_vec(&other).expect("json")).expect("ring"),
        auth("docs"),
    )
    .expect("authorize");
    assert_eq!(
        w.open_payload("docs", "point-1", "body", &stored)
            .expect_err("no key")
            .code,
        ErrorCode::NotFound
    );
}

#[test]
fn keyring_files_must_be_private_and_worker_needs_ack() {
    let f = fixture!("qdrant-sec-resource-key-rotation-test-vector.json");
    let dir = tempfile::tempdir().expect("dir");
    let p = dir.path().join("keyring.json");
    write_secret(
        &p,
        &serde_json::to_vec(&rotation_keyring(&f, "old")).expect("json"),
    );
    LegacyKeyring::load(&p).expect("0600 keyring loads");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(
        LegacyKeyring::load(&p).expect_err("world readable").code,
        ErrorCode::PermissionDenied
    );
    // Read once through the checked descriptor: a symlink to a private file and a private
    // file in a directory others can write (swappable after a check) are refused as well.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let link = dir.path().join("keyring-link.json");
    std::os::unix::fs::symlink(&p, &link).expect("symlink");
    assert_eq!(
        LegacyKeyring::load(&link).expect_err("symlink").code,
        ErrorCode::PermissionDenied
    );
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).expect("dir");
    let q = shared.join("keyring.json");
    std::fs::copy(&p, &q).expect("copy");
    std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    LegacyKeyring::load(&q).expect("private directory");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    assert_eq!(
        LegacyKeyring::load(&q)
            .expect_err("writable directory")
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        sec_migrate::owner::PlaintextSource::load(&q)
            .expect_err("writable directory")
            .code,
        ErrorCode::PermissionDenied
    );
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let mut a = auth("docs");
    a.ack = "yes".into();
    assert_eq!(
        TrustedMigrationWorker::authorize(LegacyKeyring::new(), a)
            .expect_err("no ack")
            .code,
        ErrorCode::PermissionDenied
    );
}

#[test]
fn client_payload_vector_verifies_under_the_trust_policy() {
    let f = fixture!("qdrant-sec-client-payload-signature-test-vector.json");
    let signer = SigningKey::from_seed(&[3; 32]).expect("seed");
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
            sig: String::new(),
        }),
    };
    let msg = env.signature_message();
    assert_eq!(b64_encode(&msg), s(&f, "signature_message_b64"));
    env.signature.as_mut().expect("sig").sig = b64_encode(&signer.sign(&msg));
    let policy = ClientPayloadPolicy {
        expected_rk_id: s(&f, "rk_id"),
        min_rk_epoch: 1,
        max_rk_epoch: 3,
        signature_public_keys: BTreeMap::from([(s(&f, "signature_key_id"), pk_b64(&signer))]),
    };
    let (c, p, fp) = (
        s(&f, "collection_id"),
        s(&f, "point_id"),
        s(&f, "field_path"),
    );
    verify_client_payload(&c, &p, &fp, &env, &policy).expect("verifies");
    // Wrong context: another collection, point or field.
    for (c2, p2, f2) in [
        ("collection-other", p.as_str(), fp.as_str()),
        (c.as_str(), "point-2", fp.as_str()),
        (c.as_str(), p.as_str(), "document.title"),
    ] {
        assert_eq!(
            verify_client_payload(c2, p2, f2, &env, &policy)
                .expect_err("context")
                .code,
            ErrorCode::ContextMismatch
        );
    }
    // Epoch outside the policy, untrusted signer, tampered ciphertext.
    let mut narrow = policy.clone();
    narrow.max_rk_epoch = 2;
    assert!(verify_client_payload(&c, &p, &fp, &env, &narrow).is_err());
    let mut untrusted = policy.clone();
    untrusted.signature_public_keys = BTreeMap::from([(
        s(&f, "signature_key_id"),
        pk_b64(&SigningKey::from_seed(&[4; 32]).expect("seed")),
    )]);
    assert_eq!(
        verify_client_payload(&c, &p, &fp, &env, &untrusted)
            .expect_err("signer")
            .code,
        ErrorCode::SignatureInvalid
    );
    let mut tampered = env.clone();
    tampered.ciphertext = b64_encode(b"other-ciphertext");
    assert_eq!(
        verify_client_payload(&c, &p, &fp, &tampered, &policy)
            .expect_err("tampered")
            .code,
        ErrorCode::SignatureInvalid
    );
}

#[test]
fn client_ckks_vector_verifies_under_the_trust_policy() {
    let f = fixture!("qdrant-sec-client-ckks-vector-signature-test-vector.json");
    let signer = SigningKey::from_seed(&[2; 32]).expect("seed");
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
            sig: String::new(),
        }),
    };
    let msg = v.signature_message();
    assert_eq!(b64_encode(&msg), s(&f, "signature_message_b64"));
    v.signature.as_mut().expect("sig").sig = b64_encode(&signer.sign(&msg));
    let policy = ClientCkksPolicy {
        key_id: s(&f, "key_id"),
        expected_rk_id: s(&f, "rk_id"),
        min_rk_epoch: 1,
        max_rk_epoch: 3,
        context_digest: s(&f, "context_digest"),
        security_profile: s(&f, "security_profile"),
        max_slots: 8192,
        signature_public_keys: BTreeMap::from([(s(&f, "signature_key_id"), pk_b64(&signer))]),
    };
    let (c, p, n) = (
        s(&f, "collection_id"),
        s(&f, "point_id"),
        s(&f, "vector_name"),
    );
    verify_client_ckks(&c, &p, &n, &v, &policy).expect("verifies");
    assert_eq!(
        verify_client_ckks(&c, &p, "other", &v, &policy)
            .expect_err("vector name")
            .code,
        ErrorCode::ContextMismatch
    );
    // Another CKKS context (e.g. a v2 profile) is refused.
    let mut ctx = policy.clone();
    ctx.context_digest = b64_encode(&[9; 32]);
    assert_eq!(
        verify_client_ckks(&c, &p, &n, &v, &ctx)
            .expect_err("context")
            .code,
        ErrorCode::ContextMismatch
    );
    let mut prof = policy.clone();
    prof.security_profile = "ckks-v2-n8192-d2-s50".into();
    assert!(verify_client_ckks(&c, &p, &n, &v, &prof).is_err());
    let mut t = v.clone();
    t.slots = 3;
    assert_eq!(
        verify_client_ckks(&c, &p, &n, &t, &policy)
            .expect_err("tampered")
            .code,
        ErrorCode::SignatureInvalid
    );
}

#[test]
fn private_manifest_vectors_verify() {
    let hf = fixture!("qdrant-sec-private-hnsw-oram-signature-test-vector.json");
    let hc = case(&hf, "manifest");
    let hkey = SigningKey::from_seed(&[7; 32]).expect("seed");
    let hkid = s(hc, "signature_key_id");
    let mut h = LegacyHnswManifestDoc {
        version: 1,
        provider: s(&hf, "provider"),
        binding: s(&hf, "binding"),
        collection_id: "collection-uuid-1".into(),
        vector_name: "text".into(),
        key_id: "tenant-a/vector-private-rk".into(),
        rk_id: "tenant-a/vector-private-rk".into(),
        rk_epoch: 7,
        dim: 1536,
        distance: "cosine".into(),
        hnsw: LegacyHnswDoc {
            m: 32,
            ef_construction: 128,
            max_layers: 16,
            fixed_neighbor_slots: 64,
        },
        oram: LegacyOramDoc {
            kind: "path_oram".into(),
            bucket_size: 4,
            block_size_bytes: 16384,
            tree_height: 24,
            path_batch_size: 8,
        },
        fixed_budget: LegacyFixedBudgetDoc {
            enabled: true,
            upper_layer_steps: 32,
            base_layer_steps: 256,
            paths_per_round: 8,
            fixed_result_k: 10,
        },
        index_epoch: 42,
        root_hash: b64_encode(&[42; 32]),
        bucket_count: (1 << 25) - 1,
        logical_node_count: 500_000,
        dummy_node_count: 24_288,
        result_privacy: "ids_visible".into(),
        owner_signing_key_id: hkid.clone(),
        created_at_unix: 0,
        signature: LegacySignatureRef {
            alg: "ed25519".into(),
            key_id: hkid.clone(),
            sig: s(hc, "signature_b64"),
        },
    };
    assert_eq!(
        b64_encode(&h.signed_fields().signature_message()),
        s(hc, "signature_message_b64")
    );
    let keys = BTreeMap::from([
        (hkid.clone(), pk_b64(&hkey)),
        (
            s(
                case(
                    &fixture!("qdrant-sec-private-result-oram-signature-test-vector.json"),
                    "manifest",
                ),
                "signature_key_id",
            ),
            pk_b64(&SigningKey::from_seed(&[11; 32]).expect("seed")),
        ),
    ]);
    h.verify(&keys).expect("hnsw manifest verifies");
    // A changed checkpoint no longer verifies.
    let mut t = h.clone();
    t.index_epoch = 43;
    assert_eq!(
        t.verify(&keys).expect_err("epoch").code,
        ErrorCode::SignatureInvalid
    );
    let mut t = h.clone();
    t.root_hash = b64_encode(&[43; 32]);
    assert!(t.verify(&keys).is_err());
    h.signature.key_id = "untrusted".into();
    assert!(h.verify(&keys).is_err());

    let rf = fixture!("qdrant-sec-private-result-oram-signature-test-vector.json");
    let rc = case(&rf, "manifest");
    let rkid = s(rc, "signature_key_id");
    let r = LegacyResultManifestDoc {
        version: 1,
        provider: s(&rf, "provider"),
        binding: s(&rf, "binding"),
        collection_id: "collection-uuid-1".into(),
        key_id: "tenant-a/payload-private-rk".into(),
        rk_id: "tenant-a/payload-private-rk".into(),
        rk_epoch: 7,
        oram: LegacyOramDoc {
            kind: "path_oram".into(),
            bucket_size: 4,
            block_size_bytes: 8192,
            tree_height: 24,
            path_batch_size: 8,
        },
        index_epoch: 42,
        root_hash: b64_encode(&[42; 32]),
        bucket_count: (1 << 25) - 1,
        logical_result_count: 700,
        dummy_result_count: 324,
        owner_signing_key_id: s(case(&rf, "commit"), "signature_key_id"),
        created_at_unix: 0,
        signature: LegacySignatureRef {
            alg: "ed25519".into(),
            key_id: rkid.clone(),
            sig: s(rc, "signature_b64"),
        },
    };
    assert_eq!(
        b64_encode(&r.signed_fields().signature_message()),
        s(rc, "signature_message_b64")
    );
    if r.owner_signing_key_id == rkid {
        r.verify(&keys).expect("result manifest verifies");
    } else {
        // The result manifest must be signed by the owner key it names.
        assert_eq!(
            r.verify(&keys).expect_err("owner key").code,
            ErrorCode::SignatureInvalid
        );
    }
    let mut t = r.clone();
    t.owner_signing_key_id = "someone-else".into();
    assert!(t.verify(&keys).is_err());
}
