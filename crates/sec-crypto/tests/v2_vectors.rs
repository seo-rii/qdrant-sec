//! Frozen v2 crypto vectors (KDF info/keys, envelope AAD/ciphertext/encoding, bucket framing,
//! Merkle hashes, managed nonces, signature messages).
//!
//! `testdata/v2-crypto-vectors.json` is the regression baseline. Regenerate only for an
//! intentional change (which also needs a new domain or version):
//! `SEC_REGENERATE_VECTORS=1 cargo test -p sec-crypto --test v2_vectors`.

use std::collections::BTreeMap;

use sec_crypto::SecretKey32;
use sec_crypto::aead::{AeadKey, Nonce};
use sec_crypto::envelope::{
    BucketAad, EnvelopeBinding, ObjectRef, SealedEnvelope, bucket_plaintext_len, seal_bucket,
};
use sec_crypto::kdf::{KdfContext, KdfPurpose, derive_secret};
use sec_crypto::merkle::{full_tree, node_hash};
use sec_crypto::nonce::managed_nonce;
use sec_crypto::sign::{self, SigningKey};
use sec_protocol::b64;
use sec_protocol::ids::*;
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::request::{OperationStatus, Receipt};
use sec_protocol::wire::{
    CkksCiphertextWire, PublicFields, PublicValue, RecordWrite, SessionGrant, SessionKind,
    record_signing_message,
};
use sec_protocol::{Digest32, sha256};
use uuid::Uuid;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/testdata/v2-crypto-vectors.json"
);

fn coll() -> CollectionId {
    CollectionId(Uuid::from_u128(0x32345678_90ab_cdef_1234_567890abcdef))
}

fn inc() -> IncarnationId {
    IncarnationId(Uuid::from_u128(0x00000000_0000_4000_8000_000000000001))
}

fn kid(s: &str) -> KeyId {
    KeyId::new(s).unwrap()
}

fn vectors() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut put = |k: &str, v: &[u8]| {
        out.insert(k.to_string(), b64::encode(v));
    };
    let master = SecretKey32::from_bytes([0x4d; 32]);
    let base = KdfContext::new(
        KdfPurpose::Checkpoint,
        coll(),
        inc(),
        kid("tenant-a/master"),
        KeyEpoch(7),
    );
    for (name, p) in [
        (
            "oram-bucket",
            KdfPurpose::OramBucket(IndexName::new("hnsw").unwrap()),
        ),
        ("checkpoint", KdfPurpose::Checkpoint),
        ("client-payload", KdfPurpose::ClientPayload),
        ("managed-aead", KdfPurpose::ManagedAead { writer_epoch: 3 }),
        ("journal", KdfPurpose::Journal),
        ("op-seed", KdfPurpose::OpSeed(b"dummy-leaves".to_vec())),
    ] {
        let ctx = base.with_purpose(p);
        put(&format!("kdf.{name}.info"), &ctx.info());
        put(
            &format!("kdf.{name}.key"),
            derive_secret(&master, &ctx).unwrap().expose(),
        );
    }

    let key = AeadKey::from_bytes([0x11; 32]);
    let binding = EnvelopeBinding {
        profile: Profile::ManagedPayload,
        collection_id: coll(),
        incarnation_id: inc(),
        object: ObjectRef::Logical {
            logical_id: LogicalId::new("doc-1").unwrap(),
            field_path: Some(FieldPath::new("body").unwrap()),
        },
        key_id: kid("svc/data"),
        key_epoch: KeyEpoch(2),
        writer_epoch: 3,
        context_digest: Some(Digest32([0x22; 32])),
    };
    put("envelope.logical.aad", &binding.aad(11));
    let env =
        SealedEnvelope::seal(&key, binding, managed_nonce(3, 9), b"hello world", 1024).unwrap();
    put("envelope.logical.ciphertext", &env.ciphertext);
    put("envelope.logical.bytes", &env.to_bytes());
    let tenant = sec_protocol::ids::TenantId::new("tenant-a").unwrap();
    put(
        "envelope.tenant.aad",
        &env.binding.aad_for(Some(&tenant), 11),
    );
    let env3 = SealedEnvelope::seal_tenant(
        &key,
        env.binding.clone(),
        tenant.clone(),
        managed_nonce(3, 10),
        b"hello world",
        1024,
    )
    .unwrap();
    put("envelope.tenant.bytes", &env3.to_bytes());
    let mctx = base
        .with_purpose(KdfPurpose::ManagedAead { writer_epoch: 3 })
        .with_tenant(tenant);
    put("kdf.managed-aead-tenant.info", &mctx.info());
    put(
        "kdf.managed-aead-tenant.key",
        derive_secret(&master, &mctx).unwrap().expose(),
    );

    let ba = BucketAad {
        profile: Profile::PrivateAnnIdsVisible,
        collection_id: coll(),
        incarnation_id: inc(),
        index: IndexName::new("result").unwrap(),
        bucket_id: 5,
        write_revision: 6,
        key_id: kid("owner/pi"),
        key_epoch: KeyEpoch(1),
        plaintext_len: bucket_plaintext_len(2, 4).unwrap(),
    };
    put("bucket.aad", &ba.aad());
    put(
        "bucket.framed",
        &seal_bucket(
            &key,
            &ba,
            &Nonce([0x33; 12]),
            &vec![0x44; ba.plaintext_len as usize],
        )
        .unwrap(),
    );

    let hnsw = IndexName::new("hnsw").unwrap();
    put(
        "merkle.node_hash",
        &node_hash(
            &hnsw,
            1,
            2,
            &sha256(b"ct"),
            &Digest32([3; 32]),
            &Digest32([4; 32]),
        )
        .0,
    );
    let tree: Vec<(u64, u64, Vec<u8>)> = (0..7).map(|i| (i, 100 + i, vec![i as u8; 3])).collect();
    put(
        "merkle.root.h2",
        &full_tree(&hnsw, 2, &tree).unwrap().root.0,
    );
    put(
        "nonce.managed",
        &managed_nonce(0x0102_0304, 0x0506_0708_090a_0b0c).0,
    );

    let svc = SigningKey::from_seed(&[0x25; 32]).unwrap();
    let grant = SessionGrant {
        session_id: SessionId(Uuid::from_u128(9)),
        collection_id: coll(),
        incarnation_id: inc(),
        kind: SessionKind::Recovery {
            original_session_id: SessionId(Uuid::from_u128(8)),
        },
        lease_generation: 2,
        fence: FenceToken(3),
        baseline_revision: 4,
        baseline_roots: vec![],
        expires_at_unix_ms: 5,
        recorded_windows: vec![],
        original_commit_digest: Some(Digest32([6; 32])),
    };
    put(
        "sign.session_grant.message",
        &sign::session_grant_message(&grant),
    );
    let sg = sign::sign_session_grant(&svc, &kid("svc/authority"), grant);
    put("sign.session_grant.signature", &sg.signature.bytes);
    put(
        "sign.session_grant.signed_digest",
        &sign::signed_session_grant_digest(&sg).0,
    );
    let receipt = Receipt {
        tenant_id: TenantId::new("tenant-a").unwrap(),
        collection_id: coll(),
        incarnation_id: inc(),
        request_id: RequestId::new("req-1").unwrap(),
        request_digest: Digest32([1; 32]),
        operation: Operation::PrivateCommit,
        status: OperationStatus::Committed,
        data_generation: 1,
        access_revision: 2,
        root_set: vec![],
        checkpoint_commitment: Some(Digest32([2; 32])),
        committed_at_unix_ms: 3,
    };
    // Owner record signature (client-produced records; long-lived: verified again on export
    // import and migration).
    let owner = SigningKey::from_seed(&[0x31; 32]).unwrap();
    let tenant_a = TenantId::new("tenant-a").unwrap();
    let mut public = PublicFields::new();
    public.insert(
        FieldPath::new("category").unwrap(),
        PublicValue::Keyword("x".into()),
    );
    let record = RecordWrite {
        logical_id: LogicalId::new("doc-1").unwrap(),
        vector: None,
        protected: None,
        public,
        ckks: Some(CkksCiphertextWire {
            context_digest: Digest32([0x0f; 32]),
            ciphertext: vec![1, 2, 3, 4],
        }),
        client_payload: None,
        signature: None,
        owner_version: None,
    };
    let scope = sign::RecordScope {
        tenant: &tenant_a,
        collection: &coll(),
        incarnation: &inc(),
    };
    put(
        "sign.record.message",
        &record_signing_message(&tenant_a, &coll(), &inc(), &record),
    );
    put(
        "sign.record.signature",
        &sign::sign_record(&owner, &kid("tenant-a/owner-v1"), scope, &record).bytes,
    );
    put("sign.record.public_key", owner.verifying_key().as_bytes());
    put("sign.receipt.message", &sign::receipt_message(&receipt));
    put(
        "sign.receipt.signature",
        &sign::sign_receipt(&svc, &kid("svc/authority"), receipt)
            .signature
            .bytes,
    );
    out
}

#[test]
fn v2_crypto_vectors_are_stable() {
    let got = vectors();
    if std::env::var("SEC_REGENERATE_VECTORS").as_deref() == Ok("1") {
        let json = serde_json::to_string_pretty(&got).unwrap();
        fs_err::write(PATH, json + "\n").unwrap();
        return;
    }
    let text = fs_err::read_to_string(PATH).unwrap();
    let want: BTreeMap<String, String> = serde_json::from_str(&text).unwrap();
    assert_eq!(
        got.keys().collect::<Vec<_>>(),
        want.keys().collect::<Vec<_>>()
    );
    for (k, v) in &want {
        assert_eq!(&got[k], v, "vector {k} changed");
    }
}

#[test]
fn frozen_envelope_still_opens() {
    let text = fs_err::read_to_string(PATH).unwrap();
    let want: BTreeMap<String, String> = serde_json::from_str(&text).unwrap();
    let bytes = b64::decode(&want["envelope.logical.bytes"]).unwrap();
    let env = SealedEnvelope::from_bytes(&bytes, 1024).unwrap();
    let pt = env.open(&AeadKey::from_bytes([0x11; 32]), 1024).unwrap();
    assert_eq!(pt.expose(), b"hello world");
}
