//! Fixed canonical-byte vectors for v2 messages (spec §22 "protocol").
//!
//! `testdata/v2-vectors.json` is the regression baseline. Regenerate only for an intentional
//! protocol change (which also requires a new domain or schema version):
//! `SEC_REGENERATE_VECTORS=1 cargo test -p sec-protocol --test vectors`.

use std::collections::BTreeMap;
use std::str::FromStr;

use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::head::{RootEntry, StateHead};
use sec_protocol::ids::*;
use sec_protocol::manifest::*;
use sec_protocol::profile::*;
use sec_protocol::request::{OperationStatus, Receipt, RequestMeta, request_digest};
use sec_protocol::wire::*;
use sec_protocol::{Digest32, b64, sha256};

fn d(b: u8) -> Digest32 {
    Digest32([b; 32])
}

fn manifest() -> SecurityManifest {
    SecurityManifest {
        schema_version: 2,
        tenant_id: TenantId::new("tenant-a").unwrap(),
        collection_id: CollectionId::from_str("32345678-90ab-cdef-1234-567890abcdef").unwrap(),
        incarnation_id: IncarnationId::from_str("00000000-0000-4000-8000-000000000001").unwrap(),
        display_name: DisplayName::new("docs").unwrap(),
        profile: Profile::PrivateAnnIdsHidden,
        dimension: 4,
        distance: Distance::Cosine,
        context_digest: None,
        key_id: KeyId::new("tenant-a/private-rk").unwrap(),
        key_epoch: KeyEpoch(7),
        owner_signing_keys: vec![SigningKeyRef {
            key_id: KeyId::new("tenant-a/owner-v1").unwrap(),
            alg: SignatureAlgorithm::Ed25519,
            public_key: vec![9u8; 32],
        }],
        authority: AuthorityRef::Owner,
        limits: Limits::default(),
        result_privacy: ResultPrivacy::IdsHidden,
        payload_protection: PayloadProtection::ClientAead,
        public_fields: vec![],
        ckks: None,
        private_index: Some(PrivateIndexParams {
            hnsw: HnswParams {
                m: 4,
                ef_construction: 16,
                ef_search: 16,
                max_layers: 4,
                fixed_neighbor_slots: 8,
            },
            hnsw_oram: OramParams {
                tree_height: 4,
                bucket_size: 4,
                block_size_bytes: 128,
            },
            result_oram: OramParams {
                tree_height: 4,
                bucket_size: 4,
                block_size_bytes: 256,
            },
            capacity: 32,
            budget: SearchBudget {
                upper_rounds: 2,
                base_rounds: 6,
                paths_per_round: 4,
                result_rounds: 2,
                result_paths_per_round: 2,
                fixed_result_k: 4,
            },
        }),
    }
}

fn head() -> StateHead {
    let m = manifest();
    StateHead {
        collection_id: m.collection_id,
        incarnation_id: m.incarnation_id,
        manifest_digest: m.manifest_digest(),
        data_generation: 1,
        access_revision: 5,
        root_set: vec![
            RootEntry {
                index: IndexName::new("hnsw").unwrap(),
                root: d(1),
            },
            RootEntry {
                index: IndexName::new("result").unwrap(),
                root: d(2),
            },
        ],
        client_checkpoint_commitment: Some(d(3)),
        last_request_digest: Some(d(4)),
    }
}

fn put_extra(extra: &mut Vec<(String, String)>, name: &str, bytes: Vec<u8>) {
    extra.push((format!("{name}.bytes"), b64::encode(&bytes)));
    extra.push((format!("{name}.sha256"), sha256(&bytes).to_b64()));
}

fn vectors() -> BTreeMap<String, String> {
    let m = manifest();
    m.validate().expect("fixture manifest is valid");
    let h = head();
    let meta = RequestMeta {
        tenant_id: m.tenant_id.clone(),
        collection_id: m.collection_id,
        request_id: RequestId::new("req-1").unwrap(),
        request_nonce: RequestNonce([5u8; 16]),
        expected_revision: Some(5),
        policy_digest: m.policy_digest(),
        expires_at_unix_ms: 1_800_000_000_000,
    };
    let commit = PrivateCommitBinding {
        tenant_id: m.tenant_id.clone(),
        collection_id: m.collection_id,
        incarnation_id: m.incarnation_id,
        request_id: meta.request_id.clone(),
        session_id: SessionId::from_str("00000000-0000-4000-8000-0000000000aa").unwrap(),
        kind: SessionKind::Search,
        lease_generation: 3,
        fence: FenceToken(11),
        old_access_revision: 5,
        old_root_set: h.root_set.clone(),
        new_access_revision: 6,
        new_data_generation: 1,
        new_root_set: vec![
            RootEntry {
                index: IndexName::new("hnsw").unwrap(),
                root: d(6),
            },
            RootEntry {
                index: IndexName::new("result").unwrap(),
                root: d(7),
            },
        ],
        read_transcript_digest: d(8),
        writeback_digest: d(9),
        checkpoint_commitment: d(10),
        recovery_grant_digest: None,
    };
    let receipt = Receipt {
        tenant_id: m.tenant_id.clone(),
        collection_id: m.collection_id,
        incarnation_id: m.incarnation_id,
        request_id: meta.request_id.clone(),
        request_digest: d(12),
        operation: Operation::PrivateCommit,
        status: OperationStatus::Committed,
        data_generation: 1,
        access_revision: 6,
        root_set: commit.new_root_set.clone(),
        checkpoint_commitment: Some(d(10)),
        committed_at_unix_ms: 1_700_000_000_000,
    };
    let window = window_digest(
        &m.collection_id,
        &commit.session_id,
        0,
        &IndexName::new("hnsw").unwrap(),
        &[3, 3, 9, 0],
    );
    let mut out = BTreeMap::new();
    let mut put = |name: &str, bytes: Vec<u8>| {
        out.insert(format!("{name}.bytes"), b64::encode(&bytes));
        out.insert(format!("{name}.sha256"), sha256(&bytes).to_b64());
    };
    put("manifest", m.canonical_bytes());
    put("state_head", h.canonical_bytes());
    put("private_commit", commit.canonical_bytes());
    put("receipt", receipt.canonical_bytes());
    out.insert("policy_digest".into(), m.policy_digest().to_b64());
    out.insert(
        "request_digest".into(),
        request_digest(Operation::PrivateCommit, &meta, &commit.canonical_digest()).to_b64(),
    );
    out.insert("window_digest".into(), window.to_b64());
    out.insert(
        "transcript_digest".into(),
        read_transcript_digest(&[window, d(1)]).to_b64(),
    );
    let mut extra: Vec<(String, String)> = Vec::new();
    let filter = PublicFilter::And(vec![
        PublicFilter::Match {
            path: FieldPath::new("category").unwrap(),
            value: PublicValue::Keyword("x".into()),
        },
        PublicFilter::Not(Box::new(PublicFilter::Range {
            path: FieldPath::new("year").unwrap(),
            gte: Some(2000.0),
            lte: None,
        })),
    ]);
    extra.push((
        "public_filter_digest.none".into(),
        public_filter_digest(None).to_b64(),
    ));
    extra.push((
        "public_filter_digest.some".into(),
        public_filter_digest(Some(&filter)).to_b64(),
    ));
    put_extra(
        &mut extra,
        "ckks_query",
        ckks_query_signing_message(
            &m.tenant_id,
            &m.collection_id,
            &m.incarnation_id,
            &meta.request_id,
            &d(13),
            &d(14),
            Some(5),
            10,
            &public_filter_digest(Some(&filter)),
            true,
            1_800_000_000_000,
        ),
    );
    put_extra(
        &mut extra,
        "private_open",
        private_open_signing_message(
            &m.tenant_id,
            &m.collection_id,
            &m.incarnation_id,
            &meta.request_id,
            &SessionKind::Recovery {
                original_session_id: commit.session_id,
            },
            60_000,
            5,
            1_800_000_000_000,
        ),
    );
    put_extra(
        &mut extra,
        "private_abandon",
        private_abandon_signing_message(
            &m.tenant_id,
            &m.collection_id,
            &m.incarnation_id,
            &meta.request_id,
            5,
            1_800_000_000_000,
        ),
    );
    let bucket_item = ExportItem::Bucket(IndexedBucket {
        index: IndexName::new("hnsw").unwrap(),
        bucket: BucketWire {
            bucket_id: 7,
            write_revision: 2,
            ciphertext: vec![1, 2, 3],
        },
    });
    let record_item = ExportItem::Record(RecordView {
        logical_id: LogicalId::new("doc-1").unwrap(),
        version_revision: 3,
        public: [(
            FieldPath::new("category").unwrap(),
            PublicValue::Keyword("x".into()),
        )]
        .into_iter()
        .collect(),
        vector: Some(vec![0.5, -1.0]),
        sealed: None,
        protected: None,
        ckks: None,
        client_payload: None,
        signature: None,
        owner_version: None,
    });
    let items = [
        export_item_digest(&record_item),
        export_item_digest(&bucket_item),
    ];
    extra.push(("export_item.record".into(), items[0].to_b64()));
    extra.push(("export_item.bucket".into(), items[1].to_b64()));
    extra.push((
        "export_content_digest".into(),
        export_content_digest(&items).to_b64(),
    ));
    // Versioned export record (owner record version, tag 3).
    let mut versioned_view = match &record_item {
        ExportItem::Record(r) => r.clone(),
        ExportItem::Bucket(_) => unreachable!(),
    };
    versioned_view.owner_version = Some(0x0102_0304_0506_0708);
    extra.push((
        "export_item.record_v2".into(),
        export_item_digest(&ExportItem::Record(versioned_view)).to_b64(),
    ));
    // Long-lived signed and hashed messages that were not pinned before (review): the owner
    // record signature, the write/delete request body digests and the domain-separated
    // signature wrappers. tools/check-v2-vectors.py recomputes these from the documented
    // layout with an independent implementation.
    let record = signed_record();
    put_extra(
        &mut extra,
        "record_signature",
        record_signing_message(&m.tenant_id, &m.collection_id, &m.incarnation_id, &record),
    );
    let mut versioned = record.clone();
    versioned.owner_version = Some(0x0102_0304_0506_0708);
    put_extra(
        &mut extra,
        "record_signature_v2",
        record_signing_message(
            &m.tenant_id,
            &m.collection_id,
            &m.incarnation_id,
            &versioned,
        ),
    );
    let write = WriteRecordsRequest {
        meta: meta.clone(),
        records: vec![record],
    };
    extra.push((
        "write_body_digest".into(),
        write.body_digest().unwrap().to_b64(),
    ));
    let write_v2 = WriteRecordsRequest {
        meta: meta.clone(),
        records: vec![versioned, write.records[0].clone()],
    };
    extra.push((
        "write_body_digest_v2".into(),
        write_v2.body_digest().unwrap().to_b64(),
    ));
    let delete = DeleteRecordsRequest {
        meta: meta.clone(),
        ids: vec![
            LogicalId::new("doc-1").unwrap(),
            LogicalId::new("doc-2").unwrap(),
        ],
    };
    extra.push(("delete_body_digest".into(), delete.body_digest().to_b64()));
    put_extra(
        &mut extra,
        "manifest_signature",
        manifest_signing_message(&m.manifest_digest()),
    );
    put_extra(
        &mut extra,
        "state_head_signature",
        sec_protocol::head::head_signing_message(&h.canonical_digest()),
    );
    put_extra(
        &mut extra,
        "private_commit_signature",
        private_commit_signing_message(&commit.canonical_digest()),
    );
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

/// A client-produced record with every optional part (owner signature input, write body).
fn signed_record() -> RecordWrite {
    let mut public = PublicFields::new();
    public.insert(
        FieldPath::new("category").unwrap(),
        PublicValue::Keyword("x".into()),
    );
    public.insert(FieldPath::new("year").unwrap(), PublicValue::Integer(-7));
    public.insert(FieldPath::new("score").unwrap(), PublicValue::Float(0.5));
    public.insert(FieldPath::new("flag").unwrap(), PublicValue::Bool(true));
    let mut protected = BTreeMap::new();
    protected.insert(FieldPath::new("body").unwrap(), "hello".to_owned());
    RecordWrite {
        logical_id: LogicalId::new("doc-1").unwrap(),
        vector: Some(vec![0.25, -1.5]),
        protected: Some(protected),
        public,
        ckks: Some(CkksCiphertextWire {
            context_digest: d(15),
            ciphertext: vec![1, 2, 3, 4],
        }),
        client_payload: Some(SealedEnvelopeWire {
            version: 2,
            key_id: KeyId::new("tenant-a/payload").unwrap(),
            key_epoch: KeyEpoch(3),
            writer_epoch: 0,
            nonce: vec![7; 12],
            ciphertext: vec![8; 20],
        }),
        signature: Some(Signature {
            key_id: KeyId::new("tenant-a/owner-v1").unwrap(),
            alg: SignatureAlgorithm::Ed25519,
            bytes: vec![9; 64],
        }),
        owner_version: None,
    }
}

#[test]
fn v2_canonical_vectors_are_stable() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/v2-vectors.json");
    let got = vectors();
    if std::env::var("SEC_REGENERATE_VECTORS").as_deref() == Ok("1") {
        std::fs::write(path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
    }
    let want: BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).unwrap();
    assert_eq!(got, want);
}

/// The pinned messages are recomputed by an implementation that shares no code with this
/// crate (`tools/check-v2-vectors.py`, stdlib Python); CI runs it unconditionally, this test
/// whenever a `python3` is available.
#[test]
fn vectors_match_the_independent_implementation() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/check-v2-vectors.py"
    );
    let out = match std::process::Command::new("python3")
        .arg("-I")
        .arg(script)
        .output()
    {
        Ok(o) => o,
        Err(_) => {
            eprintln!("python3 not available; tools/check-v2-vectors.py runs in CI");
            return;
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains(" 0 mismatches"), "{text}");
}

#[test]
fn manifest_validation_rejects_mismatched_profiles() {
    let mut m = manifest();
    m.result_privacy = ResultPrivacy::IdsVisible;
    assert!(m.validate().is_err());

    let mut m = manifest();
    m.payload_protection = PayloadProtection::ManagedAead;
    assert!(m.validate().is_err());

    let mut m = manifest();
    m.authority = AuthorityRef::Service {
        key: m.owner_signing_keys[0].clone(),
    };
    assert!(m.validate().is_err());

    let mut m = manifest();
    m.public_fields = vec![PublicField {
        path: FieldPath::new("a").unwrap(),
        kind: PublicFieldKind::Keyword,
    }];
    assert!(
        m.validate().is_err(),
        "ids_hidden must not project public fields"
    );

    let mut m = manifest();
    m.private_index.as_mut().unwrap().budget.fixed_result_k = 1000;
    assert!(m.validate().is_err());

    let mut m = manifest();
    m.schema_version = 1;
    assert_eq!(
        m.validate().unwrap_err().code,
        sec_protocol::ErrorCode::PolicyMismatch
    );
}

#[test]
fn manifest_json_rejects_unknown_fields() {
    let m = manifest();
    let mut v = serde_json::to_value(&m).unwrap();
    v.as_object_mut()
        .unwrap()
        .insert("provider_options".into(), serde_json::json!({"x": 1}));
    assert!(serde_json::from_value::<SecurityManifest>(v).is_err());
    let v = serde_json::to_value(&m).unwrap();
    let back: SecurityManifest = serde_json::from_value(v).unwrap();
    assert_eq!(back, m);
}

#[test]
fn record_write_json_shapes() {
    let json = r#"{"logical_id":"p1","vector":[1.0,0.5],"public":{"lang":"en","year":2024,"score":0.5,"ok":true}}"#;
    let r: RecordWrite = serde_json::from_str(json).unwrap();
    assert_eq!(r.public.len(), 4);
    assert_eq!(
        r.public[&FieldPath::new("year").unwrap()],
        PublicValue::Integer(2024)
    );
    assert_eq!(
        r.public[&FieldPath::new("score").unwrap()],
        PublicValue::Float(0.5)
    );
    assert!(serde_json::from_str::<RecordWrite>(r#"{"logical_id":"p1","extra":1}"#).is_err());
    assert!(
        serde_json::from_str::<RecordWrite>(r#"{"logical_id":"p1","public":{"bad path":1}}"#)
            .is_err()
    );
}
