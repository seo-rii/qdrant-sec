//! End-to-end migrations into an in-process sec-service (MemStore): managed re-encryption,
//! client CKKS re-binding (fake CKKS backend), trusted CKKS plaintext ingest and a private
//! ORAM rebuild — each validated and certified, and the certificate checked against the
//! destination state and the legacy source (wrong identity / checkpoint rejected).
//!
//! The managed search-quality check needs Qdrant (`SEC_TEST_QDRANT_URL`, required with
//! `SEC_REQUIRE_QDRANT=1`); without it the check is recorded as not run and not required.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use sec_ckks::fake::FakeBackend;
use sec_client::records::managed_record;
use sec_client::records::write_request;
use sec_client::{
    ClientCkksContext, NonceBudgetStore, OwnerKeys, PayloadSealer, SecClient, new_request_id,
};
use sec_migrate::certificate::{
    MigrationCertificate, sign_certificate, verify_certificate, verify_certificate_plaintext,
};
use sec_migrate::descriptor::LegacyCollectionDescriptor;
use sec_migrate::extract::ExtractInputs;
use sec_migrate::owner::{
    CkksEncrypt, LegacyCheckpointRef, PlaintextRecord, PlaintextSource, TrustBasis,
};
use sec_migrate::plan::DestinationPlan;
use sec_migrate::run::{MigrationOutcome, MigrationRequest, SourceRecheck, migrate};
use sec_migrate::scroll::{FileScrollSource, LegacySnapshot, read_snapshot};
use sec_migrate::validate::SearchCheck;
use sec_protocol::ErrorCode;
use sec_protocol::ids::LogicalId;
use sec_protocol::profile::Profile;
use sec_protocol::wire::GetRecordsRequest;
use serde_json::{Value, json};

const DIM: usize = 8;
const N: usize = 12;

async fn snapshot(points: &[Value]) -> (tempfile::TempDir, LegacySnapshot) {
    let dir = tempfile::tempdir().expect("dir");
    let files = write_scroll(dir.path(), points, 5);
    let mut src = FileScrollSource::new("e2e", files).expect("source");
    let snap = read_snapshot("docs", &mut src, 10_000)
        .await
        .expect("snapshot");
    (dir, snap)
}

fn plan(v: Value) -> DestinationPlan {
    let mut base = json!({
        "tenant_id": TENANT,
        "display_name": "docs-v2",
        "public_fields": [{"path": "lang", "kind": "keyword"}],
        "managed_key": {"key_id": MANAGED_KEY, "key_epoch": 1},
    });
    if let (Some(b), Some(o)) = (base.as_object_mut(), v.as_object()) {
        for (k, x) in o {
            b.insert(k.clone(), x.clone());
        }
    }
    serde_json::from_value(base).expect("plan")
}

fn plaintext(n: usize, payload: bool, cp: Option<LegacyCheckpointRef>) -> PlaintextSource {
    let records = vectors(n, DIM, 21)
        .into_iter()
        .enumerate()
        .map(|(i, v)| PlaintextRecord {
            id: (i + 1).to_string(),
            vector: Some(v),
            payload: if payload {
                BTreeMap::from([("secret".to_owned(), format!("client secret {}", i + 1))])
            } else {
                BTreeMap::new()
            },
        })
        .collect();
    PlaintextSource::new(COLL, cp, records).expect("source")
}

#[allow(clippy::too_many_arguments)]
async fn run_migration(
    client: &SecClient,
    snap: &LegacySnapshot,
    d: &LegacyCollectionDescriptor,
    p: &DestinationPlan,
    legacy: ExtractInputs<'_>,
    owner: Arc<OwnerKeys>,
    enc: Option<&dyn CkksEncrypt>,
    cc: Option<&ClientCkksContext>,
) -> sec_protocol::SecError {
    migrate(MigrationRequest {
        snapshot: snap,
        descriptor: d,
        plan: p,
        legacy,
        client,
        owner,
        ckks_encryptor: enc,
        client_ckks_context: cc,
        source_recheck: None,
        now_unix_ms: 1_800_000_000_000,
    })
    .await
    .expect_err("migration must fail")
}

/// The certificate verifies against the pinned owner key, the destination's current state and
/// the legacy source; every other combination is refused.
async fn check_certificate(
    client: &SecClient,
    out: &MigrationOutcome,
    owner: &OwnerKeys,
    snap: &LegacySnapshot,
    d: &LegacyCollectionDescriptor,
) {
    let cert = &out.certificate;
    let cid = out.imported.manifest.manifest.collection_id;
    let view = client.get_collection(&cid).await.expect("view");
    verify_certificate(cert, &owner.signing_key_ref(), Some(&view), Some((snap, d)))
        .expect("certificate verifies");
    // JSON round trip.
    let back = MigrationCertificate::from_json(&cert.to_json().expect("json")).expect("parse");
    assert_eq!(&back, cert);
    // The certificate holds digests and counts only: no plaintext.
    let text = String::from_utf8(cert.to_json().expect("json")).expect("utf8");
    assert!(!text.contains("secret"), "certificate leaks plaintext");

    // Another owner key.
    let dir = tempfile::tempdir().expect("dir");
    let mallory = owner_keys(dir.path());
    assert_eq!(
        verify_certificate(cert, &mallory.signing_key_ref(), None, None)
            .expect_err("owner")
            .code,
        ErrorCode::SignatureInvalid
    );
    // Any edit breaks the signature.
    let mut t = cert.clone();
    t.body.destination.data_generation += 1;
    assert_eq!(
        verify_certificate(&t, &owner.signing_key_ref(), None, None)
            .expect_err("edited")
            .code,
        ErrorCode::SignatureInvalid
    );
    let mut t = cert.clone();
    t.body.source.point_count += 1;
    assert!(verify_certificate(&t, &owner.signing_key_ref(), None, None).is_err());
    // Wrong destination identity: same signed certificate, view of another incarnation.
    let mut other = view.clone();
    other.manifest.manifest.incarnation_id = sec_protocol::ids::IncarnationId::new_random();
    assert_eq!(
        verify_certificate(cert, &owner.signing_key_ref(), Some(&other), None)
            .expect_err("identity")
            .code,
        ErrorCode::ContextMismatch
    );
    let mut other = view.clone();
    other.policy_digest = sec_protocol::Digest32::ZERO;
    assert_eq!(
        verify_certificate(cert, &owner.signing_key_ref(), Some(&other), None)
            .expect_err("policy")
            .code,
        ErrorCode::ContextMismatch
    );
    // Wrong legacy source: another collection, another source state.
    let mut d2 = d.clone();
    d2.crypto_collection_id = "another-collection".into();
    assert_eq!(
        verify_certificate(cert, &owner.signing_key_ref(), None, Some((snap, &d2)))
            .expect_err("source identity")
            .code,
        ErrorCode::ContextMismatch
    );
    let mut s2 = snap.clone();
    s2.points.pop();
    if !snap.points.is_empty() {
        assert_eq!(
            verify_certificate(cert, &owner.signing_key_ref(), None, Some((&s2, d)))
                .expect_err("source state")
                .code,
            ErrorCode::StaleRevision
        );
    }
}

/// A source re-read that returns a fixed digest.
struct FixedRecheck(sec_protocol::Digest32);

#[async_trait::async_trait]
impl SourceRecheck for FixedRecheck {
    async fn source_digest(&self) -> Result<sec_protocol::Digest32, sec_protocol::SecError> {
        Ok(self.0)
    }
}

/// An owner-attested certificate names the plaintext export's digest, never claims a legacy
/// decryption, and a certificate whose basis contradicts its digest is refused even when
/// signed.
fn check_owner_attested(out: &MigrationOutcome, owner: &OwnerKeys, src: &PlaintextSource) {
    let cert = &out.certificate;
    let s = &cert.body.source;
    assert_eq!(s.trust_basis, TrustBasis::OwnerAttestedPlaintext);
    assert_eq!(s.plaintext_digest, Some(src.digest()));
    verify_certificate_plaintext(cert, src).expect("plaintext matches");
    let mut other = src.records.clone();
    other.pop();
    let other = PlaintextSource::new(
        src.crypto_collection_id.clone(),
        src.checkpoint.clone(),
        other,
    )
    .expect("source");
    assert_eq!(
        verify_certificate_plaintext(cert, &other)
            .expect_err("other export")
            .code,
        ErrorCode::IntegrityViolation
    );
    let mut body = cert.body.clone();
    body.source.trust_basis = TrustBasis::LegacyDecryption;
    let forged = sign_certificate(owner, body).expect("sign");
    assert_eq!(
        verify_certificate(&forged, &owner.signing_key_ref(), None, None)
            .expect_err("inconsistent basis")
            .code,
        ErrorCode::IntegrityViolation
    );
}

async fn delete(client: &SecClient, out: &MigrationOutcome) {
    let cid = out.imported.manifest.manifest.collection_id;
    client
        .delete_collection(&cid, &new_request_id("cleanup").expect("rid"))
        .await
        .expect("delete destination");
}

fn managed_points(n: usize) -> Vec<Value> {
    vectors(n, DIM, 21)
        .into_iter()
        .enumerate()
        .map(|(i, v)| {
            let id = (i + 1).to_string();
            json!({
                "id": i + 1,
                "vector": v,
                "payload": {
                    "body": managed_marker(COLL, &id, "body", &format!("secret body {id}"), 5),
                    "lang": if i % 2 == 0 { "en" } else { "ko" },
                }
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_payload_migration() {
    let q = qdrant_env();
    let h = Harness::start(None, q.as_ref()).await;
    let client = h.client();
    let (_d, snap) = snapshot(&managed_points(N)).await;
    let desc = descriptor(json!({}));
    let keys_dir = tempfile::tempdir().expect("dir");
    let owner = owner_keys(keys_dir.path());
    let worker = worker_for(COLL);
    let t = trust();
    let p = plan(json!({"validation": {
        "sample": 6,
        "top_k": 3,
        "min_recall": 0.99,
        "require_search_check": q.is_some(),
        "search_wait_ms": if q.is_some() { 30_000 } else { 300 },
    }}));
    let legacy = ExtractInputs {
        trust: Some(&t),
        worker: Some(&worker),
        ..ExtractInputs::default()
    };

    // Refusals before anything is created.
    let mut unfrozen = desc.clone();
    unfrozen.source_frozen = false;
    let e = run_migration(
        &client,
        &snap,
        &unfrozen,
        &p,
        legacy,
        owner.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(e.code, ErrorCode::StaleRevision);
    let e = run_migration(
        &client,
        &snap,
        &desc,
        &p,
        ExtractInputs::default(),
        owner.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(e.code, ErrorCode::PermissionDenied, "{}", e.message);

    let out = migrate(MigrationRequest {
        snapshot: &snap,
        descriptor: &desc,
        plan: &p,
        legacy,
        client: &client,
        owner: owner.clone(),
        ckks_encryptor: None,
        client_ckks_context: None,
        source_recheck: None,
        now_unix_ms: 1_800_000_000_000,
    })
    .await
    .expect("migration");
    let m = &out.imported.manifest.manifest;
    assert_eq!(m.profile, Profile::ManagedPayload);
    // Decrypted by the trusted migration worker: no owner attestation.
    assert_eq!(
        out.certificate.body.source.trust_basis,
        TrustBasis::LegacyDecryption
    );
    assert_eq!(out.certificate.body.source.plaintext_digest, None);
    assert_eq!(out.validation.destination_records, N as u64);
    assert_eq!(out.validation.key_bindings_checked, N as u64);
    assert!(out.validation.payloads_compared > 0);
    assert_eq!(out.verification.managed_opened, N as u64);
    match (&out.validation.search, &q) {
        (SearchCheck::Ran { mean_recall, .. }, Some(_)) => assert!(*mean_recall >= 0.99),
        (SearchCheck::NotRun { .. }, None) => {}
        (s, _) => panic!("unexpected search check {s:?}"),
    }
    // The destination holds the protected fields sealed by the service (decryptable by an
    // authorized reader) and the plaintext only where the plan made it public.
    let got = client
        .get_records(
            &m.collection_id,
            &GetRecordsRequest {
                tenant_id: m.tenant_id.clone(),
                ids: vec![LogicalId::new("3").expect("id")],
                revision: None,
                decrypt: true,
            },
        )
        .await
        .expect("get");
    let r = &got.records[0];
    assert_eq!(
        r.protected
            .as_ref()
            .and_then(|p| p.values().next())
            .map(String::as_str),
        Some("secret body 3")
    );
    check_certificate(&client, &out, &owner, &snap, &desc).await;

    // A later write moves the destination: the certificate names another revision now.
    let meta = client
        .meta(&m.collection_id)
        .await
        .expect("meta")
        .expect_current_revision()
        .build()
        .expect("meta");
    client
        .write_records(&write_request(
            meta,
            vec![managed_record(
                LogicalId::new("extra").expect("id"),
                vec![0.5; DIM],
                BTreeMap::new(),
                BTreeMap::new(),
            )],
        ))
        .await
        .expect("write");
    let view = client.get_collection(&m.collection_id).await.expect("view");
    assert_eq!(
        verify_certificate(
            &out.certificate,
            &owner.signing_key_ref(),
            Some(&view),
            None
        )
        .expect_err("moved on")
        .code,
        ErrorCode::StaleRevision
    );

    delete(&client, &out).await;
    if let Some(q) = &q {
        q.wait_dropped(&m.collection_id.to_string()).await;
    }
    h.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_ckks_rebind_migration() {
    let fake = Arc::new(FakeBackend::new(64));
    let h = Harness::start(Some(fake.clone()), None).await;
    let client = h.client();
    // The owner's own context (the service has no worker or secret key for it).
    let cc = fake_client_context(b"owner");
    let signer = client_signer();
    let points: Vec<Value> = (0..N)
        .map(|i| {
            let id = (i + 1).to_string();
            json!({
                "id": i + 1,
                "payload": {
                    "secret": client_payload_marker_for(
                        COLL,
                        &id,
                        "secret",
                        &signer,
                        format!("client secret {id}").len(),
                    ),
                    "lang": "en",
                    "$qdrant_sec_vectors": {"embedding": client_ckks_marker(COLL, &id, "embedding", DIM as u64, &signer)}
                }
            })
        })
        .collect();
    let (_d, snap) = snapshot(&points).await;
    let desc = descriptor(json!({"vector_name": "embedding", "used_apis": ["upsert", "retrieve"]}));
    let keys_dir = tempfile::tempdir().expect("dir");
    let owner = owner_keys(keys_dir.path());
    let t = trust();
    let src = plaintext(N, true, None);
    let legacy = ExtractInputs {
        trust: Some(&t),
        client_payload_opener: Some(&src),
        ckks_decryptor: Some(&src),
        plaintext: Some(&src),
        ..ExtractInputs::default()
    };
    let p = plan(json!({"ckks_profile": cc.profile_name()}));
    let enc = FakeEncryptor(fake.clone(), cc.context_digest());

    // An encryptor for another context (wrong context): refused, destination deleted.
    let other = Arc::new(FakeBackend::with_seed(64, b"other"));
    let wrong = FakeEncryptor(other.clone(), other.info().context_digest);
    let e = run_migration(
        &client,
        &snap,
        &desc,
        &p,
        legacy,
        owner.clone(),
        Some(&wrong),
        Some(&cc),
    )
    .await;
    assert_eq!(e.code, ErrorCode::ContextMismatch, "{}", e.message);
    assert!(e.message.contains("was deleted"), "{}", e.message);
    // Without the owner's own context nothing is created.
    let e = run_migration(
        &client,
        &snap,
        &desc,
        &p,
        legacy,
        owner.clone(),
        Some(&enc),
        None,
    )
    .await;
    assert_eq!(e.code, ErrorCode::PermissionDenied, "{}", e.message);
    // An attested payload whose length differs from the verified legacy ciphertext is
    // refused before anything is created.
    let mut bad_records = src.records.clone();
    bad_records[0]
        .payload
        .insert("secret".into(), "client secret 1, edited".into());
    let bad = PlaintextSource::new(COLL, None, bad_records).expect("source");
    let e = run_migration(
        &client,
        &snap,
        &desc,
        &p,
        ExtractInputs {
            client_payload_opener: Some(&bad),
            ckks_decryptor: Some(&bad),
            plaintext: Some(&bad),
            ..legacy
        },
        owner.clone(),
        Some(&enc),
        Some(&cc),
    )
    .await;
    assert_eq!(e.code, ErrorCode::IntegrityViolation, "{}", e.message);
    // A source that changed during the migration: no certificate, destination deleted.
    let changed = FixedRecheck(sec_protocol::Digest32([1; 32]));
    let e = migrate(MigrationRequest {
        snapshot: &snap,
        descriptor: &desc,
        plan: &p,
        legacy,
        client: &client,
        owner: owner.clone(),
        ckks_encryptor: Some(&enc),
        client_ckks_context: Some(&cc),
        source_recheck: Some(&changed),
        now_unix_ms: 1_800_000_000_000,
    })
    .await
    .expect_err("source changed");
    assert_eq!(e.code, ErrorCode::StaleRevision, "{}", e.message);
    assert!(e.message.contains("was deleted"), "{}", e.message);
    let unchanged = FixedRecheck(snap.source_digest());

    let out = migrate(MigrationRequest {
        snapshot: &snap,
        descriptor: &desc,
        plan: &p,
        legacy,
        client: &client,
        owner: owner.clone(),
        ckks_encryptor: Some(&enc),
        client_ckks_context: Some(&cc),
        source_recheck: Some(&unchanged),
        now_unix_ms: 1_800_000_000_000,
    })
    .await
    .expect("migration");
    let m = &out.imported.manifest.manifest;
    assert_eq!(m.profile, Profile::ClientCkksStorage);
    assert_eq!(m.context_digest, Some(cc.context_digest()));
    assert!(out.certificate.body.source.source_rechecked);
    check_owner_attested(&out, &owner, &src);
    assert_eq!(out.verification.client_payload_verified, N as u64);
    assert_eq!(out.verification.client_ckks_verified, N as u64);
    assert_eq!(out.validation.payloads_compared, N as u64);
    assert!(matches!(
        out.validation.search,
        SearchCheck::NotApplicable { .. }
    ));
    // Re-bound to the new identity: the payload opens for this collection and record only.
    let got = client
        .get_records(
            &m.collection_id,
            &GetRecordsRequest {
                tenant_id: m.tenant_id.clone(),
                ids: vec![LogicalId::new("2").expect("id")],
                revision: None,
                decrypt: false,
            },
        )
        .await
        .expect("get");
    let env = got.records[0].client_payload.clone().expect("payload");
    let budget = NonceBudgetStore::next_to(owner.path().expect("path"));
    let sealer = PayloadSealer::new(&owner, m, &budget).expect("sealer");
    let pt = sealer
        .open_wire(&LogicalId::new("2").expect("id"), &env)
        .expect("open");
    assert_eq!(pt.expose(), br#"{"secret":"client secret 2"}"#);
    assert!(
        sealer
            .open_wire(&LogicalId::new("3").expect("id"), &env)
            .is_err()
    );
    check_certificate(&client, &out, &owner, &snap, &desc).await;
    delete(&client, &out).await;
    h.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trusted_ckks_plaintext_ingest_migration() {
    let fake = Arc::new(FakeBackend::new(64));
    let h = Harness::start(Some(fake.clone()), None).await;
    let client = h.client();
    let caps = client.capabilities().await.expect("caps");
    let profile = caps.ckks_profiles[0].profile_name.clone();
    let points: Vec<Value> = (0..N)
        .map(|i| {
            let id = (i + 1).to_string();
            json!({
                "id": i + 1,
                "payload": {
                    "lang": if i % 3 == 0 { "en" } else { "ko" },
                    "$qdrant_sec_vectors": {"embedding": trusted_ckks_marker(COLL, &id, "embedding", DIM as u64)}
                }
            })
        })
        .collect();
    let (_d, snap) = snapshot(&points).await;
    let desc = descriptor(json!({"vector_name": "embedding"}));
    let keys_dir = tempfile::tempdir().expect("dir");
    let owner = owner_keys(keys_dir.path());
    let t = trust();
    let worker = worker_for(COLL);
    let src = plaintext(N, false, None);
    let p = plan(
        json!({"ckks_profile": profile, "validation": {"sample": 4, "top_k": 3, "min_recall": 0.99}}),
    );
    let out = migrate(MigrationRequest {
        snapshot: &snap,
        descriptor: &desc,
        plan: &p,
        legacy: ExtractInputs {
            trust: Some(&t),
            worker: Some(&worker),
            ckks_decryptor: Some(&src),
            plaintext: Some(&src),
            ..ExtractInputs::default()
        },
        client: &client,
        owner: owner.clone(),
        ckks_encryptor: None,
        client_ckks_context: None,
        source_recheck: None,
        now_unix_ms: 1_800_000_000_000,
    })
    .await
    .expect("migration");
    assert_eq!(out.imported.manifest.manifest.profile, Profile::TrustedCkks);
    check_owner_attested(&out, &owner, &src);
    assert_eq!(out.verification.trusted_ckks_opened, N as u64);
    match &out.validation.search {
        SearchCheck::Ran {
            mean_recall,
            passed,
            ..
        } => assert!(*passed && *mean_recall >= 0.99),
        s => panic!("search check {s:?}"),
    }
    check_certificate(&client, &out, &owner, &snap, &desc).await;
    delete(&client, &out).await;
    h.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_ann_rebuild_migration() {
    let h = Harness::start(None, None).await;
    let client = h.client();
    let n = 16;
    let (hm, rm) = private_manifests(COLL, DIM as u32, n as u64, "ids_visible");
    let desc = descriptor(json!({
        "used_apis": ["private_hnsw_search", "private_result_fetch"],
        "private": {"hnsw": hm, "result": rm}
    }));
    let (_d, snap) = snapshot(&[]).await;
    let cp = LegacyCheckpointRef {
        hnsw_index_epoch: hm.index_epoch,
        hnsw_root_hash: hm.root_hash.clone(),
        result_index_epoch: Some(rm.index_epoch),
        result_root_hash: Some(rm.root_hash.clone()),
    };
    let src = plaintext(n, true, Some(cp));
    let keys_dir = tempfile::tempdir().expect("dir");
    let owner = owner_keys(keys_dir.path());
    let t = trust();
    let state_root = tempfile::tempdir().expect("state");
    let state_dir = state_root.path().join("private-state");
    let p = plan(json!({
        "public_fields": [],
        "private": {"state_dir": state_dir, "capacity": 64, "budget": [2, 16, 4], "fixed_result_k": 5},
        "validation": {"sample": 4, "top_k": 3, "min_recall": 0.6}
    }));
    let legacy = ExtractInputs {
        trust: Some(&t),
        plaintext: Some(&src),
        ..ExtractInputs::default()
    };
    // The state directory is created before the destination: when it cannot be created
    // (here its parent is a file) nothing is created on the service.
    let blocker = state_root.path().join("not-a-directory");
    std::fs::write(&blocker, b"x").expect("blocker");
    let p_bad = plan(json!({
        "public_fields": [],
        "private": {"state_dir": blocker.join("state"), "capacity": 64, "budget": [2, 16, 4], "fixed_result_k": 5},
        "validation": {"sample": 4, "top_k": 3, "min_recall": 0.6}
    }));
    let e = run_migration(
        &client,
        &snap,
        &desc,
        &p_bad,
        legacy,
        owner.clone(),
        None,
        None,
    )
    .await;
    assert!(!e.message.contains("destination"), "{}", e.message);
    // A failure after the private import (here: the validation replica's state directory
    // already exists) deletes the destination and the production state directory, so a
    // retry with the same plan is not refused; the directory it did not create stays.
    let mut replica_dir = state_dir.as_os_str().to_owned();
    replica_dir.push(".validation-replica");
    let replica_dir = std::path::PathBuf::from(replica_dir);
    std::fs::create_dir(&replica_dir).expect("replica blocker");
    std::fs::write(replica_dir.join("other"), b"x").expect("replica marker");
    let e = run_migration(&client, &snap, &desc, &p, legacy, owner.clone(), None, None).await;
    assert_eq!(e.code, ErrorCode::AlreadyExists, "{}", e.message);
    assert!(e.message.contains("was deleted"), "{}", e.message);
    assert!(
        !state_dir.exists(),
        "the production state directory was removed"
    );
    assert!(
        replica_dir.join("other").exists(),
        "a foreign directory stays"
    );
    std::fs::remove_dir_all(&replica_dir).expect("remove replica blocker");
    let mut out = migrate(MigrationRequest {
        snapshot: &snap,
        descriptor: &desc,
        plan: &p,
        legacy,
        client: &client,
        owner: owner.clone(),
        ckks_encryptor: None,
        client_ckks_context: None,
        source_recheck: None,
        now_unix_ms: 1_800_000_000_000,
    })
    .await
    .expect("migration");
    let m = out.imported.manifest.manifest.clone();
    assert_eq!(m.profile, Profile::PrivateAnnIdsVisible);
    assert_eq!(out.verification.private_manifests_verified.len(), 2);
    assert!(out.certificate.body.source.legacy_checkpoint.is_some());
    assert!(!out.certificate.body.destination.root_set.is_empty());
    match &out.validation.search {
        SearchCheck::Ran { passed, .. } => assert!(*passed),
        s => panic!("search check {s:?}"),
    }
    assert!(out.validation.payloads_compared > 0);
    check_owner_attested(&out, &owner, &src);
    // The validation searches ran on a separate replica: the production head is still the
    // bulk build's, and the replica's state directory is gone.
    assert_eq!(
        out.certificate.body.destination.access_revision,
        out.imported.receipts[0].receipt.access_revision
    );
    assert!(!replica_dir.exists());
    check_certificate(&client, &out, &owner, &snap, &desc).await;

    // A rebuild never reuses state: the state directory now exists and is refused, and the
    // refused run leaves the live state directory alone.
    let live: Vec<_> = std::fs::read_dir(&state_dir)
        .expect("state dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert!(!live.is_empty());
    let e = run_migration(&client, &snap, &desc, &p, legacy, owner.clone(), None, None).await;
    assert_eq!(e.code, ErrorCode::AlreadyExists, "{}", e.message);
    for name in &live {
        assert!(state_dir.join(name).exists(), "{name:?} was removed");
    }

    // Any later private access advances the head: the certificate's checkpoint is stale.
    let pc = out.imported.private.as_mut().expect("private handle");
    let q = src.records[0].vector.clone().expect("vector");
    let hits = pc.search(&q, 3).await.expect("search");
    assert_eq!(hits[0].logical_id.as_str(), "1");
    let view = client.get_collection(&m.collection_id).await.expect("view");
    assert_eq!(
        verify_certificate(
            &out.certificate,
            &owner.signing_key_ref(),
            Some(&view),
            None
        )
        .expect_err("checkpoint")
        .code,
        ErrorCode::StaleRevision
    );
    delete(&client, &out).await;
    h.stop();
}
