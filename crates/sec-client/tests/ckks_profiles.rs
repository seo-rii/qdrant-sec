//! CKKS profiles through the SDK.
//!
//! - client_ckks_storage: owner-signed manifest and records, client payload AEAD envelopes with
//!   a persisted nonce budget, CAS on the expected revision. MemStore + fake CKKS backend;
//!   PgStore + real OpenFHE (client-side public-only worker) when configured.
//! - trusted_ckks (real OpenFHE): plaintext ingest, owner-signed client ciphertext ingest and an
//!   owner-signed client-encrypted query, the ciphertexts produced by a local public-only worker
//!   started from the service's public material.

mod common;

use std::sync::Arc;

use common::*;
use sec_ckks::CkksBackend;
use sec_ckks::fake::FakeBackend;
use sec_client::budget::BudgetScope;
use sec_client::records::{
    delete_request, signed_ckks_record, trusted_plaintext_record, write_request,
};
use sec_client::{
    CkksSearch, ErrorCode, LocalCkksEncryptor, ManifestBuilder, NonceBudgetStore, OwnerKeys,
    PayloadSealer, SecClient, new_request_id,
};
use sec_protocol::ids::{DisplayName, KeyEpoch, KeyId};
use sec_protocol::manifest::{Limits, SignedManifest};
use sec_protocol::profile::{Distance, PublicFieldKind};
use sec_protocol::wire::{
    CkksCiphertextWire, CkksProfileInfo, CreateCollectionRequest, GetRecordsRequest, SearchQuery,
    SearchRequest,
};

const DIM: u32 = 8;

fn owner_keys(dir: &std::path::Path) -> OwnerKeys {
    let mut k = OwnerKeys::generate(
        KeyId::new("owner-1").expect("kid"),
        KeyId::new("client-data-1").expect("kid"),
        KeyEpoch(1),
    )
    .expect("keys");
    k.save(dir.join("owner.keys")).expect("save");
    // Load back from disk: the SDK uses the file-backed keys like an application would.
    OwnerKeys::load(dir.join("owner.keys")).expect("load")
}

fn normalize(v: &[f32]) -> Vec<f64> {
    let n = v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
    v.iter().map(|x| f64::from(*x) / n).collect()
}

fn builder(name: &str) -> ManifestBuilder {
    ManifestBuilder::new(
        tenant(),
        DisplayName::new(name).expect("name"),
        DIM,
        Distance::Cosine,
    )
    .limits(Limits {
        max_batch_records: 16,
        ..Limits::default()
    })
    .public_field(path("lang"), PublicFieldKind::Keyword)
    .public_field(path("year"), PublicFieldKind::Integer)
}

enum Encryptor {
    Fake(Arc<FakeBackend>),
    Local(LocalCkksEncryptor),
}

impl Encryptor {
    async fn encrypt(&self, m: &SignedManifest, vs: &[Vec<f32>]) -> Vec<CkksCiphertextWire> {
        match self {
            Encryptor::Fake(f) => {
                let n: Vec<Vec<f64>> = vs.iter().map(|v| normalize(v)).collect();
                f.encrypt(&n)
                    .await
                    .expect("encrypt")
                    .into_iter()
                    .map(|ciphertext| CkksCiphertextWire {
                        context_digest: f.info().context_digest,
                        ciphertext,
                    })
                    .collect()
            }
            Encryptor::Local(l) => l.encrypt_for(&m.manifest, vs).await.expect("encrypt"),
        }
    }
}

#[tokio::test]
async fn client_ckks_storage_mem_fake() {
    let fake = Arc::new(FakeBackend::new(64));
    let h = Harness::start(Options {
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    })
    .await
    .expect("harness");
    let client = h.client();
    let caps = client.capabilities().await.expect("caps");
    let info = caps
        .ckks_profiles
        .iter()
        .find(|p| p.context_digest == fake.info().context_digest)
        .expect("fake profile")
        .clone();
    client_storage_flow(&client, &info, &Encryptor::Fake(fake)).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_ckks_storage_pg_openfhe() {
    let Some(w) = openfhe_keygen() else { return };
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        openfhe: Some((w.program.clone(), w.sha, w.key_dir.path().to_path_buf())),
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let client = h.client();
    let caps = client.capabilities().await.expect("caps");
    let info = caps.ckks_profile(OPENFHE_PROFILE).expect("profile").clone();
    assert!(info.real_backend);
    // The owner encrypts locally with a public-only worker on the same context.
    let enc = LocalCkksEncryptor::start(
        &w.program,
        w.sha,
        w.key_dir.path(),
        Some(info.context_digest),
    )
    .await
    .expect("local encryptor");
    assert_eq!(enc.context_digest(), info.context_digest);
    let enc = Encryptor::Local(enc);
    client_storage_flow(&client, &info, &enc).await;
    if let Encryptor::Local(l) = &enc {
        l.shutdown();
    }
    h.finish().await;
}

async fn client_storage_flow(client: &SecClient, info: &CkksProfileInfo, enc: &Encryptor) {
    let dir = tempfile::tempdir().expect("dir");
    let owner = owner_keys(dir.path());
    let signed = builder("sdk-client-ckks")
        .client_ckks_storage(&owner, info)
        .expect("manifest");
    let m = &signed.manifest;
    let cid = m.collection_id;
    let view = client
        .create_collection(&CreateCollectionRequest {
            request_id: new_request_id("create").expect("rid"),
            manifest: m.clone(),
            owner_signature: Some(signed.signature.clone()),
        })
        .await
        .expect("create");
    // The service stores and serves exactly the owner-signed manifest.
    assert_eq!(view.manifest, signed);
    client
        .verifier()
        .await
        .expect("verifier")
        .verify_owner_manifest(&view.manifest, &owner.signing_key_ref())
        .expect("owner manifest");

    let budget = NonceBudgetStore::next_to(owner.path().expect("key path"));
    let sealer = PayloadSealer::new(&owner, m, &budget).expect("sealer");
    let vs = vectors(4, DIM as usize, 11);
    let cts = enc.encrypt(&signed, &vs).await;
    let records = cts
        .iter()
        .enumerate()
        .map(|(i, ct)| {
            let id = lid(&format!("c{i}"));
            let payload = sealer
                .seal_wire(&id, format!("payload {i}").as_bytes())
                .expect("seal");
            signed_ckks_record(&owner, m, id, ct.clone(), Some(payload), public("ko", 2024))
                .expect("record")
        })
        .collect::<Vec<_>>();
    // The budget was charged before the nonces were used, and it is durable.
    let scope = BudgetScope {
        collection_id: cid,
        incarnation_id: m.incarnation_id,
        key_id: m.key_id.clone(),
        key_epoch: m.key_epoch,
    };
    assert_eq!(budget.used(&scope).expect("used"), 4);
    assert_eq!(
        NonceBudgetStore::next_to(owner.path().expect("key path"))
            .used(&scope)
            .expect("used"),
        4
    );

    // A write with a stale expected revision is refused (CAS).
    let stale = client
        .meta(&cid)
        .await
        .expect("meta")
        .expected_revision(99)
        .build()
        .expect("meta");
    let e = client
        .write_records(&write_request(stale, records.clone()))
        .await
        .expect_err("stale");
    assert_eq!(e.code, ErrorCode::StaleRevision);

    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .expect_current_revision()
        .build()
        .expect("meta");
    let receipt = client
        .write_records(&write_request(meta, records.clone()))
        .await
        .expect("write");
    assert_eq!(receipt.receipt.data_generation, 1);

    // Read back: ciphertexts as written, payloads open only for their own record.
    let got = client
        .get_records(
            &cid,
            &GetRecordsRequest {
                tenant_id: tenant(),
                ids: vec![lid("c0"), lid("c3")],
                revision: None,
                decrypt: false,
            },
        )
        .await
        .expect("get");
    assert_eq!(got.records.len(), 2);
    for r in &got.records {
        let i: usize = r.logical_id.as_str()[1..].parse().expect("index");
        assert_eq!(r.ckks.as_ref(), Some(&cts[i]));
        let env = r.client_payload.as_ref().expect("payload");
        let plain = sealer.open_wire(&r.logical_id, env).expect("open");
        assert_eq!(plain.expose(), format!("payload {i}").as_bytes());
        // Swapping the envelope to another record is detected.
        assert!(sealer.open_wire(&lid("c1"), env).is_err());
    }

    // Owner-signed record ids must match their signatures: a re-labelled record is refused.
    let mut forged = records[0].clone();
    forged.logical_id = lid("c9");
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .expect_current_revision()
        .build()
        .expect("meta");
    let e = client
        .write_records(&write_request(meta, vec![forged]))
        .await
        .expect_err("forged");
    assert!(
        matches!(
            e.code,
            ErrorCode::SignatureInvalid | ErrorCode::IntegrityViolation
        ),
        "{e:?}"
    );

    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .expect_current_revision()
        .build()
        .expect("meta");
    let del = client
        .delete_records(&delete_request(meta, vec![lid("c0")]))
        .await
        .expect("delete");
    assert_eq!(del.receipt.data_generation, 2);
    client
        .delete_collection(&cid, &new_request_id("drop").expect("rid"))
        .await
        .expect("drop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trusted_ckks_openfhe_client_encrypted_query() {
    let Some(w) = openfhe_keygen() else { return };
    let h = Harness::start(Options {
        openfhe: Some((w.program.clone(), w.sha, w.key_dir.path().to_path_buf())),
        ..Options::default()
    })
    .await
    .expect("harness");
    let client = h.client();
    let caps = client.capabilities().await.expect("caps");
    let info = caps.ckks_profile(OPENFHE_PROFILE).expect("profile").clone();
    let dir = tempfile::tempdir().expect("dir");
    let owner = owner_keys(dir.path());

    let m = builder("sdk-trusted")
        .trusted_ckks(
            &caps.authority_key,
            KeyId::new(MANAGED_KEY).expect("kid"),
            KeyEpoch(1),
            &info,
            Some(&owner),
            true,
            true,
        )
        .expect("manifest");
    let cid = m.collection_id;
    let view = client
        .create_collection(&CreateCollectionRequest {
            request_id: new_request_id("create").expect("rid"),
            manifest: m.clone(),
            owner_signature: None,
        })
        .await
        .expect("create");

    // Plaintext ingest (the gateway's worker encrypts).
    let data: Vec<(String, Vec<f32>)> = vectors(12, DIM as usize, 5)
        .into_iter()
        .enumerate()
        .map(|(i, v)| (format!("t{i}"), v))
        .collect();
    let recs = data
        .iter()
        .map(|(id, v)| trusted_plaintext_record(lid(id), v.clone(), public("en", 2020)))
        .collect::<Vec<_>>();
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .build()
        .expect("meta");
    client
        .write_records(&write_request(meta, recs))
        .await
        .expect("plaintext ingest");

    // Client ingest + client query with a local public-only worker built from the public
    // material the service serves (digest recomputed and checked before use).
    let material = client
        .ckks_public(&info.context_digest)
        .await
        .expect("public");
    let enc = LocalCkksEncryptor::from_public_material(
        &w.program,
        w.sha,
        &dir.path().join("ckks-public"),
        &info.profile_name,
        &material,
        view.manifest.manifest.context_digest.expect("digest"),
    )
    .await
    .expect("encryptor");
    let special = vec![0.5f32, -1.0, 2.0, 0.25, 1.5, -0.5, 1.0, 0.75];
    let ct = enc
        .encrypt_for(&m, std::slice::from_ref(&special))
        .await
        .expect("encrypt")
        .remove(0);
    let rec = signed_ckks_record(&owner, &m, lid("client-ct"), ct, None, public("en", 2024))
        .expect("record");
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .build()
        .expect("meta");
    client
        .write_records(&write_request(meta, vec![rec]))
        .await
        .expect("client ingest");

    // Plaintext query: authoritative full scan equals brute force.
    let mut all = data.clone();
    all.push(("client-ct".into(), special.clone()));
    let query = vec![1.0f32, 0.5, 1.5, -0.25, 1.0, 0.0, 0.75, 0.5];
    let r = client
        .search(
            &cid,
            &SearchRequest {
                tenant_id: tenant(),
                request_id: new_request_id("q").expect("rid"),
                query: SearchQuery::Vector(query.clone()),
                filter: None,
                limit: 4,
                with_public: false,
                revision: None,
            },
        )
        .await
        .expect("search");
    let ids: Vec<String> = r.hits.iter().map(|h| h.logical_id.to_string()).collect();
    assert_eq!(ids, brute_top_k(&all, &query, 4));
    assert_eq!(r.scanned, Some(13));

    // Client-encrypted query signed by the owner.
    let qct = enc
        .encrypt_for(&m, std::slice::from_ref(&special))
        .await
        .expect("encrypt")
        .remove(0);
    let request_id = new_request_id("cq").expect("rid");
    let req = owner
        .ckks_search_request(&m, qct.clone(), CkksSearch::new(request_id.clone(), 1))
        .expect("query");
    let r = client.search(&cid, &req).await.expect("ckks search");
    assert_eq!(r.hits[0].logical_id, lid("client-ct"));
    assert!((f64::from(r.hits[0].score) - 1.0).abs() < 1e-3);
    // The authorization is single-use per request id until it expires.
    let e = client.search(&cid, &req).await.expect_err("replayed query");
    assert_eq!(e.code, ErrorCode::ReplayConflict);
    // The authorization is bound to its request id, filter, with_public and expiry.
    let mut rebound = req.clone();
    rebound.request_id = new_request_id("cq").expect("rid");
    let e = client
        .search(&cid, &rebound)
        .await
        .expect_err("rebound query");
    assert_eq!(e.code, ErrorCode::SignatureInvalid);
    let mut widened = req.clone();
    widened.request_id = new_request_id("cq").expect("rid");
    widened.with_public = true;
    let e = client
        .search(&cid, &widened)
        .await
        .expect_err("widened query");
    assert_eq!(e.code, ErrorCode::SignatureInvalid);
    assert_eq!(e.code, ErrorCode::SignatureInvalid);

    // Public material for a different digest is refused before anything is written.
    let mut wrong = material.clone();
    wrong.public_key[0] ^= 1;
    let e = LocalCkksEncryptor::from_public_material(
        &w.program,
        w.sha,
        &dir.path().join("ckks-wrong"),
        &info.profile_name,
        &wrong,
        info.context_digest,
    )
    .await
    .expect_err("tampered public material");
    assert_eq!(e.code, ErrorCode::ContextMismatch);
    assert!(!dir.path().join("ckks-wrong").exists());

    enc.shutdown();
    client
        .delete_collection(&cid, &new_request_id("drop").expect("rid"))
        .await
        .expect("drop");
    h.finish().await;
}
