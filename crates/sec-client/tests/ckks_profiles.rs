//! CKKS profiles through the SDK.
//!
//! - client_ckks_storage: the owner's own CKKS context (the service holds no key for it and
//!   needs no worker), owner-signed manifest and records with owner record versions, client
//!   payload AEAD envelopes with a persisted nonce budget, CAS on the expected revision, and
//!   read-side verification: ciphertexts swapped in the database and rolled-back records are
//!   detected by the SDK. MemStore and PgStore with fake ciphertexts; PgStore + real OpenFHE
//!   (owner keygen, public-only worker) when configured. A service context is refused by the
//!   service and, unless explicitly allowed, by the SDK.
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
    CkksSearch, ClientCkksContext, ContextOrigin, ErrorCode, LocalCkksEncryptor, ManifestBuilder,
    NonceBudgetStore, OwnerKeys, PayloadSealer, RecordFreshness, SecClient, new_request_id,
    owner_version_now,
};
use sec_protocol::ids::{DisplayName, KeyEpoch, KeyId};
use sec_protocol::manifest::{Limits, SignedManifest};
use sec_protocol::profile::{Distance, PublicFieldKind};
use sec_protocol::wire::{
    CkksCiphertextWire, CreateCollectionRequest, GetRecordsRequest, SearchQuery, SearchRequest,
};
use sec_state::conformance::pg_env::PgBackend;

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
    /// Fake arithmetic tagged with the owner's (dummy) context digest.
    Fake(Arc<FakeBackend>, sec_protocol::Digest32),
    Local(LocalCkksEncryptor),
}

/// A client-owned context with dummy public material (fake ciphertexts).
fn fake_client_context() -> ClientCkksContext {
    ClientCkksContext::from_public(
        OPENFHE_PROFILE,
        b"fake owner crypto context".to_vec(),
        b"fake owner public key".to_vec(),
    )
    .expect("client context")
}

/// SDK client with an owner-kept record freshness anchor next to the owner key file.
fn anchored_client(h: &Harness, owner: &OwnerKeys) -> SecClient {
    SecClient::builder(&h.base)
        .bearer_token(TOKEN)
        .authority_key(h.authority())
        .no_proxy()
        .record_freshness(Arc::new(RecordFreshness::next_to(
            owner.path().expect("key path"),
        )))
        .build()
        .expect("client")
}

impl Encryptor {
    async fn encrypt(&self, m: &SignedManifest, vs: &[Vec<f32>]) -> Vec<CkksCiphertextWire> {
        match self {
            Encryptor::Fake(f, digest) => {
                let n: Vec<Vec<f64>> = vs.iter().map(|v| normalize(v)).collect();
                f.encrypt(&n)
                    .await
                    .expect("encrypt")
                    .into_iter()
                    .map(|ciphertext| CkksCiphertextWire {
                        context_digest: *digest,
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
    // No CKKS backend at all: the service never needs (or holds) the owner's context.
    let h = Harness::start(Options::default()).await.expect("harness");
    let cc = fake_client_context();
    let enc = Encryptor::Fake(Arc::new(FakeBackend::new(64)), cc.context_digest());
    client_storage_flow(&h, &cc, &enc, None).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_ckks_storage_pg_fake_detects_db_tampering() {
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let cc = fake_client_context();
    let enc = Encryptor::Fake(Arc::new(FakeBackend::new(64)), cc.context_digest());
    let pg = h.pg.clone();
    client_storage_flow(&h, &cc, &enc, pg.as_deref()).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_ckks_storage_pg_openfhe() {
    let Some(w) = openfhe_keygen() else { return };
    // The service runs without any CKKS worker: the owner's secret key stays with the owner.
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let client = h.client();
    let caps = client.capabilities().await.expect("caps");
    assert!(caps.ckks_profiles.is_empty());
    // The owner's context: only its public material is read.
    let cc = ClientCkksContext::load(w.key_dir.path()).expect("owner context");
    let enc = LocalCkksEncryptor::start(
        &w.program,
        w.sha,
        w.key_dir.path(),
        Some(cc.context_digest()),
    )
    .await
    .expect("local encryptor");
    assert_eq!(enc.context_digest(), cc.context_digest());
    assert_eq!(enc.origin(), ContextOrigin::OwnerKeyDir);
    // A writer that only holds the owner's public view gets the same context.
    let writer_ctx =
        ClientCkksContext::from_view(cc.profile_name(), &cc.public_view(), cc.context_digest())
            .expect("writer context");
    assert_eq!(writer_ctx, cc);
    let enc = Encryptor::Local(enc);
    let pg = h.pg.clone();
    client_storage_flow(&h, &cc, &enc, pg.as_deref()).await;
    if let Encryptor::Local(l) = &enc {
        l.shutdown();
    }
    h.finish().await;
}

async fn client_storage_flow(
    h: &Harness,
    cc: &ClientCkksContext,
    enc: &Encryptor,
    pg: Option<&PgBackend>,
) {
    let dir = tempfile::tempdir().expect("dir");
    let owner = owner_keys(dir.path());
    let client = &anchored_client(h, &owner);
    let signed = builder("sdk-client-ckks")
        .client_ckks_storage(&owner, cc)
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
            signed_ckks_record(
                &owner,
                m,
                id,
                ct.clone(),
                Some(payload),
                public("ko", 2024),
                Some(owner_version_now()),
            )
            .expect("record")
        })
        .collect::<Vec<_>>();
    // Unversioned client_ckks_storage records are refused by the SDK.
    let e = signed_ckks_record(
        &owner,
        m,
        lid("nv"),
        cts[0].clone(),
        None,
        public("ko", 2024),
        None,
    )
    .expect_err("unversioned");
    assert_eq!(e.code, ErrorCode::InvalidArgument);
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
    owner_pins_and_manifest_anchor_bind_reads(h, &owner, m).await;
    paged_export_with_concurrent_writes(&owner, enc, client, &signed).await;
    if let Some(pg) = pg {
        db_tampering_is_detected(
            client,
            &owner,
            &sealer,
            &signed,
            &records,
            enc,
            pg,
            &h.client(),
        )
        .await;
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
    let before = client.get_collection(&cid).await.expect("view");
    let del = client
        .delete_records(&delete_request(meta, vec![lid("c0")]))
        .await
        .expect("delete");
    assert_eq!(
        del.receipt.data_generation,
        before.head.head.data_generation + 1
    );
    // A record deleted through this anchor may only come back with a higher version: the
    // owner's anchor refuses a resurrected (replayed) old version.
    let anchor = client.record_freshness().expect("anchor");
    let mut old_c3 = client
        .get_records(
            &cid,
            &GetRecordsRequest {
                tenant_id: tenant(),
                ids: vec![lid("c3")],
                revision: None,
                decrypt: false,
            },
        )
        .await
        .expect("get c3")
        .records;
    anchor
        .observe_deleted(m, &[lid("c3")])
        .expect("observe delete");
    let e = anchor
        .check_read(m, &old_c3)
        .expect_err("resurrected record");
    assert_eq!(e.code, ErrorCode::IntegrityViolation);
    // The deletion mark is at least the deletion time: a version written after it reads.
    old_c3[0].owner_version = Some(anchor.next_version(m, &lid("c3")).expect("next version"));
    anchor.check_read(m, &old_c3).expect("newer version");
    client
        .delete_collection(&cid, &new_request_id("drop").expect("rid"))
        .await
        .expect("drop");
}

/// Writes and deletions made while an export is read are no rollback of its records, and they
/// stay anchored; a page that failed locally is read again.
async fn paged_export_with_concurrent_writes(
    owner: &OwnerKeys,
    enc: &Encryptor,
    client: &SecClient,
    sm: &SignedManifest,
) {
    let m = &sm.manifest;
    let cid = m.collection_id;
    let cts = enc.encrypt(sm, &vectors(1, DIM as usize, 77)).await;
    let anchor = client.record_freshness().expect("anchor");
    let signed = |id: &str| {
        let version = anchor.next_version(m, &lid(id)).expect("version");
        signed_ckks_record(
            owner,
            m,
            lid(id),
            cts[0].clone(),
            None,
            public("en", 1),
            Some(version),
        )
        .expect("record")
    };
    let write = async |ids: &[&str]| {
        let meta = client
            .meta(&cid)
            .await
            .expect("meta")
            .expect_current_revision()
            .build()
            .expect("meta");
        client
            .write_records(&write_request(
                meta,
                ids.iter().map(|i| signed(i)).collect(),
            ))
            .await
            .expect("write");
    };
    write(&["p1", "p2"]).await;
    let mut p = client
        .paged_export(&cid, new_request_id("exp").expect("rid"), None)
        .await
        .expect("export");
    write(&["p1"]).await;
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .expect_current_revision()
        .build()
        .expect("meta");
    client
        .delete_records(&delete_request(meta, vec![lid("p2")]))
        .await
        .expect("delete");

    let file = owner.path().expect("key path").with_extension("moved");
    let marks = anchor.path().to_path_buf();
    std::fs::rename(&marks, &file).expect("move");
    std::fs::write(&marks, b"not an anchor").expect("damage");
    p.next_page().await.expect_err("the anchor cannot be read");
    assert_eq!(p.items_read(), 0);
    std::fs::rename(&file, &marks).expect("restore");

    let mut old = Vec::new();
    while let Some(page) = p.next_page().await.expect("page") {
        old.extend(page);
    }
    p.finish().await.expect("finish");
    // The marks of the later write and deletion were not lowered by the older records.
    let mut refused = 0;
    for item in old {
        let sec_protocol::wire::ExportItem::Record(r) = item else {
            panic!("a record export");
        };
        if ["p1", "p2"].contains(&r.logical_id.as_str()) {
            anchor.check_read(m, &[r]).expect_err("superseded");
            refused += 1;
        }
    }
    assert_eq!(refused, 2);
}

/// Read-side integrity against the operator, who holds the service authority key and could
/// serve a substitute manifest naming its own owner key: a client that pins the owner key
/// accepts only a manifest signed by it (a client pinned to another owner key refuses the
/// collection), and a freshness anchor's manifest pin also applies to reads of an explicit
/// past revision. Before the fix records were verified against whatever owner keys the served
/// manifest named, and an explicit-revision read skipped the anchor entirely.
async fn owner_pins_and_manifest_anchor_bind_reads(
    h: &Harness,
    owner: &OwnerKeys,
    m: &sec_protocol::manifest::SecurityManifest,
) {
    let cid = m.collection_id;
    let req = |revision| GetRecordsRequest {
        tenant_id: tenant(),
        ids: vec![lid("c0")],
        revision,
        decrypt: false,
    };
    let pinned = |key| {
        SecClient::builder(&h.base)
            .bearer_token(TOKEN)
            .authority_key(h.authority())
            .no_proxy()
            .owner_key(key)
            .build()
            .expect("client")
    };
    let ok = pinned(owner.signing_key_ref());
    assert_eq!(
        ok.get_records(&cid, &req(None))
            .await
            .expect("pinned")
            .records
            .len(),
        1
    );
    let other_dir = tempfile::tempdir().expect("dir");
    let stranger = owner_keys(other_dir.path());
    let e = pinned(stranger.signing_key_ref())
        .get_records(&cid, &req(None))
        .await
        .expect_err("manifest not signed by the pinned owner key");
    assert_eq!(e.code, ErrorCode::SignatureInvalid, "{e:?}");
    // An anchor that pinned another manifest for this collection id refuses explicit-revision
    // reads too.
    let anchor = Arc::new(RecordFreshness::at(other_dir.path().join("fresh")));
    let mut swapped = m.clone();
    swapped.dimension += 1;
    anchor
        .check_manifest(&swapped)
        .expect("pin the other manifest");
    let anchored = SecClient::builder(&h.base)
        .bearer_token(TOKEN)
        .authority_key(h.authority())
        .no_proxy()
        .record_freshness(anchor)
        .build()
        .expect("client");
    let head = anchored.get_collection(&cid).await.expect("view").head.head;
    for revision in [None, Some(head.access_revision)] {
        let e = anchored
            .get_records(&cid, &req(revision))
            .await
            .expect_err("swapped manifest");
        assert_eq!(e.code, ErrorCode::IntegrityViolation, "{revision:?} {e:?}");
    }
}

/// The operator edits the database directly: a record's whole ciphertext-bearing part (CKKS
/// ciphertext, payload envelope, owner signature) is swapped with another record's, and a
/// newer record version is rolled back to its older row. Both are valid owner-signed data, and
/// both are detected by the SDK on read.
#[allow(clippy::too_many_arguments)]
async fn db_tampering_is_detected(
    client: &SecClient,
    owner: &OwnerKeys,
    sealer: &PayloadSealer<'_>,
    signed: &SignedManifest,
    records: &[sec_protocol::wire::RecordWrite],
    enc: &Encryptor,
    pg: &PgBackend,
    plain: &SecClient,
) {
    let m = &signed.manifest;
    let cid = m.collection_id;
    let db = pg.client().await.expect("pg client");
    let get = |ids: Vec<&str>| GetRecordsRequest {
        tenant_id: tenant(),
        ids: ids.into_iter().map(lid).collect(),
        revision: None,
        decrypt: false,
    };
    let latest = "SELECT sealed FROM records WHERE collection_id = $1 AND logical_id = $2 \
                  ORDER BY data_generation DESC LIMIT 1";
    let uuid = *cid.as_uuid();
    let s0: Vec<u8> = db
        .query_one(latest, &[&uuid, &"c0"])
        .await
        .expect("c0")
        .get(0);
    let s3: Vec<u8> = db
        .query_one(latest, &[&uuid, &"c3"])
        .await
        .expect("c3")
        .get(0);
    let set = "UPDATE records SET sealed = $3 WHERE collection_id = $1 AND logical_id = $2 \
               AND data_generation = (SELECT max(data_generation) FROM records \
               WHERE collection_id = $1 AND logical_id = $2)";
    db.execute(set, &[&uuid, &"c0", &s3])
        .await
        .expect("swap c0");
    db.execute(set, &[&uuid, &"c3", &s0])
        .await
        .expect("swap c3");
    let e = client
        .get_records(&cid, &get(vec!["c0"]))
        .await
        .expect_err("swapped ciphertext");
    assert_eq!(e.code, ErrorCode::IntegrityViolation, "{e:?}");
    db.execute(set, &[&uuid, &"c0", &s0])
        .await
        .expect("restore c0");
    db.execute(set, &[&uuid, &"c3", &s3])
        .await
        .expect("restore c3");
    client
        .get_records(&cid, &get(vec!["c0", "c3"]))
        .await
        .expect("restored");

    // A newer version of c1, then the database is rolled back to the older row.
    let ct = enc
        .encrypt(signed, &vectors(1, DIM as usize, 99))
        .await
        .remove(0);
    let payload = sealer
        .seal_wire(&lid("c1"), b"payload 1, v2")
        .expect("seal");
    let v2 = signed_ckks_record(
        owner,
        m,
        lid("c1"),
        ct,
        Some(payload),
        public("ko", 2025),
        Some(records[1].owner_version.expect("version") + 1_000),
    )
    .expect("record");
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .expect_current_revision()
        .build()
        .expect("meta");
    client
        .write_records(&write_request(meta, vec![v2]))
        .await
        .expect("write v2");
    let got = client
        .get_records(&cid, &get(vec!["c1"]))
        .await
        .expect("v2");
    assert_eq!(
        got.records[0].owner_version,
        Some(records[1].owner_version.expect("v") + 1_000)
    );
    db.execute(
        "DELETE FROM records WHERE collection_id = $1 AND logical_id = 'c1' \
         AND data_generation = (SELECT max(data_generation) FROM records \
         WHERE collection_id = $1 AND logical_id = 'c1')",
        &[&uuid],
    )
    .await
    .expect("roll back c1");
    let e = client
        .get_records(&cid, &get(vec!["c1"]))
        .await
        .expect_err("rolled back record");
    assert_eq!(e.code, ErrorCode::IntegrityViolation, "{e:?}");
    // A reader without the anchor still sees a validly signed record: the anchor is what
    // detects the rollback.
    let got = plain
        .get_records(&cid, &get(vec!["c1"]))
        .await
        .expect("old c1");
    assert_eq!(got.records[0].owner_version, records[1].owner_version);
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
    let mut enc = LocalCkksEncryptor::from_public_material(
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
    let rec = signed_ckks_record(
        &owner,
        &m,
        lid("client-ct"),
        ct,
        None,
        public("en", 2024),
        None,
    )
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

    // The service's context is never client-side storage: the service holds its secret key.
    // The SDK refuses to encrypt client_ckks_storage records under it unless explicitly
    // allowed, and the service refuses such a collection.
    assert_eq!(enc.origin(), ContextOrigin::ServiceContext);
    let svc_ctx = ClientCkksContext::from_view(&info.profile_name, &material, info.context_digest)
        .expect("service context as a client context");
    let storage = builder("sdk-client-on-service-ctx")
        .client_ckks_storage(&owner, &svc_ctx)
        .expect("manifest");
    let e = enc
        .encrypt_for(&storage.manifest, std::slice::from_ref(&special))
        .await
        .expect_err("service context for client storage");
    assert_eq!(e.code, ErrorCode::ContextMismatch, "{e:?}");
    let e = client
        .create_collection(&CreateCollectionRequest {
            request_id: new_request_id("create").expect("rid"),
            manifest: storage.manifest.clone(),
            owner_signature: Some(storage.signature.clone()),
        })
        .await
        .expect_err("service refuses a service context");
    assert_eq!(e.code, ErrorCode::ContextMismatch, "{e:?}");
    // Only an explicit opt-in lets the SDK encrypt for it.
    enc.allow_service_context_for_storage();
    enc.encrypt_for(&storage.manifest, std::slice::from_ref(&special))
        .await
        .expect("explicitly allowed");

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
