//! trusted_ckks end to end against the real OpenFHE worker (`SEC_OPENFHE_WORKER`;
//! `SEC_REQUIRE_OPENFHE=1` makes a missing worker a failure). Worker processes are shut down
//! at the end of each test.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::suite::{HookedBackend, expect_err, receipt, search, view, write_req};
use common::*;
use sec_ckks::{CkksBackend, OpenFheWorkerBackend, WorkerPool, WorkerPoolConfig};
use sec_crypto::sign::{CkksQueryAuthorization, sign_ckks_query};
use sec_protocol::wire::{CkksCiphertextWire, CollectionView, PublicFilter, SearchQuery};
use sec_protocol::{Digest32, sha256};
use serde_json::Value;

const PROFILE: &str = "ckks-v2-n8192-d2-s50";
const DIM: u32 = 8;

struct Worker {
    program: PathBuf,
    sha: Digest32,
    key_dir: tempfile::TempDir,
}

fn keygen() -> Option<Worker> {
    let program = openfhe_worker()?;
    let bytes = std::fs::read(&program).expect("read worker");
    let sha = sha256(&bytes);
    let key_dir = tempfile::tempdir().expect("key dir");
    let out = std::process::Command::new(&program)
        .args(["keygen", "--profile", PROFILE, "--key-dir"])
        .arg(key_dir.path())
        .output()
        .expect("run worker keygen");
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(Worker {
        program,
        sha,
        key_dir,
    })
}

fn hex(d: &Digest32) -> String {
    d.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// Deterministic corpus with well separated scores; norms stay below the worker's bound.
fn corpus(n: usize) -> Vec<(String, Vec<f32>, &'static str, i64)> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..n)
        .map(|i| {
            let v = (0..DIM)
                .map(|_| {
                    x = x
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    ((x >> 33) as f32 / (1u64 << 31) as f32) * 4.0 - 2.0
                })
                .collect();
            let lang = if i % 4 == 0 { "de" } else { "en" };
            (format!("c{i:02}"), v, lang, 2000 + i as i64)
        })
        .collect()
}

fn cosine(a: &[f32], b: &[f32]) -> f64 {
    normalize(a)
        .iter()
        .zip(normalize(b))
        .map(|(p, q)| p * q)
        .sum()
}

fn assert_top_k(hits: &Value, expected: &[(String, f64)], k: usize) {
    let hits = hits.as_array().expect("hits");
    assert_eq!(hits.len(), k);
    for (i, hit) in hits.iter().enumerate() {
        let got = hit["score"].as_f64().expect("score");
        assert!(
            (got - expected[i].1).abs() < 1e-4,
            "rank {i}: {got} vs plaintext {}",
            expected[i].1
        );
        let own = expected
            .iter()
            .find(|(id, _)| hit["logical_id"] == id.as_str())
            .expect("hit is in the candidate set");
        assert!(
            (got - own.1).abs() < 1e-4,
            "{} scored {got}, plaintext {}",
            own.0,
            own.1
        );
    }
}

async fn seed(
    h: &Harness,
    created: &CollectionView,
    records: &[(String, Vec<f32>, &'static str, i64)],
) -> u64 {
    let mut rev = 0;
    for (n, chunk) in records.chunks(16).enumerate() {
        let cur = view(h, created).await;
        let recs = chunk
            .iter()
            .map(|(id, v, l, y)| plain_ckks_record(id, v.clone(), l, *y))
            .collect();
        let r = h
            .ok(
                &coll_path(created, "/records:write"),
                TOK_ADMIN,
                &write_req(meta(h, &cur, &format!("seed{n}"), None), recs),
            )
            .await;
        rev = receipt(&r).receipt.data_generation;
    }
    rev
}

fn ckks_query(
    m: &sec_protocol::manifest::SecurityManifest,
    owner: &Owner,
    request: &str,
    digest: Digest32,
    ct: Vec<u8>,
    limit: u32,
) -> SearchQuery {
    let cd = sha256(&ct);
    let request_id = rid(request);
    let expires = sec_service::clock::Clock::new().now_ms() + 60_000;
    let no_filter = sec_protocol::wire::public_filter_digest(None);
    let sig = sign_ckks_query(
        &owner.key,
        &owner.key_id,
        &CkksQueryAuthorization {
            tenant: &m.tenant_id,
            collection: &m.collection_id,
            incarnation: &m.incarnation_id,
            request_id: &request_id,
            context_digest: &digest,
            ciphertext_digest: &cd,
            revision: None,
            limit,
            filter_digest: &no_filter,
            with_public: true,
            expires_at_unix_ms: expires,
        },
    );
    SearchQuery::Ckks {
        ciphertext: CkksCiphertextWire {
            context_digest: digest,
            ciphertext: ct,
        },
        signature: sig,
        expires_at_unix_ms: expires,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cosine_top_k_matches_plaintext_on_openfhe() {
    let Some(w) = keygen() else { return };
    let h = Harness::start(Options {
        allow_fake: false,
        openfhe: Some((
            w.program.clone(),
            hex(&w.sha),
            w.key_dir.path().to_path_buf(),
        )),
        ..Options::default()
    })
    .await
    .expect("harness");
    let (s, ready) = h.get("/readyz", TOK_ADMIN).await;
    assert_eq!(s, 200, "{ready}");
    assert_eq!(ready["ckks"], true);
    let (_, caps) = h.get("/sec/v1/capabilities", TOK_ADMIN).await;
    let prof = caps["ckks_profiles"][0].clone();
    assert_eq!(prof["profile_name"], PROFILE, "{caps}");
    let digest: Digest32 = serde_json::from_value(prof["context_digest"].clone()).expect("digest");
    let (s, public) = h
        .get(
            &format!("/sec/v1/ckks/{}/public", digest.to_b64()),
            TOK_READER,
        )
        .await;
    assert_eq!(s, 200);
    assert!(public["public_key"].is_string());

    let owner = Owner::new();
    let m = trusted_manifest(&h, TENANT_A, DIM, PROFILE, digest, &owner);
    let created = h.create(TOK_ADMIN, &m, None).await;
    let data = corpus(30);
    seed(&h, &created, &data).await;
    // One record ingested as client ciphertext, signed by the owner.
    let backend = h.state.ckks.backend(&digest).expect("backend");
    let special = vec![0.5f32, -1.0, 2.0, 0.25, 1.5, -0.5, 1.0, 0.75];
    let ct = backend
        .encrypt(&[normalize(&special)])
        .await
        .expect("encrypt")
        .remove(0);
    let cur = view(&h, &created).await;
    let rec = signed_ckks_record(&m, &owner, "client-ct", ct.clone(), "en", 2024);
    let wr = h
        .ok(
            &coll_path(&created, "/records:write"),
            TOK_ADMIN,
            &write_req(meta(&h, &cur, "ct", None), vec![rec]),
        )
        .await;
    let head = receipt(&wr).receipt.data_generation;
    // A forged record signature is refused.
    let cur = view(&h, &created).await;
    let mut forged = signed_ckks_record(&m, &Owner::new(), "forged", ct, "en", 2024);
    forged.signature.as_mut().expect("sig").key_id = owner.key_id.clone();
    let (s, v) = h
        .post(
            &coll_path(&created, "/records:write"),
            TOK_ADMIN,
            &write_req(meta(&h, &cur, "forged", None), vec![forged]),
        )
        .await;
    expect_err(s, &v, "SIGNATURE_INVALID");

    let mut all: Vec<(String, Vec<f32>, &str, i64)> = data.clone();
    all.push(("client-ct".into(), special.clone(), "en", 2024));
    let query = vec![1.0f32, 0.5, 1.5, -0.25, 1.0, 0.0, 0.75, 0.5];
    let ranked = |filter_en: bool| {
        let mut e: Vec<(String, f64)> = all
            .iter()
            .filter(|(_, _, l, _)| !filter_en || *l == "en")
            .map(|(id, v, _, _)| (id.clone(), cosine(&query, v)))
            .collect();
        e.sort_by(|a, b| b.1.total_cmp(&a.1));
        e
    };
    let sp = coll_path(&created, "/search");
    let r = h
        .ok(
            &sp,
            TOK_READER,
            &search(TENANT_A, "q1", SearchQuery::Vector(query.clone()), 5),
        )
        .await;
    assert_eq!(r["consistency"], "authoritative");
    assert_eq!(r["applied_revision"], head);
    assert_eq!(r["scanned"], 31);
    assert_top_k(&r["hits"], &ranked(false), 5);
    // Public filters apply to authoritative records before scoring.
    let mut f = search(TENANT_A, "q2", SearchQuery::Vector(query.clone()), 4);
    f.filter = Some(PublicFilter::Match {
        path: path("lang"),
        value: kw("en"),
    });
    f.with_public = true;
    let r = h.ok(&sp, TOK_READER, &f).await;
    assert_eq!(r["scanned"], 31 - 8);
    assert_top_k(&r["hits"], &ranked(true), 4);
    assert!(
        r["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .all(|x| x["public"]["lang"] == "en")
    );

    // Client-ciphertext query: valid owner signature, then a forged one.
    let qct = backend
        .encrypt(&[normalize(&special)])
        .await
        .expect("encrypt")
        .remove(0);
    let q = ckks_query(&m, &owner, "q3", digest, qct.clone(), 1);
    let r = h.ok(&sp, TOK_READER, &search(TENANT_A, "q3", q, 1)).await;
    assert_eq!(r["hits"][0]["logical_id"], "client-ct");
    assert!((r["hits"][0]["score"].as_f64().expect("score") - 1.0).abs() < 1e-4);
    let q = ckks_query(
        &m,
        &Owner {
            key: Owner::new().key,
            key_id: owner.key_id.clone(),
        },
        "q4",
        digest,
        qct.clone(),
        1,
    );
    let (s, v) = h.post(&sp, TOK_READER, &search(TENANT_A, "q4", q, 1)).await;
    expect_err(s, &v, "SIGNATURE_INVALID");
    // A signature bound to another request id does not authorize this one.
    let q = ckks_query(&m, &owner, "other", digest, qct, 1);
    let (s, v) = h.post(&sp, TOK_READER, &search(TENANT_A, "q5", q, 1)).await;
    expect_err(s, &v, "SIGNATURE_INVALID");

    let (s, _) = h.delete(&coll_path(&created, ""), TOK_ADMIN).await;
    assert_eq!(s, 200);
    h.finish().await;
}

async fn hooked_openfhe(w: &Worker) -> (Arc<WorkerPool>, Arc<HookedBackend>) {
    let mut pc = WorkerPoolConfig::new(w.program.clone(), w.sha, w.key_dir.path().to_path_buf());
    pc.workers = 1;
    let pool = Arc::new(WorkerPool::start(pc).await.expect("pool"));
    let backend = OpenFheWorkerBackend::connect(pool.clone(), None)
        .await
        .expect("connect");
    let hooked = Arc::new(HookedBackend {
        inner: Arc::new(backend),
        hook: tokio::sync::Mutex::new(None),
    });
    (pool, hooked)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_during_openfhe_scan_is_not_visible() {
    let Some(w) = keygen() else { return };
    let (pool, hooked) = hooked_openfhe(&w).await;
    let digest = hooked.context_info().await.expect("info").context_digest;
    let h = Arc::new(
        Harness::start(Options {
            allow_fake: false,
            ckks_backends: vec![hooked.clone() as Arc<dyn CkksBackend>],
            ..Options::default()
        })
        .await
        .expect("harness"),
    );
    let owner = Owner::new();
    let m = trusted_manifest(&h, TENANT_A, DIM, PROFILE, digest, &owner);
    let created = h.create(TOK_ADMIN, &m, None).await;
    let data = corpus(20);
    let rev = seed(&h, &created, &data).await;
    let query = vec![1.0f32, 1.0, 1.0, 1.0, -1.0, -1.0, -1.0, -1.0];
    let (h2, c2, q2) = (h.clone(), created.clone(), query.clone());
    *hooked.hook.lock().await = Some(Box::pin(async move {
        let cur = view(&h2, &c2).await;
        let w = write_req(
            meta(&h2, &cur, "during", None),
            vec![plain_ckks_record("exact", q2, "en", 1)],
        );
        let (s, v) = h2
            .post(&coll_path(&c2, "/records:write"), TOK_ADMIN, &w)
            .await;
        assert_eq!(s, 200, "{v}");
    }));
    let sp = coll_path(&created, "/search");
    let r = h
        .ok(
            &sp,
            TOK_READER,
            &search(TENANT_A, "pin1", SearchQuery::Vector(query.clone()), 3),
        )
        .await;
    assert_eq!(r["applied_revision"], rev);
    assert_eq!(r["scanned"], 20);
    assert!(
        r["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .all(|x| x["logical_id"] != "exact")
    );
    let r = h
        .ok(
            &sp,
            TOK_READER,
            &search(TENANT_A, "pin2", SearchQuery::Vector(query), 1),
        )
        .await;
    assert_eq!(r["applied_revision"], rev + 1);
    assert_eq!(r["hits"][0]["logical_id"], "exact");
    let (s, _) = h.delete(&coll_path(&created, ""), TOK_ADMIN).await;
    assert_eq!(s, 200);
    let h = Arc::try_unwrap(h).ok().expect("sole owner");
    h.finish().await;
    pool.shutdown();
}
