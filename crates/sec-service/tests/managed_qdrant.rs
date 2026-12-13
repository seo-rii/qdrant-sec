//! managed_payload end to end against a real Qdrant 1.20.x (`SEC_TEST_QDRANT_URL`,
//! `SEC_TEST_QDRANT_API_KEY`; `SEC_REQUIRE_QDRANT=1` makes a missing server a failure).
//! Every Qdrant collection created here is dropped through the service and checked afterwards.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::suite::{expect_err, fake_backend, receipt, search, view, write_req};
use common::*;
use sec_ckks::CkksBackend;
use sec_protocol::ids::CollectionId;
use sec_protocol::wire::{
    CollectionView, DeleteRecordsRequest, PublicFilter, PublicValue, SearchQuery,
};
use sec_qdrant_adapter::projection::GenerationName;
use serde_json::{Value, json};

/// Projection collections in Qdrant, by owning collection id.
async fn qdrant_projections(q: &QdrantEnv) -> Vec<GenerationName> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let mut req = http.get(format!("{}/collections", q.url.trim_end_matches('/')));
    if let Some(k) = &q.api_key {
        req = req.header("api-key", k);
    }
    let v: Value = req.send().await.expect("list").json().await.expect("json");
    v["result"]["collections"]
        .as_array()
        .expect("collections")
        .iter()
        .filter_map(|c| GenerationName::parse(c["name"].as_str()?).ok())
        .collect()
}

/// Delete every collection of this harness that still has a projection, then require that no
/// projection of them remains in Qdrant.
async fn drop_all_projections(h: &Harness, q: &QdrantEnv) {
    let mine = |id: CollectionId| async move {
        for (t, tok) in [(TENANT_A, TOK_ADMIN), (TENANT_B, TOK_B)] {
            if h.state
                .store
                .get_collection_meta(&tenant(t), &id)
                .await
                .is_ok()
            {
                return Some(tok);
            }
        }
        None
    };
    let mut ours = BTreeSet::new();
    for g in qdrant_projections(q).await {
        if let Some(tok) = mine(g.collection_id()).await {
            ours.insert((g.collection_id(), tok));
        }
    }
    for (id, tok) in &ours {
        let (s, v) = h.delete(&format!("/sec/v1/collections/{id}"), tok).await;
        assert!(s == 200 || code(&v) == "NOT_FOUND", "{s} {v}");
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let mut left = 0;
        for g in qdrant_projections(q).await {
            if mine(g.collection_id()).await.is_some() {
                left += 1;
            }
        }
        if left == 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{left} projection collections were not dropped"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let (x, y) = (normalize(a), normalize(b));
    x.iter().zip(&y).map(|(p, q)| p * q).sum()
}

async fn wait(h: &Harness, v: &CollectionView, revision: u64) -> u64 {
    h.state
        .wait_projected(
            &v.manifest.manifest.tenant_id,
            &v.manifest.manifest.collection_id,
            revision,
            Duration::from_secs(30),
        )
        .await
        .expect("projection reaches the revision")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_projection_search_against_qdrant() {
    let Some(q) = qdrant_env() else { return };
    let h = Harness::start(Options {
        qdrant: Some(q.clone()),
        ..Options::default()
    })
    .await
    .expect("harness");
    let ready = h.get("/readyz", TOK_ADMIN).await;
    assert_eq!(ready.0, 200, "{}", ready.1);
    assert_eq!(ready.1["qdrant"], true);

    let created = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, 4), None)
        .await;
    let c_path = coll_path(&created, "");
    // Nothing projected yet.
    let sr = h
        .ok(
            &format!("{c_path}/search"),
            TOK_READER,
            &search(
                TENANT_A,
                "s0",
                SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
                5,
            ),
        )
        .await;
    assert_eq!(sr["applied_revision"], 0);
    assert_eq!(sr["hits"], json!([]));

    // 30 records in two batches.
    let mut all = Vec::new();
    for i in 0..30u32 {
        let f = i as f32;
        let vector = vec![
            1.0 + f / 7.0,
            (f * 1.3).sin() + 1.5,
            (f * 0.7).cos() + 1.2,
            f / 30.0,
        ];
        let lang = if i % 3 == 0 { "de" } else { "en" };
        all.push((format!("m{i:02}"), vector, lang, 2000 + i64::from(i)));
    }
    let mut cur = created.clone();
    for (n, chunk) in all.chunks(15).enumerate() {
        let recs = chunk
            .iter()
            .flat_map(|(id, v, l, y)| {
                [managed_record(
                    id,
                    v.clone(),
                    &format!("secret {id}"),
                    l,
                    *y,
                )]
            })
            .collect::<Vec<_>>();
        // Batches are capped at 16 records by the test manifest.
        h.ok(
            &format!("{c_path}/records:write"),
            TOK_ADMIN,
            &write_req(meta(&h, &cur, &format!("w{n}"), None), recs),
        )
        .await;
        cur = view(&h, &created).await;
    }
    let head = cur.head.head.data_generation;
    assert_eq!(wait(&h, &cur, head).await, head);

    // Filtered search equals the brute-force answer and reports the projected revision.
    let query = vec![1.0f32, 2.0, 0.5, 0.25];
    let filter = PublicFilter::And(vec![
        PublicFilter::Match {
            path: path("lang"),
            value: PublicValue::Keyword("en".into()),
        },
        PublicFilter::Range {
            path: path("year"),
            gte: Some(2005.0),
            lte: Some(2025.0),
        },
    ]);
    let mut req = search(TENANT_A, "s1", SearchQuery::Vector(query.clone()), 5);
    req.filter = Some(filter);
    req.with_public = true;
    let sr = h.ok(&format!("{c_path}/search"), TOK_READER, &req).await;
    assert_eq!(sr["consistency"], "eventual");
    assert_eq!(sr["applied_revision"], head);
    let mut expected: Vec<_> = all
        .iter()
        .filter(|(_, _, l, y)| *l == "en" && (2005..=2025).contains(y))
        .map(|(id, v, _, _)| (id.clone(), cosine(&query, v)))
        .collect();
    expected.sort_by(|a, b| b.1.total_cmp(&a.1));
    let hits = sr["hits"].as_array().expect("hits");
    assert_eq!(hits.len(), 5);
    for (hit, (id, score)) in hits.iter().zip(&expected) {
        assert_eq!(hit["logical_id"], id.as_str(), "{sr}");
        assert!((hit["score"].as_f64().expect("score") - score).abs() < 1e-4);
        assert_eq!(hit["public"]["lang"], "en");
        // Search never returns protected fields.
        assert!(hit.get("protected").is_none() && hit.get("sealed").is_none());
    }

    // Delete the best match; after projection it is gone.
    let best = expected[0].0.clone();
    let del_req = DeleteRecordsRequest {
        meta: meta(&h, &cur, "d1", Some(cur.head.head.access_revision)),
        ids: vec![lid(&best)],
    };
    let del = h
        .ok(&format!("{c_path}/records:delete"), TOK_ADMIN, &del_req)
        .await;
    let rev = receipt(&del).receipt.data_generation;
    let before = cur.clone();
    cur = view(&h, &created).await;
    assert_eq!(wait(&h, &cur, rev).await, rev);
    req.request_id = rid("s2");
    let sr = h.ok(&format!("{c_path}/search"), TOK_READER, &req).await;
    assert_eq!(sr["applied_revision"], rev);
    assert_eq!(sr["hits"][0]["logical_id"], expected[1].0.as_str());
    assert!(
        sr["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .all(|x| x["logical_id"] != best.as_str())
    );

    // An exact retry of the committed delete returns the same signed receipt; a different body
    // under the same request id is a replay conflict; an old expected revision is stale.
    let again = h
        .ok(&format!("{c_path}/records:delete"), TOK_ADMIN, &del_req)
        .await;
    assert_eq!(again, del);
    let mut changed = del_req.clone();
    changed.ids = vec![lid(&expected[2].0)];
    let (s, v) = h
        .post(&format!("{c_path}/records:delete"), TOK_ADMIN, &changed)
        .await;
    expect_err(s, &v, "REPLAY_CONFLICT");
    let stale = DeleteRecordsRequest {
        meta: meta(
            &h,
            &before,
            "d-stale",
            Some(before.head.head.access_revision),
        ),
        ids: vec![lid(&expected[2].0)],
    };
    let (s, v) = h
        .post(&format!("{c_path}/records:delete"), TOK_ADMIN, &stale)
        .await;
    expect_err(s, &v, "STALE_REVISION");
    // Unknown JSON fields and oversized bodies.
    let mut raw = serde_json::to_value(&req).expect("json");
    raw["request_id"] = json!("s-unknown");
    raw["extra"] = json!(1);
    let (s, v) = h.post(&format!("{c_path}/search"), TOK_READER, &raw).await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    let max = h.state.config.limits.max_request_bytes;
    let (s, v) = h
        .raw(
            &format!("{c_path}/records:write"),
            TOK_ADMIN,
            Some(max + 1),
            b"",
        )
        .await;
    expect_err(s, &v, "LIMIT_EXCEEDED");

    // Old generations are retired and dropped once no lease holds them.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let n = qdrant_projections(&q)
            .await
            .iter()
            .filter(|g| g.collection_id() == created.manifest.manifest.collection_id)
            .count();
        if n == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{n} generations kept"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Other tenants and missing permissions.
    let (s, v) = h
        .post(
            &format!("{c_path}/search"),
            TOK_B,
            &search(TENANT_B, "x", SearchQuery::Vector(query.clone()), 1),
        )
        .await;
    expect_err(s, &v, "NOT_FOUND");
    let (s, v) = h
        .post(
            &format!("{c_path}/records:write"),
            TOK_READER,
            &write_req(
                meta(&h, &cur, "nope", None),
                vec![managed_record("z", query.clone(), "z", "en", 1)],
            ),
        )
        .await;
    expect_err(s, &v, "PERMISSION_DENIED");

    // Deleting the collection drops its projections.
    let (s, v) = h.delete(&c_path, TOK_ADMIN).await;
    assert_eq!(s, 200, "{v}");
    assert!(
        qdrant_projections(&q)
            .await
            .iter()
            .all(|g| g.collection_id() != created.manifest.manifest.collection_id)
    );
    drop_all_projections(&h, &q).await;
    h.finish().await;
}

/// The whole route suite (idempotency, REPLAY_CONFLICT, STALE_REVISION, cross-tenant,
/// permissions, unknown fields, oversized bodies, export/import, delete) with Qdrant configured.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_suite_with_qdrant() {
    let Some(q) = qdrant_env() else { return };
    let fake = fake_backend();
    let h = Harness::start(Options {
        qdrant: Some(q.clone()),
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    })
    .await
    .expect("harness");
    common::suite::run(&h, &fake).await;
    drop_all_projections(&h, &q).await;
    h.finish().await;
}
