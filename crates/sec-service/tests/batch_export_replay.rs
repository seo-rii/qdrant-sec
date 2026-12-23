//! Batch search, paged and retried exports, and single-use requests across restarts, on
//! MemStore and PostgreSQL (`SEC_TEST_DATABASE_URL`; `SEC_REQUIRE_PG=1` makes a missing
//! database a failure).

mod common;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use common::suite::{expect_err, fake_backend, search, view, write_req};
use common::*;
use sec_ckks::CkksBackend;
use sec_ckks::fake::encode_fake_ciphertext;
use sec_crypto::sign::{CkksQueryAuthorization, sign_ckks_query, verify_export_manifest};
use sec_policy::Principal;
use sec_protocol::SecError;
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::Permission;
use sec_protocol::routes;
use sec_protocol::sha256;
use sec_protocol::wire::{
    CkksCiphertextWire, CollectionView, CreateExportRequest, ExportCursor, ExportItem,
    ExportPageResponse, ExportResponse, MAX_SEARCH_BATCH, PublicFilter, SearchBatchRequest,
    SearchQuery, SearchRequest, export_content_digest, export_item_digest, public_filter_digest,
};
use sec_service::{Command, CommandOutput, execute};
use sec_state::ExportStatus;
use serde_json::{Value, json};

/// Run `$body` on both stores; PostgreSQL is skipped when it is not configured.
macro_rules! on_both_stores {
    ($mem:ident, $pg:ident, $body:ident) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $mem() {
            $body(StoreChoice::Mem(sec_state::MemStore::new(
                sec_state::StoreConfig::default(),
            )))
            .await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $pg() {
            $body(StoreChoice::Pg).await;
        }
    };
}

on_both_stores!(batch_search_mem, batch_search_pg, batch_search);
on_both_stores!(single_use_mem, single_use_pg, single_use_survives_a_restart);
on_both_stores!(paged_export_mem, paged_export_pg, paged_export);
on_both_stores!(slow_batch_mem, slow_batch_pg, a_slow_batch_keeps_its_lease);

/// Scores like the fake backend, but takes its time.
struct SlowBackend(Arc<sec_ckks::fake::FakeBackend>);

#[async_trait::async_trait]
impl CkksBackend for SlowBackend {
    async fn context_info(&self) -> Result<sec_ckks::ContextInfo, SecError> {
        self.0.context_info().await
    }

    async fn export_public(&self) -> Result<sec_ckks::protocol::PublicMaterial, SecError> {
        self.0.export_public().await
    }

    async fn encrypt(&self, vectors: &[Vec<f64>]) -> Result<Vec<Vec<u8>>, SecError> {
        self.0.encrypt(vectors).await
    }

    async fn score_batch(
        &self,
        plan: &sec_ckks::protocol::EvalPlan,
        query_ct: &[u8],
        record_cts: &[&[u8]],
    ) -> Result<Vec<f64>, SecError> {
        tokio::time::sleep(Duration::from_millis(400)).await;
        self.0.score_batch(plan, query_ct, record_cts).await
    }
}

/// Scoring one fetched page for every query of a batch takes longer than the scan lease.
async fn a_slow_batch_keeps_its_lease(store: StoreChoice) {
    let fake = fake_backend();
    let Some(h) = Harness::start(Options {
        store,
        ckks_backends: vec![Arc::new(SlowBackend(fake.clone())) as Arc<dyn CkksBackend>],
        ckks_extra: "scan_lease_ttl_ms = 1500".into(),
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let t = trusted_corpus(&h, &fake).await;
    let queries = (0..6)
        .map(|i| signed_query(&h, &t.manifest, &t.owner, &format!("q{i}"), [1.0; 4], None))
        .collect();
    let r = h
        .ok(
            &coll_path(&t.view, "/search:batch"),
            TOK_READER,
            &batch(queries),
        )
        .await;
    assert_eq!(r["results"].as_array().expect("results").len(), 6);
    h.finish().await;
}

/// Poll `f` for at most `d`; whether it is done.
async fn drive<F: Future + Unpin>(f: &mut F, d: Duration) -> bool {
    tokio::time::timeout(d, f).await.is_ok()
}

/// Requests cut off while they produce a paged export (on PostgreSQL, where producing takes
/// several round trips).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_paged_exports_do_not_block_their_retry_pg() {
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let mut m = managed_manifest(&h, TENANT_A, 4);
    m.limits.max_batch_records = 64;
    let created = h.create(TOK_ADMIN, &m, None).await;
    let v = view(&h, &created).await;
    let records = (0..40)
        .map(|i| managed_record(&format!("r{i:02}"), vec![1.0; 4], "secret", "en", i))
        .collect();
    h.ok(
        &coll_path(&v, "/records:write"),
        TOK_ADMIN,
        &write_req(meta(&h, &v, "w", None), records),
    )
    .await;
    let (t, c) = (tenant(TENANT_A), v.manifest.manifest.collection_id);
    let admin = Principal::new("admin", t.clone(), Permission::ALL.iter().copied());
    let command = |id: &str| {
        Command::Policy(sec_policy::Command::CreateExport {
            collection_id: c,
            request: CreateExportRequest {
                tenant_id: t.clone(),
                request_id: rid(id),
                revision: None,
                paged: true,
            },
        })
    };
    let store = &h.state.store;
    let export_id = |out: CommandOutput| match out {
        CommandOutput::Export(e) => e.manifest.manifest.export_id,
        _ => panic!("not an export"),
    };

    // A finished export is pinned again by a request that is then dropped: it is aborted.
    let first = execute(&h.state, &admin, command("again"))
        .await
        .expect("export");
    let first = export_id(first);
    let now = h.state.clock.now_ms();
    store
        .finish_export(&t, &c, &first, ExportStatus::Completed, now)
        .await
        .expect("finish");
    let status = || async { store.get_export(&t, &c, &first).await.expect("get").status };
    {
        let mut again = Box::pin(execute(&h.state, &admin, command("again")));
        while status().await != ExportStatus::Producing {
            assert!(
                !drive(&mut again, Duration::from_micros(300)).await,
                "too fast"
            );
        }
    }
    for _ in 0..200 {
        if status().await == ExportStatus::Aborted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(status().await, ExportStatus::Aborted);

    // A request is dropped while its retry is at any point of joining it: the retry succeeds.
    for steps in 0..24u64 {
        let id = format!("race-{steps}");
        let mut dropped = Box::pin(execute(&h.state, &admin, command(&id)));
        drive(&mut dropped, Duration::from_micros(3_000 + 250 * steps)).await;
        let mut retry = Box::pin(execute(&h.state, &admin, command(&id)));
        let done = drive(&mut retry, Duration::from_micros(400 * steps)).await;
        drop(dropped);
        if !done {
            retry
                .await
                .unwrap_or_else(|e| panic!("retry {steps}: {e:?}"));
        }
    }
    h.finish().await;
}

fn batch(searches: Vec<SearchRequest>) -> SearchBatchRequest {
    SearchBatchRequest {
        tenant_id: tenant(TENANT_A),
        searches,
    }
}

/// An owner-signed ciphertext query.
fn signed_query(
    h: &Harness,
    m: &SecurityManifest,
    owner: &Owner,
    request: &str,
    v: [f32; 4],
    filter: Option<PublicFilter>,
) -> SearchRequest {
    let ciphertext = encode_fake_ciphertext(&normalize(&v));
    let context_digest = m.context_digest.expect("context");
    let request_id = rid(request);
    let expires_at_unix_ms = h.state.clock.now_ms() + 60_000;
    let signature = sign_ckks_query(
        &owner.key,
        &owner.key_id,
        &CkksQueryAuthorization {
            tenant: &m.tenant_id,
            collection: &m.collection_id,
            incarnation: &m.incarnation_id,
            request_id: &request_id,
            context_digest: &context_digest,
            ciphertext_digest: &sha256(&ciphertext),
            revision: None,
            limit: 2,
            filter_digest: &public_filter_digest(filter.as_ref()),
            with_public: true,
            expires_at_unix_ms,
        },
    );
    let query = SearchQuery::Ckks {
        ciphertext: CkksCiphertextWire {
            context_digest,
            ciphertext,
        },
        signature,
        expires_at_unix_ms,
    };
    let mut r = search(TENANT_A, request, query, 2);
    r.filter = filter;
    r
}

struct Trusted {
    owner: Owner,
    manifest: SecurityManifest,
    view: CollectionView,
}

/// A trusted_ckks collection with 40 records (several scan pages of the default batch).
async fn trusted_corpus(h: &Harness, fake: &sec_ckks::fake::FakeBackend) -> Trusted {
    let info = fake.info().clone();
    let owner = Owner::new();
    let mut manifest = trusted_manifest(
        h,
        TENANT_A,
        4,
        &info.profile_name,
        info.context_digest,
        &owner,
    );
    manifest.limits.max_batch_records = 64;
    let created = h.create(TOK_ADMIN, &manifest, None).await;
    let v = view(h, &created).await;
    let records = (0..40u32)
        .map(|i| {
            let a = i as f32 / 40.0;
            let lang = if i % 3 == 0 { "de" } else { "en" };
            plain_ckks_record(
                &format!("r{i:02}"),
                vec![a, 1.0 - a, 0.1, 0.0],
                lang,
                2000 + i64::from(i),
            )
        })
        .collect();
    h.ok(
        &coll_path(&created, "/records:write"),
        TOK_ADMIN,
        &write_req(meta(h, &v, "corpus", None), records),
    )
    .await;
    Trusted {
        owner,
        manifest,
        view: v,
    }
}

async fn batch_search(store: StoreChoice) {
    let fake = fake_backend();
    let Some(h) = Harness::start(Options {
        store,
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let t = trusted_corpus(&h, &fake).await;
    let one = coll_path(&t.view, "/search");
    let many = coll_path(&t.view, "/search:batch");
    let plain = |id: &str, v: [f32; 4]| search(TENANT_A, id, SearchQuery::Vector(v.to_vec()), 2);
    let german = Some(PublicFilter::Match {
        path: path("lang"),
        value: kw("de"),
    });
    let none = Some(PublicFilter::Match {
        path: path("lang"),
        value: kw("xx"),
    });
    let queries = |tag: &str| {
        let mut filtered = plain(&format!("{tag}-2"), [0.0, 1.0, 0.0, 0.0]);
        filtered.filter = german.clone();
        let mut empty = plain(&format!("{tag}-3"), [0.0, 1.0, 0.0, 0.0]);
        empty.filter = none.clone();
        let mut bare = plain(&format!("{tag}-5"), [0.5, 0.5, 0.0, 0.0]);
        bare.with_public = false;
        bare.limit = 7;
        vec![
            plain(&format!("{tag}-1"), [1.0, 0.0, 0.0, 0.0]),
            filtered,
            empty,
            signed_query(
                &h,
                &t.manifest,
                &t.owner,
                &format!("{tag}-4"),
                [1.0, 0.0, 0.0, 0.0],
                german.clone(),
            ),
            bare,
        ]
    };
    // Every answer equals the one of the same search on its own.
    let r = h.ok(&many, TOK_READER, &batch(queries("b"))).await;
    let results = r["results"].as_array().expect("results").clone();
    assert_eq!(results.len(), 5);
    for (q, got) in queries("s").iter().zip(&results) {
        assert_eq!(&h.ok(&one, TOK_READER, q).await, got);
    }
    assert_eq!(results[0]["hits"][0]["logical_id"], "r39");
    assert_eq!(results[0]["scanned"], 40);
    assert_eq!(results[1]["scanned"], 14);
    assert_eq!(results[2]["scanned"], 0);
    assert_eq!(results[4]["hits"].as_array().expect("hits").len(), 7);
    assert!(results[4]["hits"][0]["public"].is_null());

    // A batch with one used authorization is refused as a whole and consumes nothing.
    let fresh = signed_query(&h, &t.manifest, &t.owner, "f-1", [1.0, 0.0, 0.0, 0.0], None);
    let used = signed_query(&h, &t.manifest, &t.owner, "b-4", [1.0, 0.0, 0.0, 0.0], None);
    let (s, v) = h
        .post(&many, TOK_READER, &batch(vec![fresh.clone(), used]))
        .await;
    expect_err(s, &v, "REPLAY_CONFLICT");
    h.ok(&many, TOK_READER, &batch(vec![fresh.clone()])).await;
    let (s, v) = h.post(&one, TOK_READER, &fresh).await;
    expect_err(s, &v, "REPLAY_CONFLICT");
    // A pinned revision that does not exist costs no authorization either: the batch fails
    // before its queries are consumed. (The revision is signed, so use a plain query here.)
    let mut gone = plain("g-1", [1.0, 0.0, 0.0, 0.0]);
    gone.revision = Some(99);
    let (s, v) = h.post(&many, TOK_READER, &batch(vec![gone.clone()])).await;
    assert!(s >= 400, "{v}");

    // Shape rules.
    let (s, v) = h.post(&many, TOK_READER, &batch(Vec::new())).await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    let twice = vec![plain("d", [1.0; 4]), plain("d", [1.0; 4])];
    let (s, v) = h.post(&many, TOK_READER, &batch(twice)).await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    let (s, v) = h
        .post(
            &many,
            TOK_READER,
            &batch(vec![plain("m-1", [1.0; 4]), gone]),
        )
        .await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    let over = (0..=MAX_SEARCH_BATCH)
        .map(|i| plain(&format!("o-{i}"), [1.0; 4]))
        .collect();
    let (s, v) = h.post(&many, TOK_READER, &batch(over)).await;
    expect_err(s, &v, "LIMIT_EXCEEDED");
    let mut foreign = plain("x-1", [1.0; 4]);
    foreign.tenant_id = tenant(TENANT_B);
    let (s, v) = h.post(&many, TOK_READER, &batch(vec![foreign])).await;
    expect_err(s, &v, "PERMISSION_DENIED");
    let (s, v) = h
        .post(&many, TOK_B, &batch(vec![plain("x-2", [1.0; 4])]))
        .await;
    expect_err(s, &v, "NOT_FOUND");
    let managed = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, 4), None)
        .await;
    let (s, v) = h
        .post(
            &coll_path(&managed, "/search:batch"),
            TOK_READER,
            &batch(vec![plain("x-3", [1.0; 4])]),
        )
        .await;
    expect_err(s, &v, "UNSUPPORTED_CAPABILITY");
    h.finish().await;
}

/// Request nonces and signed queries stay consumed, and the query budget stays charged, when
/// the process that accepted them is gone.
async fn single_use_survives_a_restart(store: StoreChoice) {
    let fake = fake_backend();
    let options = || Options {
        store: store.clone(),
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ckks_extra: "query_budget = { max_queries = 4, window_ms = 3600000 }".into(),
        ..Options::default()
    };
    let Some(h) = Harness::start(options()).await else {
        return;
    };
    let t = trusted_corpus(&h, &fake).await;
    let one = coll_path(&t.view, "/search");
    let write = coll_path(&t.view, "/records:write");
    let query = signed_query(&h, &t.manifest, &t.owner, "q-1", [1.0, 0.0, 0.0, 0.0], None);
    h.ok(&one, TOK_READER, &query).await;
    let first = meta(&h, &t.view, "w-1", None);
    let record = |id: &str| vec![plain_ckks_record(id, vec![1.0, 0.0, 0.0, 0.0], "en", 1)];
    let r1 = h
        .ok(&write, TOK_ADMIN, &write_req(first.clone(), record("n1")))
        .await;

    let (material, pg) = h.stop();
    let h = Harness::start_with(material, pg, options())
        .await
        .expect("restart");
    let (s, v) = h.post(&one, TOK_READER, &query).await;
    expect_err(s, &v, "REPLAY_CONFLICT");
    assert_eq!(
        h.ok(&write, TOK_ADMIN, &write_req(first.clone(), record("n1")))
            .await,
        r1,
        "an exact retry is answered with the stored receipt"
    );
    let mut reused = meta(&h, &t.view, "w-2", None);
    reused.request_nonce = first.request_nonce;
    let (s, v) = h
        .post(&write, TOK_ADMIN, &write_req(reused.clone(), record("n2")))
        .await;
    expect_err(s, &v, "REPLAY_CONFLICT");
    let (s, v) = h
        .post(
            &coll_path(&t.view, "/records:delete"),
            TOK_ADMIN,
            &json!({"meta": reused, "ids": ["n1"]}),
        )
        .await;
    expect_err(s, &v, "REPLAY_CONFLICT");

    // One query was charged before the restart; a batch is charged per search.
    let plain = |id: &str| search(TENANT_A, id, SearchQuery::Vector(vec![1.0; 4]), 1);
    let many = coll_path(&t.view, "/search:batch");
    let (s, v) = h
        .post(
            &many,
            TOK_READER,
            &batch((0..4).map(|i| plain(&format!("p-{i}"))).collect()),
        )
        .await;
    expect_err(s, &v, "BUDGET_EXCEEDED");
    h.ok(
        &many,
        TOK_READER,
        &batch((0..3).map(|i| plain(&format!("p-{i}"))).collect()),
    )
    .await;
    let (s, v) = h.post(&one, TOK_READER, &plain("p-9")).await;
    expect_err(s, &v, "BUDGET_EXCEEDED");
    h.finish().await;
}

fn export_path(template: &str, export: &ExportResponse) -> String {
    let id = export.manifest.manifest.export_id.to_string();
    routes::path(template, &[("export_id", &id)])
}

/// Every item of a paged export and the number of pages.
async fn pages(h: &Harness, v: &CollectionView, export: &ExportResponse) -> (Vec<ExportItem>, u32) {
    let limit = v.manifest.manifest.limits.max_response_bytes as usize;
    let mut items = Vec::new();
    let mut n = 0;
    let mut next = export.next.clone();
    while let Some(cursor) = next {
        let r = h
            .ok(
                &export_path(routes::EXPORT_PAGE, export),
                TOK_ADMIN,
                &page(v, &cursor),
            )
            .await;
        assert!(r.to_string().len() <= limit, "a page fits the limit");
        let p: ExportPageResponse = serde_json::from_value(r).expect("page");
        assert_eq!(p.export_id, export.manifest.manifest.export_id);
        assert!(!p.items.is_empty() || p.next.is_none());
        items.extend(p.items);
        n += 1;
        next = p.next;
    }
    (items, n)
}

fn page(v: &CollectionView, cursor: &ExportCursor) -> Value {
    json!({
        "tenant_id": TENANT_A,
        "collection_id": v.manifest.manifest.collection_id,
        "cursor": cursor,
    })
}

async fn paged_export(store: StoreChoice) {
    let Some(h) = Harness::start(Options {
        store,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let mut m = managed_manifest(&h, TENANT_A, 4);
    m.limits.max_response_bytes = 16 << 10;
    m.limits.max_batch_records = 64;
    let created = h.create(TOK_ADMIN, &m, None).await;
    let v = view(&h, &created).await;
    let write = coll_path(&v, "/records:write");
    for b in 0..3 {
        let records = (0..50)
            .map(|i| {
                managed_record(
                    &format!("r{b}{i:02}"),
                    vec![1.0, 0.0, 0.0, 0.0],
                    "secret",
                    "en",
                    i,
                )
            })
            .collect();
        h.ok(
            &write,
            TOK_ADMIN,
            &write_req(meta(&h, &v, &format!("w{b}"), None), records),
        )
        .await;
    }
    let exports = coll_path(&v, "/exports");
    let request = |id: &str, paged: bool, revision: Option<u64>| CreateExportRequest {
        tenant_id: tenant(TENANT_A),
        request_id: rid(id),
        revision,
        paged,
    };
    // The whole export does not fit one response; in pages it does.
    let (s, body) = h
        .post(&exports, TOK_ADMIN, &request("whole", false, None))
        .await;
    expect_err(s, &body, "LIMIT_EXCEEDED");
    let created_export = h
        .ok(&exports, TOK_ADMIN, &request("paged", true, None))
        .await;
    let export: ExportResponse = serde_json::from_value(created_export.clone()).expect("export");
    verify_export_manifest(&h.authority_ref(), &export.manifest).expect("signature");
    assert!(export.items.is_empty());
    assert_eq!(export.manifest.manifest.item_count, 150);
    // A write and an exact retry in between change nothing.
    h.ok(
        &write,
        TOK_ADMIN,
        &write_req(
            meta(&h, &v, "later", None),
            vec![managed_record(
                "a-first",
                vec![1.0, 0.0, 0.0, 0.0],
                "secret",
                "en",
                0,
            )],
        ),
    )
    .await;
    assert_eq!(
        h.ok(&exports, TOK_ADMIN, &request("paged", true, None))
            .await,
        created_export
    );
    let (items, n) = pages(&h, &v, &export).await;
    assert!(n > 2, "{n} pages");
    assert_eq!(items.len(), 150);
    let digests: Vec<_> = items.iter().map(export_item_digest).collect();
    assert_eq!(
        export_content_digest(&digests),
        export.manifest.manifest.content_digest
    );
    // The same request id for something else is refused.
    for other in [
        request("paged", false, None),
        request("paged", true, Some(1)),
    ] {
        let (s, body) = h.post(&exports, TOK_ADMIN, &other).await;
        expect_err(s, &body, "REPLAY_CONFLICT");
    }

    // Scope and arguments of pages.
    let first = export.next.clone().expect("cursor");
    let path = export_path(routes::EXPORT_PAGE, &export);
    let (s, body) = h.post(&path, TOK_READER, &page(&v, &first)).await;
    expect_err(s, &body, "PERMISSION_DENIED");
    let (s, body) = h.post(&path, TOK_B, &page(&v, &first)).await;
    expect_err(s, &body, "NOT_FOUND");
    let buckets = json!({"kind": "buckets", "index": "hnsw", "after": null});
    let mut wrong = page(&v, &first);
    wrong["cursor"] = buckets;
    let (s, body) = h.post(&path, TOK_ADMIN, &wrong).await;
    expect_err(s, &body, "INVALID_ARGUMENT");

    // Finish; a repeated finish is answered again, pages end.
    let finish = |outcome: &str| {
        json!({
            "tenant_id": TENANT_A,
            "collection_id": v.manifest.manifest.collection_id,
            "outcome": outcome,
        })
    };
    let end = export_path(routes::EXPORT_FINISH, &export);
    let (s, body) = h.post(&end, TOK_READER, &finish("completed")).await;
    expect_err(s, &body, "PERMISSION_DENIED");
    for _ in 0..2 {
        let st = h.ok(&end, TOK_ADMIN, &finish("completed")).await;
        assert_eq!(st["status"], "completed");
    }
    let (s, body) = h.post(&end, TOK_ADMIN, &finish("aborted")).await;
    expect_err(s, &body, "INVALID_ARGUMENT");
    let (s, body) = h.post(&path, TOK_ADMIN, &page(&v, &first)).await;
    expect_err(s, &body, "LEASE_FENCED");
    // A retry of the request pins the same export again, at the same generation.
    let again = h
        .ok(&exports, TOK_ADMIN, &request("paged", true, None))
        .await;
    assert_eq!(again, created_export);
    let (items, _) = pages(&h, &v, &export).await;
    assert_eq!(items.len(), 150);

    // A whole export and its exact retry are the same bytes.
    let small = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, 4), None)
        .await;
    let sv = view(&h, &small).await;
    h.ok(
        &coll_path(&sv, "/records:write"),
        TOK_ADMIN,
        &write_req(
            meta(&h, &sv, "s1", None),
            vec![managed_record(
                "s",
                vec![1.0, 0.0, 0.0, 0.0],
                "secret",
                "en",
                0,
            )],
        ),
    )
    .await;
    let small_exports = coll_path(&sv, "/exports");
    let a = h
        .ok(&small_exports, TOK_ADMIN, &request("x", false, None))
        .await;
    let b = h
        .ok(&small_exports, TOK_ADMIN, &request("x", false, None))
        .await;
    assert_eq!(a, b);
    // An empty collection: no cursor, nothing to fetch.
    let empty = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, 4), None)
        .await;
    let e = h
        .ok(
            &coll_path(&empty, "/exports"),
            TOK_ADMIN,
            &request("e", true, None),
        )
        .await;
    assert!(e.get("next").is_none(), "{e}");
    assert_eq!(e["manifest"]["manifest"]["item_count"], 0);
    h.finish().await;
}
