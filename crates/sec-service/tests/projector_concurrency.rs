//! Projector concurrency against a real PostgreSQL 18 and Qdrant 1.20.x (spec §16):
//!
//! - several projector passes running at once while writes land converge on exactly one active
//!   generation at the head, with no orphan Qdrant collection;
//! - the activation compare-and-set: a competing builder activating first makes the
//!   projector's activation fail with `STALE_REVISION`; the loser's Qdrant collection is dropped,
//!   its outbox rows complete in the same pass without a rebuild (the pass re-reads the active
//!   pointer after the lost compare-and-set and the winner covers the target), searches stay on
//!   the winner (and the mirror case, where the projector wins);
//! - retire racing searches: a projection lease keeps a retired generation queryable and
//!   undroppable (the projector keeps its rows claimed and drops it after the claim TTL, without
//!   another write); with writes, projector passes and searches interleaving, no search fails
//!   (a search that read a generation just claimed for drop re-reads the active one), every
//!   search sees one complete generation, and only the active generation is left in Qdrant.
//!
//! `SEC_TEST_DATABASE_URL` + `SEC_TEST_QDRANT_URL` are needed (skipped otherwise, failing with
//! `SEC_REQUIRE_PG=1` / `SEC_REQUIRE_QDRANT=1`). The background projector is disabled; the
//! tests drive `sec_service::projector::run_once` themselves. Every database and Qdrant
//! collection created here is dropped again.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::suite::{receipt, search, write_req};
use common::*;
use sec_protocol::ErrorCode;
use sec_protocol::ids::CollectionId;
use sec_protocol::wire::{CollectionView, RecordWrite, SearchQuery};
use sec_qdrant_adapter::projection::GenerationName;
use sec_qdrant_adapter::{ProjectedRecord, ProjectionQuery, ProjectionTarget};
use sec_service::app::AppState;
use sec_service::projector::run_once;
use sec_state::{AcquireLeaseInput, LeasePurpose, ProjectionGeneration, ProjectionStatus};
use serde_json::Value;

const DIM: u32 = 4;

async fn start() -> Option<(Harness, QdrantEnv)> {
    let q = qdrant_env()?;
    sec_state::conformance::pg_env::admin_config().await?;
    let h = Harness::start(Options {
        store: StoreChoice::Pg,
        qdrant: Some(q.clone()),
        background_tasks: false,
        ..Options::default()
    })
    .await
    .expect("harness");
    Some((h, q))
}

fn vector(i: u32) -> Vec<f32> {
    let f = i as f32;
    vec![
        1.0 + (f * 0.37).sin(),
        1.5 + (f * 1.3).cos(),
        (f * 0.11).sin() + 1.2,
        f / 97.0,
    ]
}

fn batch(from: u32, n: u32) -> Vec<RecordWrite> {
    (from..from + n)
        .map(|i| managed_record(&format!("p{i:04}"), vector(i), "protected", "en", 2000))
        .collect()
}

async fn write(h: &Harness, c: &CollectionView, req: &str, recs: Vec<RecordWrite>) -> u64 {
    let w = h
        .ok(
            &coll_path(c, "/records:write"),
            TOK_ADMIN,
            &write_req(meta(h, c, req, None), recs),
        )
        .await;
    receipt(&w).receipt.data_generation
}

fn ids(c: &CollectionView) -> (sec_protocol::ids::TenantId, CollectionId) {
    (
        c.manifest.manifest.tenant_id.clone(),
        c.manifest.manifest.collection_id,
    )
}

/// Every generation row, dropped ones included (`list_projection_generations` returns live
/// generations only; dropped rows are found by key).
async fn gens(s: &AppState, c: &CollectionView) -> Vec<ProjectionGeneration> {
    let (t, id) = ids(c);
    let live = s
        .store
        .list_projection_generations(&t, &id)
        .await
        .expect("generations");
    let top = live.last().map_or(0, |g| g.generation) + 8;
    let mut out = Vec::new();
    for g in 1..=top {
        if let Some(row) = s
            .store
            .get_projection_generation(&t, &id, g)
            .await
            .expect("generation")
        {
            out.push(row);
        }
    }
    out
}

async fn active(s: &AppState, c: &CollectionView) -> Option<ProjectionGeneration> {
    let (t, id) = ids(c);
    let a = s
        .store
        .get_collection_meta(&t, &id)
        .await
        .expect("meta")
        .active_projection_generation?;
    gens(s, c).await.into_iter().find(|g| g.generation == a)
}

/// Generation numbers of this collection that exist as Qdrant collections.
async fn in_qdrant(q: &QdrantEnv, id: CollectionId) -> Vec<u64> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let mut req = http.get(format!("{}/collections", q.url.trim_end_matches('/')));
    if let Some(k) = &q.api_key {
        req = req.header("api-key", k);
    }
    let v: Value = req.send().await.expect("list").json().await.expect("json");
    let mut out: Vec<u64> = v["result"]["collections"]
        .as_array()
        .expect("collections")
        .iter()
        .filter_map(|c| GenerationName::parse(c["name"].as_str()?).ok())
        .filter(|g| g.collection_id() == id)
        .map(|g| g.generation())
        .collect();
    out.sort_unstable();
    out
}

fn target(c: &CollectionView, generation: u64, source_revision: u64) -> ProjectionTarget {
    let m = &c.manifest.manifest;
    ProjectionTarget {
        tenant_id: m.tenant_id.clone(),
        collection_id: m.collection_id,
        incarnation_id: m.incarnation_id,
        profile: m.profile,
        generation,
        source_revision,
        dimension: m.dimension,
        distance: m.distance,
        public_fields: m.public_fields.clone(),
    }
}

/// A competing builder (a second projector): registers, builds and marks ready a generation of
/// `source` without activating it.
async fn build_competitor(h: &Harness, c: &CollectionView, source: u64) -> ProjectionGeneration {
    let (t, id) = ids(c);
    let s = &h.state;
    let mut records = Vec::new();
    let mut cursor = None;
    loop {
        let page = s
            .store
            .scan_records(&t, &id, source, cursor, 1000)
            .await
            .expect("scan");
        for r in page.records {
            records.push(ProjectedRecord {
                logical_id: r.logical_id,
                vector: r.content.vector.expect("vector"),
                public: r.content.public,
            });
        }
        match page.next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    let n = records.len() as u64;
    let reg = s
        .store
        .register_projection_generation(&t, &id, source, s.clock.now_ms())
        .await
        .expect("register");
    let report = s
        .qdrant()
        .expect("qdrant")
        .build_generation(&target(c, reg.generation, source), records)
        .await
        .expect("build");
    assert_eq!(report.point_count, n);
    s.store
        .mark_projection_ready(&t, &id, reg.generation, n)
        .await
        .expect("ready")
}

/// Exact cosine top-k over records `0..n` (ids `p0000..`).
fn brute_force(query: &[f32], n: u32, k: usize) -> Vec<String> {
    let mut all: Vec<(String, f64)> = (0..n)
        .map(|i| {
            let (a, b) = (normalize(query), normalize(&vector(i)));
            (
                format!("p{i:04}"),
                a.iter().zip(&b).map(|(x, y)| x * y).sum(),
            )
        })
        .collect();
    all.sort_by(|a, b| b.1.total_cmp(&a.1));
    all.into_iter().take(k).map(|x| x.0).collect()
}

fn hit_ids(v: &Value) -> Vec<String> {
    v["hits"]
        .as_array()
        .expect("hits")
        .iter()
        .map(|h| h["logical_id"].as_str().expect("id").to_owned())
        .collect()
}

async fn search_ok(h: &Harness, c: &CollectionView, req: &str, query: &[f32]) -> Value {
    h.ok(
        &coll_path(c, "/search"),
        TOK_READER,
        &search(TENANT_A, req, SearchQuery::Vector(query.to_vec()), 5),
    )
    .await
}

/// Passes until every outbox row is completed: rows left claimed by a failed pass become
/// claimable after the claim TTL, so the clock is moved past it between passes.
async fn drain_outbox(h: &Harness) {
    let ttl = h.state.config.projector.claim_ttl_ms;
    for _ in 0..4 {
        h.state.clock.advance(ttl + 1);
        while run_once(&h.state).await.expect("pass") > 0 {}
    }
}

/// Delete the collection through the service and require that none of its projections stay.
async fn delete_and_check(h: &Harness, q: &QdrantEnv, c: &CollectionView) {
    let (s, v) = h.delete(&coll_path(c, ""), TOK_ADMIN).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        in_qdrant(q, c.manifest.manifest.collection_id).await,
        Vec::<u64>::new(),
        "projections left after the delete"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_projector_passes_converge_to_one_generation() {
    let Some((h, q)) = start().await else { return };
    let c = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, DIM), None)
        .await;
    let stop = Arc::new(AtomicBool::new(false));
    let mut passes = Vec::new();
    for _ in 0..4 {
        let (s, stop) = (h.state.clone(), stop.clone());
        passes.push(tokio::spawn(async move {
            let (mut done, mut retryable) = (0usize, 0usize);
            while !stop.load(Ordering::SeqCst) {
                match run_once(&s).await {
                    Ok(n) => done += n,
                    // Serialization conflicts between the passes are reported as UNAVAILABLE.
                    Err(e) if e.code == ErrorCode::Unavailable => retryable += 1,
                    Err(e) => panic!("projector pass failed: {e:?}"),
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            (done, retryable)
        }));
    }
    let (per, batches) = (8u32, 12u32);
    let mut head = 0;
    for b in 0..batches {
        head = write(&h, &c, &format!("w{b}"), batch(b * per, per)).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while active(&h.state, &c)
        .await
        .is_none_or(|a| a.source_revision < head)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the concurrent passes did not reach the head"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.store(true, Ordering::SeqCst);
    let mut completed = 0;
    for p in passes {
        completed += p.await.expect("pass task").0;
    }
    assert!(completed > 0);
    drain_outbox(&h).await;

    // Exactly one active generation, at the head, and it is the only one in Qdrant.
    let all = gens(&h.state, &c).await;
    let a = active(&h.state, &c).await.expect("active");
    assert_eq!(a.source_revision, head);
    assert_eq!(a.status, ProjectionStatus::Active);
    assert_eq!(a.point_count, Some(u64::from(per * batches)));
    assert_eq!(
        all.iter()
            .filter(|g| g.status == ProjectionStatus::Active)
            .count(),
        1,
        "{all:?}"
    );
    // Generations that lost a race are never newer than the winner's source.
    assert!(all.iter().all(|g| g.source_revision <= head));
    assert_eq!(
        in_qdrant(&q, c.manifest.manifest.collection_id).await,
        vec![a.generation],
        "generations: {all:?}"
    );
    let query = [1.0, 2.0, 0.5, 0.25];
    let sr = search_ok(&h, &c, "s-final", &query).await;
    assert_eq!(sr["applied_revision"], head);
    assert_eq!(hit_ids(&sr), brute_force(&query, per * batches, 5));
    delete_and_check(&h, &q, &c).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activation_cas_conflict_keeps_the_winner() {
    let Some((h, q)) = start().await else { return };
    let c = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, DIM), None)
        .await;
    let (t, id) = ids(&c);
    let qd = h.state.qdrant().expect("qdrant").clone();
    let query = [1.0, 2.0, 0.5, 0.25];
    let mut n = 8u32;
    write(&h, &c, "w0", batch(0, n)).await;
    assert_eq!(run_once(&h.state).await.expect("pass"), 1);

    let (mut projector_lost, mut projector_won) = (false, false);
    for round in 0..8 {
        if projector_lost && projector_won {
            break;
        }
        let before = active(&h.state, &c).await.expect("active");
        let rev = write(&h, &c, &format!("w{}", round + 1), batch(n, 8)).await;
        n += 8;
        // The competitor builds a generation of the new head but does not activate it yet.
        let comp = build_competitor(&h, &c, rev).await;
        // The projector runs concurrently. Even rounds: the competitor activates as soon as the
        // projector has registered its own (newer) generation, i.e. between the projector's
        // read of the active pointer and its CAS. Odd rounds: after the projector finished.
        let s = h.state.clone();
        let pass = tokio::spawn(async move { run_once(&s).await });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mine = loop {
            if round % 2 == 1 && !pass.is_finished() {
                // Odd rounds: the competitor only tries once the projector is done.
                tokio::time::sleep(Duration::from_millis(1)).await;
                continue;
            }
            let g = gens(&h.state, &c).await;
            if let Some(p) = g.iter().find(|g| g.generation > comp.generation) {
                break p.clone();
            }
            assert!(tokio::time::Instant::now() < deadline, "no projector pass");
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        let cas = h
            .state
            .store
            .activate_projection_generation(
                &t,
                &id,
                comp.generation,
                Some(before.generation),
                h.state.clock.now_ms(),
            )
            .await;
        let completed = pass.await.expect("pass task").expect("pass");
        let now = active(&h.state, &c).await.expect("active");
        assert_eq!(now.source_revision, rev);
        match cas {
            Ok(_) => {
                // The competitor won: the projector's CAS failed, its build was dropped and its
                // outbox row stays claimed.
                projector_lost = true;
                assert_eq!(now.generation, comp.generation);
                let g = gens(&h.state, &c).await;
                let lost = g
                    .iter()
                    .find(|x| x.generation == mine.generation)
                    .expect("loser");
                assert_ne!(lost.status, ProjectionStatus::Active);
                assert!(
                    !in_qdrant(&q, id).await.contains(&mine.generation),
                    "the losing build was not dropped"
                );
                // The pass re-read the active pointer after the lost CAS: the winner covers the
                // target, so its row completed in the same pass without another build.
                assert_eq!(completed, 1, "the row completes in the same pass");
                assert!(
                    g.iter().all(|x| x.generation <= mine.generation),
                    "rebuilt after the lost CAS: {g:?}"
                );
                assert_eq!(run_once(&h.state).await.expect("pass"), 0);
            }
            Err(e) => {
                // The projector won before the competitor's CAS: the competitor's activation is
                // refused (stale expected pointer). Its ready generation lost (below the
                // active one): the projector's pass already dropped it from Qdrant like a
                // retired generation, so it can never be activated over the winner.
                projector_won = true;
                // NOT_FOUND: the pass dropped the losing generation before this CAS.
                assert!(
                    matches!(e.code, ErrorCode::StaleRevision | ErrorCode::NotFound),
                    "{e:?}"
                );
                assert_eq!(completed, 1);
                assert!(now.generation > comp.generation);
                let again = h
                    .state
                    .store
                    .activate_projection_generation(
                        &t,
                        &id,
                        comp.generation,
                        Some(now.generation),
                        h.state.clock.now_ms(),
                    )
                    .await
                    .expect_err("older generation");
                assert!(
                    matches!(again.code, ErrorCode::StaleRevision | ErrorCode::NotFound),
                    "{again:?}"
                );
                let lost = gens(&h.state, &c)
                    .await
                    .into_iter()
                    .find(|x| x.generation == comp.generation)
                    .expect("loser");
                assert_eq!(lost.status, ProjectionStatus::Dropped);
                assert!(
                    !qd.drop_generation(&GenerationName::new(&t, id, comp.generation))
                        .await
                        .expect("drop loser"),
                    "the losing build was left in Qdrant"
                );
            }
        }
        // Searches are served by the winner, at the new head, with every record.
        let sr = search_ok(&h, &c, &format!("s{round}"), &query).await;
        assert_eq!(sr["applied_revision"], rev);
        assert_eq!(hit_ids(&sr), brute_force(&query, n, 5));
        // The previous generation is retired, the next pass drops it.
        assert_ne!(
            gens(&h.state, &c)
                .await
                .iter()
                .find(|g| g.generation == before.generation)
                .expect("previous")
                .status,
            ProjectionStatus::Active
        );
    }
    assert!(
        projector_lost,
        "the competitor never activated between the projector's read and CAS"
    );
    assert!(
        projector_won,
        "the projector never activated before the competitor"
    );
    drain_outbox(&h).await;
    delete_and_check(&h, &q, &c).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn retire_racing_searches() {
    let Some((h, q)) = start().await else { return };
    let c = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, DIM), None)
        .await;
    let (t, id) = ids(&c);
    let qd = h.state.qdrant().expect("qdrant").clone();
    let query = [1.0f32, 2.0, 0.5, 0.25];

    // 1. A projection lease (what a search holds while it queries Qdrant) keeps a retired
    //    generation queryable and refuses its drop claim.
    let r1 = write(&h, &c, "w0", batch(0, 8)).await;
    assert_eq!(run_once(&h.state).await.expect("pass"), 1);
    let g1 = active(&h.state, &c).await.expect("g1");
    let lease = h
        .state
        .store
        .acquire_read_lease(AcquireLeaseInput {
            tenant_id: t.clone(),
            collection_id: id,
            purpose: LeasePurpose::Projection {
                generation: g1.generation,
            },
            data_generation: None,
            ttl_ms: 60_000,
            now_ms: h.state.clock.now_ms(),
        })
        .await
        .expect("lease");
    write(&h, &c, "w1", batch(8, 8)).await;
    // The pass activates g2 but cannot drop the leased g1: its row stays claimed.
    assert_eq!(run_once(&h.state).await.expect("pass"), 0);
    let g2 = active(&h.state, &c).await.expect("g2");
    assert!(g2.generation > g1.generation);
    let st = |gs: &[ProjectionGeneration], g: u64| {
        gs.iter()
            .find(|x| x.generation == g)
            .map(|x| x.status)
            .expect("generation")
    };
    assert_eq!(
        st(&gens(&h.state, &c).await, g1.generation),
        ProjectionStatus::Retired
    );
    assert_eq!(in_qdrant(&q, id).await, vec![g1.generation, g2.generation]);
    let err = h
        .state
        .store
        .begin_drop_projection(&t, &id, g1.generation, h.state.clock.now_ms())
        .await
        .expect_err("leased generation must not be claimed for drop");
    assert_eq!(err.code, ErrorCode::Unavailable);
    let old = qd
        .search_generation(
            &target(&c, g1.generation, r1),
            &ProjectionQuery {
                vector: query.to_vec(),
                filter: None,
                limit: 20,
                with_public: false,
            },
        )
        .await
        .expect("leased retired generation is still queryable");
    assert_eq!(old.len(), 8, "the old generation still serves its revision");
    h.state
        .store
        .release_read_lease(&t, &id, lease.lease_id)
        .await
        .expect("release");
    // Without another write, the held row is claimed again after the claim TTL and g1 goes.
    assert_eq!(run_once(&h.state).await.expect("pass"), 0);
    h.state
        .clock
        .advance(h.state.config.projector.claim_ttl_ms + 1);
    assert_eq!(run_once(&h.state).await.expect("pass"), 1);
    assert_eq!(
        st(&gens(&h.state, &c).await, g1.generation),
        ProjectionStatus::Dropped
    );
    assert_eq!(in_qdrant(&q, id).await, vec![g2.generation]);
    write(&h, &c, "w2", batch(16, 8)).await;
    assert_eq!(run_once(&h.state).await.expect("pass"), 1);
    let g3 = active(&h.state, &c).await.expect("g3");
    assert_eq!(
        st(&gens(&h.state, &c).await, g2.generation),
        ProjectionStatus::Dropped
    );
    assert_eq!(in_qdrant(&q, id).await, vec![g3.generation]);

    // 2. Writes, projector passes (which retire and drop) and searches interleave: no search
    //    fails, every search sees one complete generation, and the revisions one searcher sees
    //    never go backwards. The window (a search reads the active pointer, the generation is
    //    retired and claimed for drop before the search's lease) is hit by chance: without the
    //    re-read in the search handler about half of the runs fail here.
    let stop = Arc::new(AtomicBool::new(false));
    let mut passes = Vec::new();
    for _ in 0..2 {
        let (s, stop) = (h.state.clone(), stop.clone());
        passes.push(tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                match run_once(&s).await {
                    Ok(_) => {}
                    Err(e) if e.code == ErrorCode::Unavailable => {}
                    Err(e) => panic!("projector pass failed: {e:?}"),
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }));
    }
    let h = Arc::new(h);
    let mut searchers = Vec::new();
    for w in 0..8 {
        let (h, c, stop) = (h.clone(), c.clone(), stop.clone());
        searchers.push(tokio::spawn(async move {
            let mut seen: Vec<(u64, Vec<String>)> = Vec::new();
            let mut i = 0;
            while !stop.load(Ordering::SeqCst) {
                let (s, v) = h
                    .post(
                        &coll_path(&c, "/search"),
                        TOK_READER,
                        &search(
                            TENANT_A,
                            &format!("race-{w}-{i}"),
                            SearchQuery::Vector(query.to_vec()),
                            5,
                        ),
                    )
                    .await;
                assert_eq!(s, 200, "search failed while generations retire: {v}");
                seen.push((
                    v["applied_revision"].as_u64().expect("applied"),
                    hit_ids(&v),
                ));
                i += 1;
            }
            seen
        }));
    }
    // revision -> number of records at that revision
    let mut counts = BTreeMap::new();
    let mut n = 24u32;
    for b in 0..40u32 {
        let rev = write(&h, &c, &format!("rw{b}"), batch(n, 2)).await;
        n += 2;
        counts.insert(rev, n);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let head = *counts.keys().last().expect("head");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while active(&h.state, &c)
        .await
        .is_none_or(|a| a.source_revision < head)
    {
        assert!(tokio::time::Instant::now() < deadline, "head not projected");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Let the searchers run against the final retire as well.
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.store(true, Ordering::SeqCst);
    for p in passes {
        p.await.expect("pass task");
    }
    let mut total = 0;
    for s in searchers {
        let seen = s.await.expect("searcher");
        total += seen.len();
        let mut last = 0;
        for (rev, hits) in seen {
            assert!(rev >= last, "applied revision went backwards");
            last = rev;
            // Every revision a search reports is a committed one, and the hits are the exact
            // top-5 of that revision's complete record set.
            let n = if rev < *counts.keys().next().expect("first") {
                24
            } else {
                *counts.get(&rev).expect("a committed revision")
            };
            assert_eq!(hits, brute_force(&query, n, 5), "at revision {rev}");
        }
    }
    assert!(total > 0);
    let h = Arc::into_inner(h).expect("searchers finished");
    drain_outbox(&h).await;
    let a = active(&h.state, &c).await.expect("active");
    assert_eq!(a.source_revision, head);
    assert_eq!(in_qdrant(&q, id).await, vec![a.generation]);
    delete_and_check(&h, &q, &c).await;
    h.finish().await;
}
