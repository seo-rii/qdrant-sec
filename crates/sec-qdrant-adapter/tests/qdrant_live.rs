//! Live tests against a real Qdrant v1.20.x.
//!
//! Enabled by `SEC_TEST_QDRANT_URL` (and `SEC_TEST_QDRANT_API_KEY` if the server requires a
//! key). With `SEC_REQUIRE_QDRANT=1` a missing URL is a failure, otherwise the tests print
//! `skipped: ...` and return.
//!
//! Exact-search choice: every generation built here holds a few hundred points, far below
//! Qdrant's default `indexing_threshold` (10 000 KB of vectors), so segments are never
//! HNSW-indexed and Qdrant answers by a full (filtered) scan. Results are therefore exact and
//! are compared with a brute-force oracle computed in the test; no `params.exact` is sent and
//! the adapter's production query path is exercised unchanged.
//!
//! Every collection is created through the real naming function with a random collection UUID
//! (`secp_<uuid>_g<n>`) and removed at the end of the test, also when the test body panics.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use sec_protocol::ErrorCode;
use sec_protocol::ids::{CollectionId, FieldPath, IncarnationId, LogicalId, TenantId};
use sec_protocol::manifest::PublicField;
use sec_protocol::profile::{Distance, Profile, PublicFieldKind};
use sec_protocol::wire::{PublicFields, PublicFilter, PublicValue};
use sec_qdrant_adapter::{
    GenerationName, ProjectedRecord, ProjectionBuilder, ProjectionQuery, ProjectionTarget,
    QdrantClient, QdrantConfig, TESTED_QDRANT_COMMIT, TESTED_QDRANT_VERSION, projection_point_id,
};

fn live_config() -> Option<QdrantConfig> {
    let url = std::env::var("SEC_TEST_QDRANT_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let key = std::env::var("SEC_TEST_QDRANT_API_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let required = std::env::var("SEC_REQUIRE_QDRANT").is_ok_and(|v| v == "1");
    match url {
        Some(url) => Some(QdrantConfig::new(url, key)),
        None if required => panic!("SEC_REQUIRE_QDRANT=1 but SEC_TEST_QDRANT_URL is not set"),
        None => {
            println!("skipped: SEC_TEST_QDRANT_URL is not set");
            None
        }
    }
}

type Created = Arc<Mutex<Vec<GenerationName>>>;

/// Run `body`, then drop every generation it registered, then re-raise a panic if any.
async fn with_cleanup<F, Fut>(builder: ProjectionBuilder, body: F)
where
    F: FnOnce(ProjectionBuilder, Created) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let created: Created = Arc::new(Mutex::new(Vec::new()));
    let result = tokio::spawn(body(builder.clone(), created.clone())).await;
    let names = created.lock().unwrap().clone();
    for name in names {
        builder
            .drop_generation(&name)
            .await
            .expect("cleanup failed");
        assert!(!builder.generation_exists(&name).await.unwrap());
    }
    if let Err(e) = result {
        std::panic::resume_unwind(e.into_panic());
    }
}

fn p(s: &str) -> FieldPath {
    FieldPath::new(s).unwrap()
}

fn schema() -> Vec<PublicField> {
    vec![
        PublicField {
            path: p("doc.lang"),
            kind: PublicFieldKind::Keyword,
        },
        PublicField {
            path: p("doc.year"),
            kind: PublicFieldKind::Integer,
        },
        PublicField {
            path: p("price"),
            kind: PublicFieldKind::Float,
        },
        PublicField {
            path: p("flags.draft"),
            kind: PublicFieldKind::Bool,
        },
        PublicField {
            path: p("owner"),
            kind: PublicFieldKind::Keyword,
        },
    ]
}

fn target(distance: Distance, dimension: u32, generation: u64) -> ProjectionTarget {
    ProjectionTarget {
        tenant_id: TenantId::new("tenant-live").unwrap(),
        collection_id: CollectionId::new_random(),
        incarnation_id: IncarnationId::new_random(),
        profile: Profile::ManagedPayload,
        generation,
        source_revision: 42,
        dimension,
        distance,
        public_fields: schema(),
    }
}

fn random_records(rng: &mut StdRng, n: usize, dim: usize, owner: &str) -> Vec<ProjectedRecord> {
    (0..n)
        .map(|i| {
            let vector: Vec<f32> = (0..dim).map(|_| rng.random_range(-1.0f32..1.0)).collect();
            let mut public = PublicFields::new();
            if i % 7 != 0 {
                let lang = ["ko", "en", "ja"][rng.random_range(0..3)];
                public.insert(p("doc.lang"), PublicValue::Keyword(lang.into()));
            }
            public.insert(
                p("doc.year"),
                PublicValue::Integer(rng.random_range(2000..2026)),
            );
            if i % 5 != 0 {
                public.insert(
                    p("price"),
                    PublicValue::Float(f64::from(rng.random_range(0u32..10_000)) / 100.0),
                );
            }
            if i % 3 != 0 {
                public.insert(p("flags.draft"), PublicValue::Bool(rng.random_bool(0.3)));
            }
            public.insert(p("owner"), PublicValue::Keyword(owner.into()));
            ProjectedRecord {
                logical_id: LogicalId::new(format!("doc-{i}")).unwrap(),
                vector,
                public,
            }
        })
        .collect()
}

/// Reference semantics of a public filter (a missing field never matches a condition).
fn eval(f: &PublicFilter, public: &PublicFields) -> bool {
    match f {
        PublicFilter::And(items) => items.iter().all(|x| eval(x, public)),
        PublicFilter::Or(items) => items.iter().any(|x| eval(x, public)),
        PublicFilter::Not(inner) => !eval(inner, public),
        PublicFilter::Match { path, value } => public.get(path) == Some(value),
        PublicFilter::Range { path, gte, lte } => {
            let x = match public.get(path) {
                Some(PublicValue::Integer(i)) => *i as f64,
                Some(PublicValue::Float(f)) => *f,
                _ => return false,
            };
            gte.is_none_or(|g| x >= g) && lte.is_none_or(|l| x <= l)
        }
    }
}

fn score(distance: Distance, q: &[f32], v: &[f32]) -> f32 {
    let dot = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>();
    match distance {
        Distance::Dot => dot(q, v),
        Distance::Cosine => {
            let nq = dot(q, q).sqrt();
            let nv = dot(v, v).sqrt();
            dot(q, v) / (nq * nv)
        }
    }
}

/// Compare Qdrant's top-k with a brute-force oracle. Robust to ties: the score sequence must
/// match, and each returned id must have the oracle score it was returned with.
fn check_against_oracle(
    distance: Distance,
    records: &[ProjectedRecord],
    q: &ProjectionQuery,
    hits: &[sec_qdrant_adapter::ProjectedHit],
) {
    let mut oracle: Vec<(f32, &ProjectedRecord)> = records
        .iter()
        .filter(|r| q.filter.as_ref().is_none_or(|f| eval(f, &r.public)))
        .map(|r| (score(distance, &q.vector, &r.vector), r))
        .collect();
    oracle.sort_by(|a, b| b.0.total_cmp(&a.0));
    oracle.truncate(q.limit as usize);
    assert_eq!(
        hits.len(),
        oracle.len(),
        "result size differs from the oracle"
    );
    let by_id: BTreeMap<&str, (f32, &ProjectedRecord)> = records
        .iter()
        .map(|r| {
            (
                r.logical_id.as_str(),
                (score(distance, &q.vector, &r.vector), r),
            )
        })
        .collect();
    for (h, (os, _)) in hits.iter().zip(&oracle) {
        assert!(
            (h.score - os).abs() < 1e-4,
            "score {} vs oracle {}",
            h.score,
            os
        );
        let (s, rec) = by_id[h.logical_id.as_str()];
        assert!(
            (h.score - s).abs() < 1e-4,
            "id {} has oracle score {s}",
            h.logical_id
        );
        if let Some(f) = &q.filter {
            assert!(
                eval(f, &rec.public),
                "hit {} violates the filter",
                h.logical_id
            );
        }
        if q.with_public {
            assert_eq!(h.public.as_ref(), Some(&rec.public));
        } else {
            assert!(h.public.is_none());
        }
    }
}

fn filters() -> Vec<Option<PublicFilter>> {
    let m = |path: &str, value: PublicValue| PublicFilter::Match {
        path: p(path),
        value,
    };
    vec![
        None,
        Some(m("doc.lang", PublicValue::Keyword("ko".into()))),
        Some(PublicFilter::And(vec![
            m("doc.lang", PublicValue::Keyword("en".into())),
            PublicFilter::Range {
                path: p("doc.year"),
                gte: Some(2010.0),
                lte: Some(2020.0),
            },
        ])),
        Some(PublicFilter::Or(vec![
            m("flags.draft", PublicValue::Bool(true)),
            PublicFilter::Range {
                path: p("price"),
                gte: None,
                lte: Some(10.0),
            },
        ])),
        Some(PublicFilter::Not(Box::new(m(
            "flags.draft",
            PublicValue::Bool(true),
        )))),
        Some(PublicFilter::And(vec![
            PublicFilter::Not(Box::new(m("doc.lang", PublicValue::Keyword("ja".into())))),
            m("doc.year", PublicValue::Integer(2003)),
        ])),
        // Matches nothing.
        Some(m("doc.lang", PublicValue::Keyword("xx".into()))),
    ]
}

#[tokio::test]
async fn version_check_reports_tested_release() {
    let Some(cfg) = live_config() else { return };
    let client = QdrantClient::new(cfg.clone()).unwrap();
    assert!(client.verified_version().is_none());
    let v = client.server_version().await.unwrap();
    assert_eq!(v.version, TESTED_QDRANT_VERSION);
    assert_eq!(v.commit.as_deref(), Some(TESTED_QDRANT_COMMIT));
    assert!(v.is_supported());
    let verified = QdrantClient::connect(cfg).await.unwrap();
    assert_eq!(verified.verified_version().unwrap().version, "1.20.2");
    println!("qdrant {} ({})", v.version, v.commit.unwrap_or_default());
}

#[tokio::test]
async fn transport_and_auth_errors_are_generic() {
    let Some(cfg) = live_config() else { return };
    let mut bad = cfg.clone();
    bad.api_key = Some(zeroize::Zeroizing::new("wrong-key".to_string()));
    let client = QdrantClient::new(bad).unwrap();
    // `GET /` is open in Qdrant; data routes need the key.
    let err = client.collection_exists("anything").await.unwrap_err();
    if cfg.api_key.is_some() {
        assert_eq!(err.code, ErrorCode::Internal);
        assert_eq!(err.message, "qdrant request failed");
        assert!(!err.message.contains("wrong-key"));
    }
    let dead = QdrantClient::new(QdrantConfig::new("http://127.0.0.1:9", None)).unwrap();
    let err = dead.collection_exists("anything").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert!(!err.message.contains("127.0.0.1"));
}

async fn build_and_query(distance: Distance, seed: u64) {
    let Some(mut cfg) = live_config() else { return };
    // A batch size that does not divide the record count exercises partial batches.
    cfg.upsert_batch_size = 37;
    let builder = ProjectionBuilder::new(QdrantClient::connect(cfg).await.unwrap());
    with_cleanup(builder, move |b, created| async move {
        let mut rng = StdRng::seed_from_u64(seed);
        let dim = 16;
        let records = random_records(&mut rng, 300, dim, "a");
        let t = target(distance, dim as u32, 3);
        created.lock().unwrap().push(t.generation_name());

        let report = b.build_generation(&t, records.clone()).await.unwrap();
        assert_eq!(report.name, t.generation_name());
        assert_eq!(report.point_count, 300);
        assert_eq!(report.source_revision, 42);
        assert_eq!(
            b.client()
                .count_points(t.generation_name().as_str())
                .await
                .unwrap(),
            300
        );

        for filter in filters() {
            for with_public in [false, true] {
                for limit in [1u32, 10, 50] {
                    let query: Vec<f32> =
                        (0..dim).map(|_| rng.random_range(-1.0f32..1.0)).collect();
                    let q = ProjectionQuery {
                        vector: query,
                        filter: filter.clone(),
                        limit,
                        with_public,
                    };
                    let hits = b.search_generation(&t, &q).await.unwrap();
                    check_against_oracle(distance, &records, &q, &hits);
                }
            }
        }

        // Retrieval by logical id, in request order, unknown ids omitted, duplicates once.
        let ids: Vec<LogicalId> = ["doc-5", "doc-0", "missing", "doc-5", "doc-299"]
            .iter()
            .map(|s| LogicalId::new(*s).unwrap())
            .collect();
        let got = b.retrieve_generation(&t, &ids, true).await.unwrap();
        let got_ids: Vec<&str> = got.iter().map(|g| g.logical_id.as_str()).collect();
        assert_eq!(got_ids, ["doc-5", "doc-0", "doc-299"]);
        for g in &got {
            let rec = records
                .iter()
                .find(|r| r.logical_id == g.logical_id)
                .unwrap();
            assert_eq!(g.public.as_ref(), Some(&rec.public));
        }
        let got = b.retrieve_generation(&t, &ids[..1], false).await.unwrap();
        assert!(got[0].public.is_none());

        // Float equality is refused before reaching Qdrant.
        let q = ProjectionQuery {
            vector: vec![0.5; dim],
            filter: Some(PublicFilter::Match {
                path: p("price"),
                value: PublicValue::Float(1.0),
            }),
            limit: 3,
            with_public: false,
        };
        assert_eq!(
            b.search_generation(&t, &q).await.unwrap_err().code,
            ErrorCode::UnsupportedCapability
        );
        // Filters on non-public paths and wrong dimensions are refused.
        let q = ProjectionQuery {
            vector: vec![0.5; dim],
            filter: Some(PublicFilter::Match {
                path: p("secret.body"),
                value: PublicValue::Keyword("x".into()),
            }),
            limit: 3,
            with_public: false,
        };
        assert_eq!(
            b.search_generation(&t, &q).await.unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        let q = ProjectionQuery {
            vector: vec![0.5; dim + 1],
            filter: None,
            limit: 3,
            with_public: false,
        };
        assert_eq!(
            b.search_generation(&t, &q).await.unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    })
    .await;
}

#[tokio::test]
async fn cosine_generation_matches_bruteforce_oracle() {
    build_and_query(Distance::Cosine, 7).await;
}

#[tokio::test]
async fn dot_generation_matches_bruteforce_oracle() {
    build_and_query(Distance::Dot, 11).await;
}

#[tokio::test]
async fn rebuild_is_idempotent_and_replaces_unfinished_generation() {
    let Some(cfg) = live_config() else { return };
    let builder = ProjectionBuilder::new(QdrantClient::connect(cfg).await.unwrap());
    with_cleanup(builder, |b, created| async move {
        let mut rng = StdRng::seed_from_u64(3);
        let records = random_records(&mut rng, 200, 8, "a");
        let t = target(Distance::Cosine, 8, 1);
        created.lock().unwrap().push(t.generation_name());

        let r1 = b.build_generation(&t, records.clone()).await.unwrap();
        let q = ProjectionQuery {
            vector: records[17].vector.clone(),
            filter: None,
            limit: 5,
            with_public: true,
        };
        let h1 = b.search_generation(&t, &q).await.unwrap();
        assert_eq!(h1[0].logical_id.as_str(), "doc-17");

        // Same generation, same source: identical outcome.
        let r2 = b.build_generation(&t, records.clone()).await.unwrap();
        assert_eq!(r1, r2);
        assert_eq!(b.search_generation(&t, &q).await.unwrap(), h1);

        // A leftover with different content (e.g. a crashed attempt) is replaced, not merged.
        let r3 = b
            .build_generation(&t, records[..50].to_vec())
            .await
            .unwrap();
        assert_eq!(r3.point_count, 50);
        assert_eq!(
            b.client()
                .count_points(t.generation_name().as_str())
                .await
                .unwrap(),
            50
        );

        // Duplicate logical ids are refused and the partial generation is removed.
        let mut dup = records[..10].to_vec();
        dup.push(records[3].clone());
        let err = b.build_generation(&t, dup).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(!b.generation_exists(&t.generation_name()).await.unwrap());

        // Wrong dimension in the source is refused the same way.
        let mut bad = records[..10].to_vec();
        bad[4].vector.push(1.0);
        assert_eq!(
            b.build_generation(&t, bad).await.unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert!(!b.generation_exists(&t.generation_name()).await.unwrap());

        // An empty source revision is a valid (empty) generation.
        let r4 = b.build_generation(&t, Vec::new()).await.unwrap();
        assert_eq!(r4.point_count, 0);
    })
    .await;
}

#[tokio::test]
async fn ids_hidden_projection_is_refused() {
    let Some(cfg) = live_config() else { return };
    let builder = ProjectionBuilder::new(QdrantClient::connect(cfg).await.unwrap());
    with_cleanup(builder, |b, created| async move {
        let mut rng = StdRng::seed_from_u64(5);
        let records = random_records(&mut rng, 20, 4, "a");
        for profile in [
            Profile::PrivateAnnIdsHidden,
            Profile::PrivateAnnIdsVisible,
            Profile::TrustedCkks,
            Profile::ClientCkksStorage,
        ] {
            let mut t = target(Distance::Dot, 4, 1);
            t.profile = profile;
            created.lock().unwrap().push(t.generation_name());
            let err = b.build_generation(&t, records.clone()).await.unwrap_err();
            assert_eq!(err.code, ErrorCode::PolicyMismatch, "{profile}");
            assert!(
                !b.generation_exists(&t.generation_name()).await.unwrap(),
                "{profile}"
            );
            let q = ProjectionQuery {
                vector: vec![1.0; 4],
                filter: None,
                limit: 1,
                with_public: false,
            };
            assert_eq!(
                b.search_generation(&t, &q).await.unwrap_err().code,
                ErrorCode::PolicyMismatch
            );
        }
    })
    .await;
}

#[tokio::test]
async fn drop_generation_removes_collection() {
    let Some(cfg) = live_config() else { return };
    let builder = ProjectionBuilder::new(QdrantClient::connect(cfg).await.unwrap());
    with_cleanup(builder, |b, created| async move {
        let mut rng = StdRng::seed_from_u64(9);
        let records = random_records(&mut rng, 30, 4, "a");
        let t = target(Distance::Dot, 4, 8);
        let name = t.generation_name();
        created.lock().unwrap().push(name.clone());
        b.build_generation(&t, records).await.unwrap();
        assert!(b.generation_exists(&name).await.unwrap());
        assert!(b.drop_generation(&name).await.unwrap());
        assert!(!b.generation_exists(&name).await.unwrap());
        assert!(!b.drop_generation(&name).await.unwrap());
        let q = ProjectionQuery {
            vector: vec![1.0; 4],
            filter: None,
            limit: 1,
            with_public: false,
        };
        let err = b.search_generation(&t, &q).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
    })
    .await;
}

#[tokio::test]
async fn tenants_and_collections_are_isolated() {
    let Some(cfg) = live_config() else { return };
    let builder = ProjectionBuilder::new(QdrantClient::connect(cfg).await.unwrap());
    with_cleanup(builder, |b, created| async move {
        let mut rng = StdRng::seed_from_u64(13);
        let dim = 8;
        // Same logical ids in both collections, different owners and vectors.
        let rec_a = random_records(&mut rng, 120, dim, "a");
        let rec_b = random_records(&mut rng, 120, dim, "b");
        let mut ta = target(Distance::Cosine, dim as u32, 1);
        ta.tenant_id = TenantId::new("tenant-a").unwrap();
        let mut tb = target(Distance::Cosine, dim as u32, 1);
        tb.tenant_id = TenantId::new("tenant-b").unwrap();
        // Even with tenant A's collection id (and incarnation), tenant B's generation is a
        // different Qdrant collection with different point ids: building it never replaces A's.
        tb.collection_id = ta.collection_id;
        tb.incarnation_id = ta.incarnation_id;
        created.lock().unwrap().push(ta.generation_name());
        created.lock().unwrap().push(tb.generation_name());
        assert_ne!(ta.generation_name(), tb.generation_name());
        let lid = LogicalId::new("doc-1").unwrap();
        assert_ne!(
            projection_point_id(&ta.tenant_id, &ta.collection_id, &ta.incarnation_id, &lid),
            projection_point_id(&tb.tenant_id, &tb.collection_id, &tb.incarnation_id, &lid)
        );

        b.build_generation(&ta, rec_a.clone()).await.unwrap();
        b.build_generation(&tb, rec_b.clone()).await.unwrap();

        for (t, own, recs) in [(&ta, "a", &rec_a), (&tb, "b", &rec_b)] {
            for i in 0..20 {
                let q = ProjectionQuery {
                    // Query with the *other* collection's vectors too.
                    vector: if i % 2 == 0 {
                        rec_a[i].vector.clone()
                    } else {
                        rec_b[i].vector.clone()
                    },
                    filter: None,
                    limit: 120,
                    with_public: true,
                };
                let hits = b.search_generation(t, &q).await.unwrap();
                assert_eq!(hits.len(), 120);
                for h in &hits {
                    let owner = &h.public.as_ref().unwrap()[&p("owner")];
                    assert_eq!(owner, &PublicValue::Keyword(own.into()));
                }
                let q10 = ProjectionQuery {
                    limit: 10,
                    ..q.clone()
                };
                check_against_oracle(Distance::Cosine, recs, &q10, &hits[..10]);
            }
            // Filtering on the other owner finds nothing.
            let other = if own == "a" { "b" } else { "a" };
            let q = ProjectionQuery {
                vector: vec![0.3; dim],
                filter: Some(PublicFilter::Match {
                    path: p("owner"),
                    value: PublicValue::Keyword(other.into()),
                }),
                limit: 10,
                with_public: false,
            };
            assert!(b.search_generation(t, &q).await.unwrap().is_empty());
            // Retrieval returns this collection's own record for a shared logical id.
            let got = b
                .retrieve_generation(t, std::slice::from_ref(&lid), true)
                .await
                .unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(
                got[0].public.as_ref().unwrap()[&p("owner")],
                PublicValue::Keyword(own.into())
            );
        }

        // A target that names collection A's generation but another incarnation cannot read
        // A's points: point ids do not verify.
        let mut forged = ta.clone();
        forged.incarnation_id = IncarnationId::new_random();
        let q = ProjectionQuery {
            vector: rec_a[0].vector.clone(),
            filter: None,
            limit: 3,
            with_public: false,
        };
        assert_eq!(
            b.search_generation(&forged, &q).await.unwrap_err().code,
            ErrorCode::IntegrityViolation
        );
        assert!(
            b.retrieve_generation(&forged, &[lid], true)
                .await
                .unwrap()
                .is_empty()
        );
        // A target pinned to another source revision sees nothing of this generation.
        let mut stale = ta.clone();
        stale.source_revision = 41;
        assert!(b.search_generation(&stale, &q).await.unwrap().is_empty());
    })
    .await;
}
