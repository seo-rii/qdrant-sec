//! The shared conformance suite against PostgreSQL, plus PostgreSQL-only checks.
//!
//! Needs `SEC_TEST_DATABASE_URL`; prints `skipped: <reason>` without it, and fails instead when
//! `SEC_REQUIRE_PG=1`.

use std::sync::Arc;

use sec_protocol::ErrorCode;
use sec_protocol::request::OperationStatus;
use sec_protocol::wire::{CollectionStatus, SessionKind};
use sec_state::conformance::fixtures::*;
use sec_state::conformance::pg_env::{PgBackend, admin_config};
use sec_state::{SessionStatus, StateStore, StoreConfig};

sec_state::sec_state_conformance_tests!(sec_state::conformance::pg_env::pg_factory);

/// Run `f` against a fresh temporary database; the database is dropped even if `f` panics.
async fn with_db<F, Fut>(f: F)
where
    F: FnOnce(Arc<PgBackend>) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(admin) = admin_config().await else {
        return;
    };
    let backend = Arc::new(PgBackend::create(admin).await.expect("create database"));
    let outcome = tokio::spawn(f(Arc::clone(&backend))).await;
    sec_state::conformance::Backend::cleanup(&*backend)
        .await
        .expect("drop database");
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

async fn count(b: &PgBackend, sql: &str) -> i64 {
    let c = b.client().await.expect("client");
    c.query_one(sql, &[]).await.expect("count").get(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrations_are_idempotent() {
    with_db(|b| async move {
        let s = b.open_pg(StoreConfig::default()).await.expect("open");
        assert_eq!(s.migrate().await.expect("migrate again"), 0);
        let s2 = b
            .open_pg(StoreConfig::default())
            .await
            .expect("second instance");
        assert_eq!(s2.migrate().await.expect("migrate"), 0);
        assert_eq!(
            count(&b, "SELECT count(*) FROM schema_migrations").await,
            sec_state::pg::MIGRATIONS.len() as i64
        );
        // Concurrent migrators serialize on the advisory lock.
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let b = Arc::clone(&b);
            tasks.push(tokio::spawn(async move {
                b.open_pg(StoreConfig::default()).await.map(|_| ())
            }));
        }
        for t in tasks {
            t.await.expect("task").expect("concurrent open");
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_between_stage_and_commit_leaves_head_untouched() {
    with_db(|b| async move {
        let s = b.open_pg(StoreConfig::default()).await.expect("open");
        let mut fx = PrivateFixture::loaded(&s).await;
        let now = T0 + MIN;
        let g = fx.open(&s, SessionKind::Search, now).await;
        let windows = fx.record(&s, &g, 0..WINDOWS, now).await;
        let pc = fx.plan_search(&g, "s1", &windows, None, 2);
        ok(
            s.prepare_commit(fx.prepare_input(&pc, now)).await,
            "prepare",
        );
        ok(
            s.stage_buckets(fx.stage_input(&pc, &idx("hnsw"), 0, now))
                .await,
            "stage hnsw",
        );
        ok(
            s.stage_buckets(fx.stage_input(&pc, &idx("result"), 1, now))
                .await,
            "stage result",
        );
        let head_before = ok(s.get_collection(&fx.tenant, &fx.collection).await, "get").head;

        // Crash: drop the process's pool and kill every server-side connection.
        drop(s);
        b.kill_connections().await.expect("terminate");

        let s = b.open_pg(StoreConfig::default()).await.expect("restart");
        let view = ok(s.get_collection(&fx.tenant, &fx.collection).await, "get");
        assert_eq!(view.head, head_before, "head untouched by staging");
        assert_eq!(view.status, CollectionStatus::Active);
        let op = ok(
            s.get_operation(&fx.tenant, &fx.collection, &rid("s1"))
                .await,
            "op",
        )
        .expect("prepared operation survives");
        assert_eq!(op.status, OperationStatus::Prepared);
        let sess = ok(
            s.get_session(&fx.tenant, &fx.collection, &g.session_id)
                .await,
            "session",
        );
        assert_eq!(sess.status, SessionStatus::Open);
        assert_eq!(sess.prepared_request_digest, Some(op.request_digest));
        expect_code(
            s.read_buckets(&fx.tenant, &fx.collection, &idx("hnsw"), 2, &[0])
                .await,
            ErrorCode::InvalidArgument,
            "staged buckets are not visible",
        );
        assert_eq!(count(&b, "SELECT count(*) FROM staged_buckets").await, 12);

        // The client retries the commit after the restart; staged buckets are used.
        let r = ok(
            s.commit_private(fx.commit_input(&pc, false, now + 1), &fx.signer)
                .await,
            "commit after restart",
        );
        assert_eq!(r.receipt.access_revision, 2);
        fx.apply(&pc);
        assert_eq!(
            ok(s.get_collection(&fx.tenant, &fx.collection).await, "get")
                .head
                .head,
            fx.head
        );
        assert_eq!(count(&b, "SELECT count(*) FROM staged_buckets").await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_mid_flight_after_expiry_requires_recovery() {
    with_db(|b| async move {
        let s = b.open_pg(StoreConfig::default()).await.expect("open");
        let fx = PrivateFixture::loaded(&s).await;
        let now = T0 + MIN;
        let g = fx.open(&s, SessionKind::Search, now).await;
        fx.record(&s, &g, 0..2, now).await;
        drop(s);
        b.kill_connections().await.expect("terminate");
        let s = b.open_pg(StoreConfig::default()).await.expect("restart");
        assert_eq!(ok(s.expire_sessions(now + 11 * MIN).await, "expire"), 1);
        let v = ok(s.get_collection(&fx.tenant, &fx.collection).await, "get");
        assert_eq!(v.status, CollectionStatus::RecoveryRequired);
        let rec = fx
            .open(
                &s,
                SessionKind::Recovery {
                    original_session_id: g.session_id,
                },
                now + 11 * MIN,
            )
            .await;
        assert_eq!(rec.recorded_windows.len(), 2);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn serialization_retries_create_no_duplicate_rows() {
    with_db(|b| async move {
        let s: Arc<dyn StateStore> =
            Arc::new(b.open_pg(StoreConfig::default()).await.expect("open"));
        let fx = ManagedFixture::create(&*s).await;
        let n = 24u64;
        let mut tasks = Vec::new();
        for i in 0..n {
            // Overlapping ids force read/write conflicts between the transactions.
            let op = fx.put(
                &format!("w{i}"),
                None,
                &[("shared", "en"), (format!("r{i}").as_str(), "en")],
                T0,
            );
            let s = Arc::clone(&s);
            tasks.push(tokio::spawn(async move {
                s.write_records(op, &TestSigner::service()).await
            }));
        }
        for t in tasks {
            ok(t.await.expect("task"), "write");
        }
        let dup = fx.put("dup", None, &[("dup", "en")], T0);
        let mut tasks = Vec::new();
        for _ in 0..12 {
            let s = Arc::clone(&s);
            let op = dup.clone();
            tasks.push(tokio::spawn(async move {
                s.write_records(op, &TestSigner::service()).await
            }));
        }
        let receipts: Vec<_> = {
            let mut v = Vec::new();
            for t in tasks {
                v.push(ok(t.await.expect("task"), "retry"));
            }
            v
        };
        assert!(receipts.windows(2).all(|w| w[0] == w[1]));
        let total = n + 1;
        let head = ok(s.get_collection(&fx.tenant, &fx.collection).await, "get")
            .head
            .head;
        assert_eq!(head.data_generation, total);
        assert_eq!(
            count(&b, "SELECT count(*) FROM operations").await,
            total as i64
        );
        assert_eq!(count(&b, "SELECT count(*) FROM outbox").await, total as i64);
        // n versions of "shared", one of each r{i}, one "dup".
        assert_eq!(
            count(&b, "SELECT count(*) FROM records").await,
            (2 * n + 1) as i64
        );
        assert_eq!(
            count(&b, "SELECT count(DISTINCT data_generation) FROM records").await,
            total as i64
        );
    })
    .await;
}
