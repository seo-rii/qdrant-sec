//! PostgreSQL-only checks of lock order, lock waits, paged version GC, the expiry clock bound
//! and schema version handling.
//!
//! Needs `SEC_TEST_DATABASE_URL` (a superuser: the lock-order test lowers `deadlock_timeout`);
//! prints `skipped` without it and fails instead when `SEC_REQUIRE_PG=1`.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sec_protocol::ErrorCode;
use sec_protocol::wire::{CollectionStatus, SessionKind};
use sec_state::conformance::fixtures::*;
use sec_state::conformance::pg_env::{PgBackend, admin_config};
use sec_state::pg::{PgConnectOptions, PgStore};
use sec_state::{AcquireLeaseInput, LeasePurpose, MemStore, StateStore, StoreConfig};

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

/// Wait until another backend of this database waits on a row lock.
async fn wait_for_lock_waiter(b: &PgBackend) {
    let c = b.client().await.expect("client");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let n: i64 = c
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()",
                &[],
            )
            .await
            .expect("activity")
            .get(0);
        if n > 0 {
            return;
        }
        assert!(Instant::now() < deadline, "no backend waits on the lock");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn real_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

/// Expiry takes the collection row before the head row, like every writer. It used to lock
/// the head row first: a writer holding the collection row and waiting for the head row then
/// deadlocked against it (40P01, one side aborted).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_and_writers_share_one_lock_order() {
    with_db(|b| async move {
        let s = Arc::new(b.open_pg(StoreConfig::default()).await.expect("open"));
        let fx = ManagedFixture::create(&*s).await;
        // The external session plays a writer: collection row first.
        let mut ext = b.client().await.expect("client");
        let tx = ext.transaction().await.expect("begin");
        tx.batch_execute("SET LOCAL deadlock_timeout = '10ms'")
            .await
            .expect("deadlock_timeout");
        tx.execute(
            "SELECT 1 FROM collections WHERE tenant_id = $1 AND collection_id = $2 FOR UPDATE",
            &[&fx.tenant.as_str(), &fx.collection.0],
        )
        .await
        .expect("lock collection row");
        // Expiry runs before every status change.
        let task = {
            let s = Arc::clone(&s);
            let (t, c) = (fx.tenant.clone(), fx.collection);
            tokio::spawn(async move {
                s.set_collection_status(&t, &c, CollectionStatus::Frozen, T0)
                    .await
            })
        };
        wait_for_lock_waiter(&b).await;
        // Second lock of the writer's order: must not deadlock with the waiting expiry.
        tx.execute(
            "SELECT 1 FROM collection_heads WHERE tenant_id = $1 AND collection_id = $2 \
             FOR UPDATE",
            &[&fx.tenant.as_str(), &fx.collection.0],
        )
        .await
        .expect("head row after the collection row (no deadlock)");
        tx.commit().await.expect("commit");
        let v = ok(task.await.expect("task"), "status change after the writer");
        assert_eq!(v.status, CollectionStatus::Frozen);
    })
    .await;
}

/// A request blocked on another transaction's row lock gives up after the session's
/// `lock_timeout` with a retryable UNAVAILABLE and returns its connection: other collections
/// keep being served from the same (single-connection) pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_waits_are_bounded_and_free_the_pool() {
    with_db(|b| async move {
        let s0 = b.open_pg(StoreConfig::default()).await.expect("open");
        let fx = ManagedFixture::create(&s0).await;
        let other = ManagedFixture::create(&s0).await;
        let mut cfg = b.config();
        cfg.options("-c lock_timeout=200");
        let s = PgStore::connect_with_options(cfg, StoreConfig::default(), {
            let mut o = PgConnectOptions::new(1);
            o.wait_timeout = Duration::from_secs(5);
            o
        })
        .await
        .expect("open with lock_timeout");
        let mut ext = b.client().await.expect("client");
        let tx = ext.transaction().await.expect("begin");
        tx.execute(
            "SELECT 1 FROM collections WHERE tenant_id = $1 AND collection_id = $2 FOR UPDATE",
            &[&fx.tenant.as_str(), &fx.collection.0],
        )
        .await
        .expect("lock");
        let started = Instant::now();
        let e = s
            .write_records(fx.put("blocked", None, &[("a", "en")], T0), &fx.signer)
            .await
            .expect_err("blocked write");
        assert_eq!(e.code, ErrorCode::Unavailable, "{e:?}");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "lock_timeout applied"
        );
        ok(
            s.write_records(other.put("free", None, &[("a", "en")], T0), &other.signer)
                .await,
            "another collection on the same pool",
        );
        tx.rollback().await.expect("rollback");
        ok(
            s.write_records(fx.put("after", None, &[("a", "en")], T0), &fx.signer)
                .await,
            "after the lock is gone",
        );
    })
    .await;
}

/// Version GC deletes in pages of `version_gc_page` new versions per transaction (not one
/// statement over the whole collection under the collection lock), and a pass with no new
/// versions reads nothing. Results equal the in-memory store's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn version_gc_is_paged() {
    with_db(|b| async move {
        let cfg = StoreConfig {
            version_gc_page: 3,
            ..StoreConfig::default()
        };
        let pg: Arc<dyn StateStore> = Arc::new(b.open_pg(cfg.clone()).await.expect("open"));
        let mem: Arc<dyn StateStore> = Arc::new(MemStore::new(cfg));
        let mut reports = Vec::new();
        for s in [&mem, &pg] {
            let fx = ManagedFixture::create(&**s).await;
            for round in 0..2 {
                for k in 0..10 {
                    let key = format!("k{k}");
                    ok(
                        s.write_records(
                            fx.put(&format!("w{round}-{k}"), None, &[(&key, "v")], T0),
                            &fx.signer,
                        )
                        .await,
                        "write",
                    );
                }
            }
            ok(
                s.write_records(fx.delete("del", None, &["k0"], T0), &fx.signer)
                    .await,
                "tombstone",
            );
            let first = ok(
                s.gc_record_versions(&fx.tenant, &fx.collection, T0 + 1)
                    .await,
                "gc",
            );
            let idle = ok(
                s.gc_record_versions(&fx.tenant, &fx.collection, T0 + 2)
                    .await,
                "idle gc",
            );
            ok(
                s.write_records(fx.put("w3", None, &[("k1", "v")], T0), &fx.signer)
                    .await,
                "write",
            );
            let third = ok(
                s.gc_record_versions(&fx.tenant, &fx.collection, T0 + 3)
                    .await,
                "gc",
            );
            reports.push((first, idle, third));
        }
        let (mem_r, pg_r) = (reports[0], reports[1]);
        // 10 superseded first versions, k0's second version and its tombstone.
        assert_eq!((pg_r.0.deleted, pg_r.0.floor), (12, 21));
        assert_eq!((pg_r.1.deleted, pg_r.2.deleted), (0, 1));
        for (m, p) in [(mem_r.0, pg_r.0), (mem_r.1, pg_r.1), (mem_r.2, pg_r.2)] {
            assert_eq!((m.deleted, m.floor), (p.deleted, p.floor));
        }
        // 21 new versions in pages of 3; nothing new on the idle pass; one page after it.
        assert!(pg_r.0.batches >= 7, "{:?}", pg_r.0);
        assert_eq!(pg_r.1.batches, 0, "{:?}", pg_r.1);
        assert_eq!(pg_r.2.batches, 1, "{:?}", pg_r.2);
    })
    .await;
}

/// With `max_clock_ahead_ms`, a caller clock far ahead of the database clock cannot expire a
/// live session or drop a leased projection generation (it used to: every instance trusted
/// its own wall clock).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_clock_is_bounded_by_the_database_clock() {
    with_db(|b| async move {
        let bounded = StoreConfig {
            max_clock_ahead_ms: Some(MIN),
            ..StoreConfig::default()
        };
        let s = b.open_pg(bounded).await.expect("open");
        let unbounded = b.open_pg(StoreConfig::default()).await.expect("open");
        let now = real_now();
        let day = 24 * 60 * MIN;

        let fx = PrivateFixture::loaded(&s).await;
        let g = fx.open(&s, SessionKind::Search, now).await;
        fx.record(&s, &g, 0..1, now).await;
        assert_eq!(ok(s.expire_sessions(now + day).await, "expire"), 0);
        assert_eq!(
            ok(s.get_collection(&fx.tenant, &fx.collection).await, "get").status,
            CollectionStatus::Active
        );

        let m = ManagedFixture::create(&s).await;
        let (t, c) = (&m.tenant, &m.collection);
        for gen_ in 1..=2u64 {
            ok(s.register_projection_generation(t, c, 0, now).await, "gen");
            ok(s.mark_projection_ready(t, c, gen_, 1).await, "ready");
            ok(
                s.activate_projection_generation(t, c, gen_, (gen_ > 1).then_some(1), now)
                    .await,
                "activate",
            );
        }
        ok(
            s.acquire_read_lease(AcquireLeaseInput {
                tenant_id: t.clone(),
                collection_id: *c,
                purpose: LeasePurpose::Projection { generation: 1 },
                data_generation: None,
                ttl_ms: 10 * MIN,
                now_ms: now,
            })
            .await,
            "lease",
        );
        assert!(
            ok(
                s.droppable_projection_generations(t, c, now + day).await,
                "bounded"
            )
            .is_empty()
        );
        expect_code(
            s.begin_drop_projection(t, c, 1, now + day).await,
            ErrorCode::Unavailable,
            "claim a leased generation with a far clock",
        );
        // Without the bound the far clock wins (the old behaviour).
        assert_eq!(
            ok(
                unbounded
                    .droppable_projection_generations(t, c, now + day)
                    .await,
                "unbounded"
            )
            .len(),
            1
        );
        assert_eq!(ok(unbounded.expire_sessions(now + day).await, "expire"), 1);
    })
    .await;
}

/// A database migrated by a newer release is refused (no downgrade), and a changed shipped
/// migration is named in the error instead of an opaque code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrate_refuses_newer_schema_and_names_changed_migrations() {
    with_db(|b| async move {
        let s = b.open_pg(StoreConfig::default()).await.expect("open");
        let c = b.client().await.expect("client");
        c.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, 'future', '\\x00')",
            &[&(sec_state::pg::latest_version() + 1)],
        )
        .await
        .expect("insert future version");
        let e = s.migrate().await.expect_err("newer schema");
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(e.message.contains("newer than this binary"), "{}", e.message);
        assert!(b.open_pg(StoreConfig::default()).await.is_err(), "connect refuses too");
        c.execute(
            "DELETE FROM schema_migrations WHERE version > $1",
            &[&sec_state::pg::latest_version()],
        )
        .await
        .expect("delete");
        c.execute(
            "UPDATE schema_migrations SET checksum = '\\x00' WHERE version = 1",
            &[],
        )
        .await
        .expect("corrupt checksum");
        let e = s.migrate().await.expect_err("changed migration");
        assert!(
            e.message.contains("0001") && e.message.contains("checksum mismatch"),
            "{}",
            e.message
        );
    })
    .await;
}

/// Migration 0006 on a database with history: the operation counters start at the rows that
/// exist, exports and abandons made before it stay readable, and the quota counts them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_0006_counts_existing_operations() {
    with_db(|b| async move {
        let s = b.open_pg(StoreConfig::default()).await.expect("open");
        let fx = ManagedFixture::create(&s).await;
        for i in 0..3u64 {
            let op = fx.put(&format!("w{i}"), None, &[("a", "x")], T0 + i);
            ok(s.write_records(op, &fx.signer).await, "write");
        }
        // Back to the schema of version 5, with the rows in place.
        let c = b.client().await.expect("client");
        c.batch_execute(
            "DROP TRIGGER operations_inserted ON operations;
             DROP TRIGGER operations_deleted ON operations;
             DROP FUNCTION operations_count_inserted();
             DROP FUNCTION operations_count_deleted();
             ALTER TABLE collection_heads DROP COLUMN retained_operations;
             DROP TABLE ckks_query_usage;
             DROP TABLE single_use_keys;
             ALTER TABLE owner_requests DROP COLUMN revealed_windows;
             DROP INDEX exports_request_id;
             ALTER TABLE exports DROP CONSTRAINT exports_request_key;
             ALTER TABLE exports DROP COLUMN request_id, DROP COLUMN request_digest,
                 DROP COLUMN manifest_digest;
             DELETE FROM schema_migrations WHERE version = 6;",
        )
        .await
        .expect("undo 0006");
        drop(s);

        let mut cfg = StoreConfig::default();
        cfg.quotas.max_retained_operations = Some(5);
        let s = b.open_pg(cfg).await.expect("upgrade");
        let counted = || async {
            c.query_one(
                "SELECT h.retained_operations, (SELECT count(*) FROM operations) \
                 FROM collection_heads h",
                &[],
            )
            .await
            .map(|r| (r.get::<_, i64>(0), r.get::<_, i64>(1)))
            .expect("counter")
        };
        let (counter, rows) = counted().await;
        assert_eq!(counter, rows, "backfill");
        assert!(rows >= 3);
        // The old rows count against the quota: only what is left of it can be written.
        let mut accepted = 0;
        for i in 0..5u64 {
            let op = fx.put(&format!("n{i}"), None, &[("a", "y")], T0 + 10 + i);
            match s.write_records(op, &fx.signer).await {
                Ok(_) => accepted += 1,
                Err(e) => assert_eq!(e.code, ErrorCode::BudgetExceeded),
            }
        }
        assert_eq!(rows + accepted, 5);
        let (counter, rows) = counted().await;
        assert_eq!((counter, rows), (5, 5));
    })
    .await;
}

/// A session opened before migration 0005 has no `grant_expires_at_ms` (its grant carried the
/// lease end of that time). Lease renewal pins that value before it moves the lease, so an
/// idempotent re-open re-signs the same grant and the recorded grant digest is accepted again.
/// Without the pin the grant followed the renewed lease end and the re-open's digest was a
/// `REPLAY_CONFLICT`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_pins_the_grant_of_a_pre_0005_session() {
    with_db(|b| async move {
        let s = b.open_pg(StoreConfig::default()).await.expect("open");
        let fx = PrivateFixture::loaded(&s).await;
        let (t, c) = (fx.tenant.clone(), fx.collection);
        let now = T0 + MIN;
        let mut input = fx.open_input(SessionKind::Search, now);
        input.request_id = Some(rid("pre-0005-open"));
        let g1 = ok(s.open_session(input.clone()).await, "open");
        // What a session row opened by a pre-0005 release looks like after the migration.
        b.client()
            .await
            .expect("client")
            .execute(
                "UPDATE sessions SET grant_expires_at_ms = NULL WHERE session_id = $1",
                &[&g1.session_id.0],
            )
            .await
            .expect("null grant expiry");
        ok(
            s.set_session_grant_digest(&t, &c, &g1.session_id, dg("grant-1"))
                .await,
            "record grant digest",
        );
        ok(
            s.record_read_window(fx.window_input(g1.session_id, g1.fence, 0, now + MIN))
                .await,
            "window 0 renews the lease",
        );
        ok(
            s.renew_session(&t, &c, &g1.session_id, g1.fence, 10 * MIN, now + 2 * MIN)
                .await,
            "explicit renewal",
        );
        let rec = ok(s.get_session(&t, &c, &g1.session_id).await, "get session");
        assert!(rec.expires_at_ms > g1.expires_at_unix_ms, "the lease moved");
        assert_eq!(rec.grant_expires_at_ms, g1.expires_at_unix_ms);
        let mut again = input.clone();
        again.now_ms = now + 3 * MIN;
        let g2 = ok(s.open_session(again).await, "re-open after renewal");
        assert_eq!(g1, g2, "the re-open gets the identical grant");
        ok(
            s.set_session_grant_digest(&t, &c, &g1.session_id, dg("grant-1"))
                .await,
            "the recorded grant digest is accepted again",
        );
    })
    .await;
}

/// Without a TLS connector, a configuration that requires TLS is refused instead of connecting
/// in plaintext (the store used to force `sslmode=disable`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sslmode_require_is_never_downgraded() {
    with_db(|b| async move {
        let mut cfg = b.config();
        cfg.ssl_mode(tokio_postgres::config::SslMode::Require);
        let e =
            PgStore::connect_with_options(cfg, StoreConfig::default(), PgConnectOptions::new(1))
                .await
                .expect_err("plaintext connection with sslmode=require");
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{e:?}");
    })
    .await;
}
