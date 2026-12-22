//! The retention and version-GC rules exist twice: as Rust (`logic`, used by `MemStore`) and
//! as SQL (`PgStore`). This drives both stores through the same seeded random history of
//! writes, leases, projections, exports and private sessions (committed, aborted, expired with
//! and without reads, abandoned) and requires every outcome and every GC report to match.
//!
//! Needs `SEC_TEST_DATABASE_URL` (skipped without it; fails with `SEC_REQUIRE_PG=1`).

use std::sync::Arc;

use sec_protocol::ids::ExportId;
use sec_protocol::wire::{CollectionStatus, SessionKind};
use sec_protocol::{ErrorCode, SecError};
use sec_state::conformance::fixtures::*;
use sec_state::conformance::pg_env::{PgBackend, admin_config};
use sec_state::{
    AbandonInput, AcquireLeaseInput, CreateExportInput, ExportStatus, LeasePurpose, MemStore,
    OwnerRequest, Retention, StateStore, StoreConfig,
};
use uuid::Uuid;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One store with its own fixtures; both worlds receive the same abstract actions.
struct World {
    s: Arc<dyn StateStore>,
    managed: ManagedFixture,
    private: PrivateFixture,
    leases: Vec<Uuid>,
}

impl World {
    async fn new(s: Arc<dyn StateStore>) -> World {
        let managed = ManagedFixture::create(&*s).await;
        let private = PrivateFixture::loaded(&*s).await;
        World {
            s,
            managed,
            private,
            leases: Vec::new(),
        }
    }

    async fn private_status(&self) -> CollectionStatus {
        ok(
            self.s
                .get_collection(&self.private.tenant, &self.private.collection)
                .await,
            "private status",
        )
        .status
    }

    /// Apply one action; returns its outcome reduced to what must match across stores.
    async fn step(&mut self, action: u64, arg: u64, step: u64, now: u64) -> String {
        let s = Arc::clone(&self.s);
        let (mt, mc) = (self.managed.tenant.clone(), self.managed.collection);
        let code = |r: Result<(), SecError>| match r {
            Ok(()) => "ok".to_owned(),
            Err(e) => format!("{:?}", e.code),
        };
        match action {
            0 => {
                let key = format!("k{}", arg % 4);
                let op = self
                    .managed
                    .put(&format!("w{step}"), None, &[(&key, "v")], now);
                code(s.write_records(op, &self.managed.signer).await.map(|_| ()))
            }
            1 => {
                let key = format!("k{}", arg % 4);
                let op = self.managed.delete(&format!("d{step}"), None, &[&key], now);
                code(s.write_records(op, &self.managed.signer).await.map(|_| ()))
            }
            2 => {
                let ttl = [MIN, 10 * MIN, 60 * MIN][(arg % 3) as usize];
                let r = s
                    .acquire_read_lease(AcquireLeaseInput {
                        tenant_id: mt.clone(),
                        collection_id: mc,
                        purpose: LeasePurpose::Scan,
                        data_generation: None,
                        ttl_ms: ttl,
                        now_ms: now,
                    })
                    .await;
                if let Ok(l) = &r {
                    self.leases.push(l.lease_id);
                }
                code(r.map(|_| ()))
            }
            3 => {
                if self.leases.is_empty() {
                    return "none".to_owned();
                }
                let id = self.leases.remove((arg as usize) % self.leases.len());
                code(s.release_read_lease(&mt, &mc, id).await)
            }
            4 => {
                let head = ok(s.get_collection(&mt, &mc).await, "head");
                let active =
                    ok(s.get_collection_meta(&mt, &mc).await, "meta").active_projection_generation;
                let g = match s
                    .register_projection_generation(&mt, &mc, head.head.head.data_generation, now)
                    .await
                {
                    Ok(g) => g,
                    Err(e) => return format!("{:?}", e.code),
                };
                if arg.is_multiple_of(3) {
                    return "building".to_owned();
                }
                let r = s.mark_projection_ready(&mt, &mc, g.generation, 1).await;
                if r.is_err() || arg % 3 == 1 {
                    return code(r.map(|_| ()));
                }
                code(
                    s.activate_projection_generation(&mt, &mc, g.generation, active, now)
                        .await
                        .map(|_| ()),
                )
            }
            5 => {
                let d = ok(
                    s.droppable_projection_generations(&mt, &mc, now).await,
                    "droppable",
                );
                for g in &d {
                    ok(
                        s.begin_drop_projection(&mt, &mc, g.generation, now).await,
                        "claim",
                    );
                    ok(
                        s.mark_projection_dropped(&mt, &mc, g.generation, now).await,
                        "dropped",
                    );
                }
                format!(
                    "dropped {:?}",
                    d.iter().map(|g| g.generation).collect::<Vec<_>>()
                )
            }
            6 => {
                let e = ExportId::new_random();
                let r = s
                    .create_export(CreateExportInput {
                        request: None,
                        tenant_id: mt.clone(),
                        collection_id: mc,
                        export_id: e,
                        data_generation: None,
                        ttl_ms: MIN,
                        now_ms: now,
                    })
                    .await;
                if r.is_err() || arg.is_multiple_of(2) {
                    return code(r.map(|_| ()));
                }
                code(
                    s.finish_export(&mt, &mc, &e, ExportStatus::Completed, now)
                        .await
                        .map(|_| ()),
                )
            }
            7 | 8 => {
                let g = match s
                    .open_session(self.private.open_input(SessionKind::Search, now))
                    .await
                {
                    Ok(g) => g,
                    Err(e) => return format!("{:?}", e.code),
                };
                if action == 7 {
                    let windows = self.private.record(&*s, &g, 0..WINDOWS, now).await;
                    let pc = self
                        .private
                        .plan_search(&g, &format!("s{step}"), &windows, None, 2);
                    let input = self.private.commit_input(&pc, true, now + 1);
                    let r = s.commit_private(input, &self.private.signer).await;
                    if r.is_ok() {
                        self.private.apply(&pc);
                    }
                    return code(r.map(|_| ()));
                }
                self.private
                    .record(&*s, &g, 0..(arg % (WINDOWS as u64)) as u32, now)
                    .await;
                if arg.is_multiple_of(2) {
                    let r = s
                        .abort_session(
                            &self.private.tenant,
                            &self.private.collection,
                            &g.session_id,
                            g.fence,
                            now,
                            &self.private.signer,
                        )
                        .await;
                    return code(r);
                }
                "left open".to_owned()
            }
            9 => {
                let n = ok(s.expire_sessions(now).await, "expire");
                format!("expired {n}")
            }
            10 => {
                if self.private_status().await != CollectionStatus::RecoveryRequired {
                    return "skip".to_owned();
                }
                let head = ok(
                    s.get_collection(&self.private.tenant, &self.private.collection)
                        .await,
                    "head",
                )
                .head
                .head;
                let r = s
                    .abandon_unresolved(AbandonInput {
                        tenant_id: self.private.tenant.clone(),
                        collection_id: self.private.collection,
                        request_id: rid(&format!("abandon{step}")),
                        baseline_revision: head.access_revision,
                        owner_request: OwnerRequest {
                            digest: dg(&format!("abandon{step}")),
                            valid_until_ms: now + MIN,
                        },
                        now_ms: now,
                    })
                    .await;
                match r {
                    Ok(o) => format!("abandoned {} {:?}", o.abandoned, o.status),
                    Err(e) => format!("{:?}", e.code),
                }
            }
            _ => unreachable!(),
        }
    }

    async fn gc(&self, retention: Retention, now: u64) -> String {
        let mut out = Vec::new();
        for (t, c) in [
            (&self.managed.tenant, &self.managed.collection),
            (&self.private.tenant, &self.private.collection),
        ] {
            let h = self.s.gc_history(t, c, retention, now).await;
            let r = self.s.gc_record_versions(t, c, now).await;
            let b = self.s.gc_bucket_versions(t, c, now).await;
            out.push(format!(
                "{:?} {:?} {:?}",
                h.map_err(|e| e.code),
                r.map(|g| (g.deleted, g.floor)).map_err(|e| e.code),
                b.map(|g| (g.deleted, g.floor)).map_err(|e| e.code),
            ));
        }
        out.join(" | ")
    }
}

async fn run(seed: u64, pg: Arc<dyn StateStore>) {
    let mem: Arc<dyn StateStore> = Arc::new(MemStore::new(StoreConfig::default()));
    let mut worlds = [World::new(mem).await, World::new(pg).await];
    let mut rng = XorShift(seed);
    let retention = Retention {
        history_ms: 30 * MIN,
    };
    let mut now = T0 + MIN;
    for step in 0..160u64 {
        let action = rng.below(11);
        let arg = rng.next();
        let mut outcomes = Vec::new();
        for w in worlds.iter_mut() {
            outcomes.push(w.step(action, arg, step, now).await);
        }
        assert_eq!(
            outcomes[0], outcomes[1],
            "seed {seed} step {step}: action {action} differs (mem vs pg)"
        );
        now += rng.below(8 * MIN);
        if step % 5 == 4 {
            let a = worlds[0].gc(retention, now).await;
            let b = worlds[1].gc(retention, now).await;
            assert_eq!(a, b, "seed {seed} step {step}: gc differs (mem vs pg)");
        }
    }
    let late = now + 2 * retention.history_ms + 24 * 60 * MIN;
    for w in &worlds {
        ok(w.s.expire_sessions(late).await, "final expire");
    }
    let a = worlds[0].gc(retention, late).await;
    let b = worlds[1].gc(retention, late).await;
    assert_eq!(a, b, "seed {seed}: final gc differs (mem vs pg)");
    let _ = ErrorCode::Internal;
}

/// The per-collection operation counter (tenant quota, kept by triggers) equals the rows it
/// counts after every kind of insert and delete of the history.
async fn counters_match_the_operations(b: &PgBackend) {
    let rows = b
        .client()
        .await
        .expect("client")
        .query(
            "SELECT h.retained_operations, \
                    (SELECT count(*) FROM operations o WHERE o.tenant_id = h.tenant_id \
                        AND o.collection_id = h.collection_id) \
             FROM collection_heads h",
            &[],
        )
        .await
        .expect("counters");
    assert_eq!(rows.len(), 2);
    for r in rows {
        assert_eq!(r.get::<_, i64>(0), r.get::<_, i64>(1), "operation counter");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_rules_match_between_mem_and_pg() {
    let Some(admin) = admin_config().await else {
        return;
    };
    for seed in [
        0x9E37_79B9_7F4A_7C15u64,
        0xD1B5_4A32_D192_ED03,
        0x2545_F491_4F6C_DD1D,
    ] {
        let b = Arc::new(
            PgBackend::create(admin.clone())
                .await
                .expect("create database"),
        );
        let pg: Arc<dyn StateStore> =
            Arc::new(b.open_pg(StoreConfig::default()).await.expect("open"));
        let backend = Arc::clone(&b);
        let outcome = tokio::spawn(async move {
            run(seed, pg).await;
            counters_match_the_operations(&backend).await;
        })
        .await;
        sec_state::conformance::Backend::cleanup(&*b)
            .await
            .expect("drop database");
        if let Err(e) = outcome {
            std::panic::resume_unwind(e.into_panic());
        }
    }
}
