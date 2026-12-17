//! Durability of the private flow (spec §13.3, §15) with crash injection at every step.
//!
//! A fault-injecting proxy sits between the SDK and the service. Each case interrupts one
//! operation at a given point (the process "crashes": the `PrivateCollection` is dropped),
//! then a NEW `PrivateCollection` is opened on the same state directory. It must recover
//! automatically (or refuse new queries until it can), the service must apply exactly one
//! commit for the interrupted operation, resent requests must be byte-identical, and
//! searches must keep returning correct results. A restored old copy of the state directory
//! (stale client) is refused. Every case runs on MemStore and, when configured, PgStore.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::private::*;
use common::*;
use sec_client::private::{PrivateCollection, PrivateRecovery};
use sec_client::{ErrorCode, outcome_unknown};
use sec_protocol::request::OperationStatus;
use serde_json::Value;

const TTL_MS: u64 = 5_000;

struct Env {
    h: Harness,
    proxy: FaultProxy,
    f: PrivateFixture,
}

impl Env {
    async fn start(pg: bool) -> Option<Env> {
        Self::start_with(pg, PrivateFixture::new(false)).await
    }

    async fn start_with(pg: bool, f: PrivateFixture) -> Option<Env> {
        let h = Harness::start(Options {
            store: if pg {
                StoreChoice::Pg
            } else {
                StoreChoice::Mem(sec_state::MemStore::new(Default::default()))
            },
            ..Options::default()
        })
        .await?;
        let proxy = FaultProxy::start(&h.base).await;
        drop(f.create_and_build(h.client(), TTL_MS).await);
        Some(Env { h, proxy, f })
    }

    fn dir(&self) -> std::path::PathBuf {
        self.f.state_dir("main")
    }

    async fn open(&self) -> sec_client::Result<PrivateCollection> {
        self.f
            .open(
                &self.h,
                &self.proxy.base,
                fast_retry(3),
                &self.dir(),
                TTL_MS,
            )
            .await
    }

    async fn revision(&self) -> u64 {
        server_revision(&self.h.client(), &self.f.collection_id).await
    }

    /// Run one search that the installed rule interrupts; the instance is then dropped.
    async fn crash_search(&self, rule: Rule, q: &[f32]) -> sec_client::SecError {
        self.proxy.clear_log();
        let mut pc = self.open().await.expect("open before crash");
        self.proxy.add_rule(rule);
        let e = pc.search(q, 3).await.expect_err("interrupted search");
        assert!(pc.recovery_pending(), "the operation stays journaled");
        drop(pc);
        self.proxy.clear_rules();
        e
    }

    /// A fresh search returns the right record (the collection keeps working).
    async fn check_search(&self, pc: &mut PrivateCollection, i: usize) {
        let hits = pc.search(&self.f.vector(i), 2).await.expect("search");
        assert_eq!(hits[0].logical_id.as_str(), self.f.data[i].0);
        assert_eq!(
            hits[0].payload.as_deref(),
            Some(payload_of(&self.f.data[i].0).as_slice())
        );
    }

    async fn finish(self) {
        self.h.finish().await;
    }
}

fn completed_top1(r: Option<PrivateRecovery>, f: &PrivateFixture, i: usize) -> String {
    match r {
        Some(PrivateRecovery::Completed { request_id, hits }) => {
            assert_eq!(hits[0].logical_id.as_str(), f.data[i].0);
            request_id.to_string()
        }
        other => panic!("expected a completed recovery, got {other:?}"),
    }
}

fn json(b: &[u8]) -> Value {
    serde_json::from_slice(b).expect("json body")
}

/// All logged requests with the same key have identical bytes.
fn assert_identical_resends(log: &[Exchange], key: impl Fn(&Value) -> String) {
    let mut by: BTreeMap<String, &Vec<u8>> = BTreeMap::new();
    for e in log {
        let k = key(&json(&e.body));
        if let Some(prev) = by.insert(k.clone(), &e.body) {
            assert_eq!(prev, &e.body, "resent request {k} differs");
        }
    }
}

macro_rules! both_stores {
    ($case:ident, $mem:ident, $pg:ident) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $mem() {
            let env = Env::start(false).await.expect("env");
            $case(&env).await;
            env.finish().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $pg() {
            let Some(env) = Env::start(true).await else {
                return;
            };
            $case(&env).await;
            env.finish().await;
        }
    };
}

// ---------------------------------------------------------------------------------------------
// After the intent: the session grant is lost (the server opened the session).
// ---------------------------------------------------------------------------------------------

async fn after_intent(env: &Env) {
    let r0 = env.revision().await;
    let e = env
        .crash_search(
            Rule::new("/private/sessions", Fault::DropResponse),
            &env.f.vector(1),
        )
        .await;
    assert!(outcome_unknown(&e), "{e:?}");
    // Recovery re-opens with the same request id and aborts (nothing was read). The service
    // answers the re-open idempotently (same request id, same owner-signed open), so this
    // happens at once, while the original lease is still running.
    let mut pc = env.open().await.expect("reopen");
    assert!(!pc.recovery_pending(), "idempotent re-open aborts at once");
    let rec = pc.take_recovered();
    assert!(
        matches!(rec, Some(PrivateRecovery::Aborted { .. })),
        "{rec:?}"
    );
    assert!(!pc.recovery_pending());
    let opens = env.proxy.matching("/private/sessions");
    assert!(opens.len() >= 2);
    assert_identical_resends(&opens, |v| v["request_id"].to_string());
    assert_eq!(
        env.revision().await,
        r0,
        "no commit for an abandoned operation"
    );
    env.check_search(&mut pc, 2).await;
    assert_eq!(env.revision().await, r0 + 1);
}
both_stores!(after_intent, crash_after_intent_mem, crash_after_intent_pg);

// ---------------------------------------------------------------------------------------------
// After window k: the server recorded the window, the response was lost.
// ---------------------------------------------------------------------------------------------

async fn after_window(env: &Env, k: usize) {
    let r0 = env.revision().await;
    let e = env
        .crash_search(
            Rule::new("/read", Fault::DropResponse).skip(k),
            &env.f.vector(3),
        )
        .await;
    assert!(outcome_unknown(&e), "{e:?}");
    let first: Vec<Exchange> = env.proxy.matching("/read");
    assert_eq!(first.iter().filter(|e| e.fault.is_none()).count(), k);
    env.proxy.clear_log();

    // The original session is still leased: recovery cannot run yet, so the new instance
    // refuses new queries.
    let mut pc = env.open().await.expect("reopen");
    assert!(pc.recovery_pending());
    let e = pc
        .search(&env.f.vector(4), 2)
        .await
        .expect_err("refused while recovering");
    assert_eq!(e.code, ErrorCode::RecoveryRequired);
    assert_eq!(env.revision().await, r0);

    // Once the lease expired, the next call recovers (replaying the same windows in a
    // recovery session), then runs the new query.
    env.h.clock.advance(TTL_MS + 1_000);
    env.check_search(&mut pc, 4).await;
    assert!(!pc.recovery_pending());
    let interrupted = completed_top1(pc.take_recovered(), &env.f, 3);
    assert_eq!(env.revision().await, r0 + 2, "one commit each");
    let op = env
        .h
        .client()
        .get_operation(
            &sec_protocol::ids::RequestId::new(interrupted).expect("rid"),
            Some(&env.f.collection_id),
        )
        .await
        .expect("operation");
    assert_eq!(op.status, OperationStatus::Committed);
    assert!(op.acked);

    // Retries inside the original session were byte-identical, and the recovery session
    // replayed exactly the recorded windows (same seq, index and leaves).
    assert_identical_resends(&first, |v| format!("{}/{}", v["session_id"], v["seq"]));
    let original = &json(&first[0].body)["session_id"];
    let recorded: BTreeMap<u64, (Value, Value)> = first
        .iter()
        .map(|e| json(&e.body))
        .map(|v| {
            (
                v["seq"].as_u64().expect("seq"),
                (v["index"].clone(), v["leaves"].clone()),
            )
        })
        .collect();
    assert_eq!(recorded.len(), k + 1, "windows 0..=k reached the server");
    let replay: Vec<Value> = env
        .proxy
        .matching("/read")
        .iter()
        .map(|e| json(&e.body))
        .filter(|v| &v["session_id"] != original)
        .collect();
    for (seq, (index, leaves)) in &recorded {
        let r = replay
            .iter()
            .find(|v| v["seq"].as_u64() == Some(*seq))
            .expect("replayed window");
        assert_eq!((&r["index"], &r["leaves"]), (index, leaves));
    }
}

async fn after_first_window(env: &Env) {
    after_window(env, 0).await;
}
async fn after_later_window(env: &Env) {
    after_window(env, 3).await;
}
both_stores!(
    after_first_window,
    crash_after_window_0_mem,
    crash_after_window_0_pg
);
both_stores!(
    after_later_window,
    crash_after_window_3_mem,
    crash_after_window_3_pg
);

// ---------------------------------------------------------------------------------------------
// Window 0 journaled but never recorded: every /read is refused, so the server holds an open
// search session with zero windows. Once it expired, the client's recovery (which replays
// its journaled window) must be accepted by the real service.
// ---------------------------------------------------------------------------------------------

async fn window_never_recorded(env: &Env) {
    let r0 = env.revision().await;
    let e = env
        .crash_search(Rule::new("/read", Fault::Refuse), &env.f.vector(5))
        .await;
    assert!(
        outcome_unknown(&e) || e.code == ErrorCode::Unavailable,
        "{e:?}"
    );
    let reads = env.proxy.matching("/read");
    assert!(!reads.is_empty() && reads.iter().all(|e| e.fault.is_some()));
    env.h.clock.advance(TTL_MS + 1_000);
    let mut pc = env.open().await.expect("reopen");
    assert!(
        !pc.recovery_pending(),
        "recovery of a zero-window session succeeds"
    );
    let interrupted = completed_top1(pc.take_recovered(), &env.f, 5);
    assert_eq!(env.revision().await, r0 + 1, "the recovery committed once");
    let op = env
        .h
        .client()
        .get_operation(
            &sec_protocol::ids::RequestId::new(interrupted).expect("rid"),
            Some(&env.f.collection_id),
        )
        .await
        .expect("operation");
    assert_eq!(op.status, OperationStatus::Committed);
    env.check_search(&mut pc, 6).await;
    assert_eq!(env.revision().await, r0 + 2);
}
both_stores!(
    window_never_recorded,
    crash_window_never_recorded_mem,
    crash_window_never_recorded_pg
);

// ---------------------------------------------------------------------------------------------
// Journal lost after a recorded window: only the owner-signed abandon unblocks the collection.
// ---------------------------------------------------------------------------------------------

async fn journal_lost(env: &Env) {
    let r0 = env.revision().await;
    let e = env
        .crash_search(Rule::new("/read", Fault::DropResponse), &env.f.vector(2))
        .await;
    assert!(outcome_unknown(&e), "{e:?}");
    std::fs::remove_file(env.dir().join(sec_private_index::client::JOURNAL_FILE))
        .expect("remove journal");
    env.h.clock.advance(TTL_MS + 1_000);
    let mut pc = env.open().await.expect("reopen");
    assert!(!pc.recovery_pending());
    let e = pc
        .search(&env.f.vector(3), 2)
        .await
        .expect_err("unresolved read on the service");
    assert_eq!(e.code, ErrorCode::RecoveryRequired);
    let r = pc.abandon_unresolved().await.expect("abandon");
    assert_eq!(r.abandoned, 1);
    assert_eq!(r.status, sec_protocol::wire::CollectionStatus::Active);
    // The service reports the window the lost operation recorded, and the client refreshes
    // its leaves (one search-shaped commit without results) before the next search.
    assert_eq!(r.revealed_windows.len(), 1);
    assert_eq!(env.revision().await, r0 + 1, "one refresh commit");
    assert!(!pc.recovery_pending());
    env.check_search(&mut pc, 3).await;
    assert_eq!(env.revision().await, r0 + 2);
}
both_stores!(journal_lost, crash_journal_lost_mem, crash_journal_lost_pg);

// ---------------------------------------------------------------------------------------------
// Writeback over the manifest limit: every recovery fails the same way after its reads, and
// `abandon_unresolved` abandons it anyway (it used to return the recovery error forever).
// ---------------------------------------------------------------------------------------------

async fn writeback_limit(pg: bool) {
    let Some(env) = Env::start_with(pg, PrivateFixture::with_writeback_buckets(20, 8)).await else {
        return;
    };
    let r0 = env.revision().await;
    let mut pc = env.open().await.expect("open");
    let e = pc
        .search(&env.f.vector(2), 3)
        .await
        .expect_err("over the limit");
    assert_eq!(e.code, ErrorCode::LimitExceeded, "{e:?}");
    assert!(pc.recovery_pending());
    // Recovery waits for the search session's lease, then replays into the same failure.
    env.h.clock.advance(TTL_MS + 1_000);
    let e = pc.recover().await.expect_err("deterministic replay");
    assert_eq!(e.code, ErrorCode::LimitExceeded);
    // The replay in this call fails the same way; the recovery session it (or the replay
    // above) left open is abandoned together with the operation.
    let r = pc.abandon_unresolved().await.expect("abandon");
    assert!(r.abandoned >= 1);
    assert!(!r.revealed_windows.is_empty());
    assert!(!pc.recovery_pending());
    // Every refresh fits the limit (the service checks it too); more than one was needed.
    assert!(env.revision().await >= r0 + 2, "refreshes in chunks");
    drop(pc);
    // A restart finds nothing to recover.
    let mut pc = env.open().await.expect("reopen");
    assert!(!pc.recovery_pending());
    assert!(pc.take_recovered().is_none());
    env.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writeback_limit_abandon_mem() {
    writeback_limit(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writeback_limit_abandon_pg() {
    writeback_limit(true).await;
}

// ---------------------------------------------------------------------------------------------
// After prepare: the commit (staged in chunks) never reached the server.
// ---------------------------------------------------------------------------------------------

async fn after_prepare(env: &Env) {
    let r0 = env.revision().await;
    let open_staged = || async {
        let mut cfg = env.f.config(&env.dir(), TTL_MS);
        cfg.stage_chunk_buckets = 4;
        PrivateCollection::open(
            env.h.client_at(&env.proxy.base, fast_retry(3)),
            env.f.keys.clone(),
            env.f.collection_id,
            cfg,
        )
        .await
    };
    env.proxy.clear_log();
    let mut pc = open_staged().await.expect("open");
    env.proxy.add_rule(Rule::new("/commit", Fault::Refuse));
    let e = pc
        .search(&env.f.vector(6), 3)
        .await
        .expect_err("commit refused");
    assert!(outcome_unknown(&e), "{e:?}");
    assert!(pc.recovery_pending());
    drop(pc);
    env.proxy.clear_rules();
    assert!(
        !env.proxy.matching("/stage").is_empty(),
        "large writebacks are staged"
    );
    assert_eq!(env.revision().await, r0);

    // The same session is still open: recovery sends the journaled commit, byte-identical.
    let mut pc = open_staged().await.expect("reopen");
    completed_top1(pc.take_recovered(), &env.f, 6);
    let commits = env.proxy.matching("/commit");
    assert!(commits.len() >= 2);
    assert!(commits.iter().all(|c| c.body == commits[0].body));
    assert_eq!(commits.iter().filter(|c| c.forwarded).count(), 1);
    assert_identical_resends(&env.proxy.matching("/stage"), |v| {
        format!("{}/{}", v["session_id"], v["chunk_seq"])
    });
    assert_eq!(env.revision().await, r0 + 1);
    env.check_search(&mut pc, 7).await;
    assert_eq!(env.revision().await, r0 + 2);
}
both_stores!(
    after_prepare,
    crash_after_prepare_mem,
    crash_after_prepare_pg
);

// ---------------------------------------------------------------------------------------------
// After the server applied the commit, before the response was read.
// ---------------------------------------------------------------------------------------------

async fn after_commit_applied(env: &Env) {
    let r0 = env.revision().await;
    let e = env
        .crash_search(Rule::new("/commit", Fault::DropResponse), &env.f.vector(8))
        .await;
    assert!(outcome_unknown(&e), "{e:?}");
    assert_eq!(
        env.revision().await,
        r0 + 1,
        "the server applied the commit"
    );

    // Recovery resends the same bytes and receives the stored receipt: no second commit.
    let mut pc = env.open().await.expect("reopen");
    completed_top1(pc.take_recovered(), &env.f, 8);
    let commits = env.proxy.matching("/commit");
    assert!(commits.len() >= 2);
    assert!(commits.iter().all(|c| c.body == commits[0].body));
    assert!(commits.iter().all(|c| c.forwarded && c.status == Some(200)));
    assert_eq!(env.revision().await, r0 + 1, "exactly one commit");
    pc.check_head(None).await.expect("checkpoint matches head");
    env.check_search(&mut pc, 9).await;
    assert_eq!(env.revision().await, r0 + 2);
}
both_stores!(
    after_commit_applied,
    crash_after_commit_applied_mem,
    crash_after_commit_applied_pg
);

// ---------------------------------------------------------------------------------------------
// After promotion, before the ACK.
// ---------------------------------------------------------------------------------------------

async fn after_promote(env: &Env) {
    let r0 = env.revision().await;
    let e = env
        .crash_search(Rule::new("/ack", Fault::Refuse), &env.f.vector(10))
        .await;
    assert!(outcome_unknown(&e), "{e:?}");
    assert_eq!(env.revision().await, r0 + 1);
    let mut pc = env.open().await.expect("reopen");
    let rid = completed_top1(pc.take_recovered(), &env.f, 10);
    let op = env
        .h
        .client()
        .get_operation(
            &sec_protocol::ids::RequestId::new(rid).expect("rid"),
            Some(&env.f.collection_id),
        )
        .await
        .expect("operation");
    assert!(op.acked);
    let acks = env.proxy.matching("/ack");
    assert!(acks.iter().all(|a| a.body == acks[0].body));
    assert_eq!(env.revision().await, r0 + 1);
    env.check_search(&mut pc, 11).await;
}
both_stores!(
    after_promote,
    crash_after_promote_mem,
    crash_after_promote_pg
);

// ---------------------------------------------------------------------------------------------
// Genesis: the bulk-load commit was applied but its response lost.
// ---------------------------------------------------------------------------------------------

async fn genesis_commit_lost(pg: bool) {
    let Some(h) = Harness::start(Options {
        store: if pg {
            StoreChoice::Pg
        } else {
            StoreChoice::Mem(sec_state::MemStore::new(Default::default()))
        },
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let proxy = FaultProxy::start(&h.base).await;
    let f = PrivateFixture::new(true);
    let dir = f.state_dir("main");
    let mut pc = PrivateCollection::create(
        h.client_at(&proxy.base, fast_retry(3)),
        f.keys.clone(),
        f.manifest.clone(),
        f.config(&dir, TTL_MS),
    )
    .await
    .expect("create");
    proxy.add_rule(Rule::new("/commit", Fault::DropResponse));
    let e = pc.bulk_build(f.records()).await.expect_err("lost response");
    assert!(outcome_unknown(&e), "{e:?}");
    drop(pc);
    proxy.clear_rules();
    let mut pc = f
        .open(&h, &proxy.base, fast_retry(3), &dir, TTL_MS)
        .await
        .expect("reopen");
    match pc.take_recovered() {
        Some(PrivateRecovery::Completed { hits, .. }) => assert!(hits.is_empty()),
        other => panic!("{other:?}"),
    }
    assert_eq!(pc.access_revision(), Some(1));
    let commits = proxy.matching("/commit");
    assert!(commits.iter().all(|c| c.body == commits[0].body));
    let hits = pc.search(&f.vector(0), 1).await.expect("search");
    assert_eq!(hits[0].logical_id.as_str(), f.data[0].0);
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_genesis_commit_lost_mem() {
    genesis_commit_lost(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_genesis_commit_lost_pg() {
    genesis_commit_lost(true).await;
}

// ---------------------------------------------------------------------------------------------
// Stale client: an old copy of the state directory is restored.
// ---------------------------------------------------------------------------------------------

async fn stale_client(env: &Env) {
    let backup = env.f.state_dir("backup");
    copy_dir(&env.dir(), &backup);
    let mut pc = env.open().await.expect("open");
    env.check_search(&mut pc, 12).await;
    drop(pc);

    // The restored checkpoint is older than the service head: refused on open.
    let e = env
        .f
        .open(&env.h, &env.h.base, Default::default(), &backup, TTL_MS)
        .await
        .expect_err("stale state");
    assert_eq!(e.code, ErrorCode::StaleRevision);

    // An empty state directory cannot take over an initialized collection either.
    let empty = env.f.state_dir("empty");
    let e = env
        .f
        .open(&env.h, &env.h.base, Default::default(), &empty, TTL_MS)
        .await
        .expect_err("no checkpoint");
    assert_eq!(e.code, ErrorCode::StaleRevision);

    // A tampered pinned manifest is refused.
    let pinned = env.dir().join(sec_client::private::MANIFEST_FILE);
    let original = std::fs::read(&pinned).expect("pinned");
    let mut m: Value = serde_json::from_slice(&original).expect("json");
    m["manifest"]["display_name"] = Value::String("renamed".into());
    std::fs::write(&pinned, serde_json::to_vec(&m).expect("encode")).expect("write");
    let e = env.open().await.expect_err("pinned manifest differs");
    assert_eq!(e.code, ErrorCode::IntegrityViolation);
    std::fs::write(&pinned, &original).expect("restore");

    // The current state still works.
    let mut pc = env.open().await.expect("open");
    env.check_search(&mut pc, 13).await;
    assert_stale_is_detected_by_engine(env, &backup).await;
}

/// Even without the open-time head check, the engine refuses to search from the stale
/// checkpoint: the session grant baseline is newer (STALE_REVISION).
async fn assert_stale_is_detected_by_engine(env: &Env, backup: &Path) {
    use sec_client::HttpPrivateTransport;
    use sec_private_index::client::{ClientConfig, PrivateIndexClient};
    let client = env.h.client();
    let cfg = ClientConfig {
        tenant_id: tenant(),
        manifest: env.f.manifest.clone(),
        service_key: env.h.authority(),
        state_dir: backup.to_path_buf(),
        session_ttl_ms: TTL_MS,
        stage_chunk_buckets: 256,
        stage_chunk_bytes: 16 << 20,
    };
    let mut engine = PrivateIndexClient::open(
        cfg,
        env.f.keys.private_index_secrets(),
        HttpPrivateTransport::new(client, env.f.collection_id),
    )
    .expect("engine");
    let e = engine
        .search(&env.f.vector(0), 1)
        .await
        .expect_err("stale search");
    assert_eq!(e.code, ErrorCode::StaleRevision);
    // The refused search opened no lasting session: recovery cleans it up.
    let _ = engine.recover().await;
}
both_stores!(stale_client, stale_client_mem, stale_client_pg);
