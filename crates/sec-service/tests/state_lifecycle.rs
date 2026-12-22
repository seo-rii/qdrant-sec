//! Collection lifecycle through the service on MemStore: resumable key rotation, two-phase
//! delete (retryable, projections dropped or left to the GC pass, rows purged after the
//! retention) and the administrative exit from a freeze that hides an unresolved session.

mod common;

use common::*;
use sec_protocol::ids::{CollectionId, RequestId};
use sec_protocol::profile::Operation;
use sec_protocol::wire::{CollectionStatus, CollectionView, SessionKind, WriteRecordsRequest};
use sec_protocol::{Digest32, ErrorCode};
use sec_state::conformance::fixtures::{PrivateFixture, TestSigner};
use sec_state::{MemStore, ProjectionStatus, RecordMutation, StateStore, StoreConfig, WriteOp};
use serde_json::json;

const DAY: u64 = 24 * 3_600_000;

async fn write_one(h: &Harness, created: &CollectionView, id: &str, req: &str) {
    let (_, v) = h.get(&coll_path(created, "/manifest"), TOK_ADMIN).await;
    let view: CollectionView = serde_json::from_value(v).expect("view");
    h.ok(
        &coll_path(created, "/records:write"),
        TOK_ADMIN,
        &WriteRecordsRequest {
            meta: meta(h, &view, req, None),
            records: vec![managed_record(
                id,
                vec![1.0, 0.0, 0.0, 0.0],
                "body",
                "en",
                1,
            )],
        },
    )
    .await;
}

/// A rotation interrupted after more than 16 committed batches resumes under the same request
/// id. Batch ids used to be positional (`{request}.rotate{n}`): the retry recomputed batch `n`
/// over different records, every early batch was a REPLAY_CONFLICT, and after 16 of them the
/// retry failed with UNAVAILABLE.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_rotation_resumes_with_the_same_request_id() {
    let store = MemStore::new(StoreConfig::default());
    let h = Harness::start(Options {
        store: StoreChoice::Mem(store.clone()),
        ..Options::default()
    })
    .await
    .expect("harness");
    let mut m = managed_manifest(&h, TENANT_A, 4);
    m.limits.max_batch_records = 1;
    let created = h.create(TOK_ADMIN, &m, None).await;
    let t = m.tenant_id.clone();
    let c = m.collection_id;
    for i in 0..20 {
        write_one(&h, &created, &format!("k{i:02}"), &format!("w{i}")).await;
    }
    write_one(&h, &created, "m", "wm").await;
    for i in 0..5 {
        write_one(&h, &created, &format!("n{i:02}"), &format!("wn{i}")).await;
    }
    // "m" (after the 20 "k" records in key order) cannot be opened: the first attempt
    // commits 20 one-record batches and stops there.
    let good = store
        .get_records(&t, &c, &[lid("m")], None)
        .await
        .expect("get")
        .found
        .remove(0);
    let mut broken = good.content.clone();
    for e in broken.sealed.values_mut() {
        e.ciphertext[0] ^= 1;
    }
    let clock = h.state.clock.clone();
    let corrupt = |content, req: &str, revision| WriteOp {
        nonce: None,
        tenant_id: t.clone(),
        collection_id: c,
        request_id: RequestId::new(req).expect("id"),
        request_digest: Digest32(*sec_protocol::sha256(req.as_bytes()).as_bytes()),
        operation: Operation::WriteRecords,
        expected_revision: revision,
        manifest_digest: None,
        expires_at_ms: u64::MAX,
        mutations: vec![RecordMutation::Put {
            logical_id: lid("m"),
            content,
        }],
        now_ms: clock.now_ms(),
    };
    store
        .write_records(corrupt(broken, "corrupt", None), &TestSigner::service())
        .await
        .expect("corrupt");
    let (material, _) = h.stop();
    let h = Harness::start_with(
        material,
        None,
        Options {
            store: StoreChoice::Mem(store.clone()),
            managed_epochs: vec![1, 2],
            ..Options::default()
        },
    )
    .await
    .expect("restart with epoch 2");
    let path = coll_path(&created, "/keys:rotate");
    let (s, v) = h
        .post(&path, TOK_ADMIN, &json!({"request_id": "rot"}))
        .await;
    assert_ne!(s, 200, "the broken record stops the first attempt: {v}");
    // The operator restores the record (its epoch-1 version).
    let head = store.get_collection(&t, &c).await.expect("head");
    store
        .write_records(
            corrupt(
                good.content.clone(),
                "repair",
                Some(head.head.head.access_revision),
            ),
            &TestSigner::service(),
        )
        .await
        .expect("repair");
    let r = h.ok(&path, TOK_ADMIN, &json!({"request_id": "rot"})).await;
    assert_eq!(r["key_epoch"], 2, "{r}");
    // The retry rotates only what the first attempt left behind: "m" and the five "n".
    assert_eq!(r["rotated_records"], 6, "{r}");
    let after = store.get_collection(&t, &c).await.expect("head").head.head;
    let all = store
        .scan_records(&t, &c, after.data_generation, None, 100)
        .await
        .expect("scan");
    for rec in &all.records {
        assert!(
            rec.content.sealed.values().all(|e| e.key_epoch.0 == 2),
            "{} still under an old epoch",
            rec.logical_id.as_str()
        );
    }
    h.finish().await;
}

/// Delete is retryable with its request id, drops the projection generations it claims (or
/// leaves them to the GC pass when Qdrant fails), and the GC pass purges the collection's rows
/// after the retention. It used to mark the collection deleted first and lose track of
/// undropped generations; a retry answered NOT_FOUND.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_is_retryable_and_cleaned_up_by_gc() {
    let store = MemStore::new(StoreConfig::default());
    let h = Harness::start(Options {
        store: StoreChoice::Mem(store.clone()),
        // Nothing listens here: every Qdrant call fails.
        qdrant: Some(QdrantEnv {
            url: "http://127.0.0.1:9".to_owned(),
            api_key: None,
        }),
        background_tasks: false,
        ..Options::default()
    })
    .await
    .expect("harness");
    let m = managed_manifest(&h, TENANT_A, 4);
    let created = h.create(TOK_ADMIN, &m, None).await;
    let (t, c) = (m.tenant_id.clone(), m.collection_id);
    let now = h.state.clock.now_ms();
    store
        .register_projection_generation(&t, &c, 0, now)
        .await
        .expect("generation");
    let path = format!("{}?request_id=del-1", coll_path(&created, ""));
    let (s, v) = h.delete(&path, TOK_ADMIN).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "deleted");
    // Qdrant was down: the generation stays claimed.
    let g = store
        .get_projection_generation(&t, &c, 1)
        .await
        .expect("gen")
        .expect("row");
    assert_eq!(g.status, ProjectionStatus::Dropping);
    // The exact retry is answered again; another delete request is NOT_FOUND.
    let (s, v) = h.delete(&path, TOK_ADMIN).await;
    assert_eq!((s, v["status"].as_str()), (200, Some("deleted")), "{v}");
    let (s, v) = h.delete(&path, TOK_READER).await;
    assert_eq!(code(&v), "PERMISSION_DENIED", "{s} {v}");
    let other = format!("{}?request_id=del-2", coll_path(&created, ""));
    let (s, v) = h.delete(&other, TOK_ADMIN).await;
    assert_eq!((s, code(&v)), (404, "NOT_FOUND"), "{v}");
    let (s, _) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    assert_eq!(s, 404);
    // GC while Qdrant is still down: nothing is purged.
    h.state.clock.advance(8 * DAY);
    let gc = sec_service::sweeper::gc_all(&h.state).await.expect("gc");
    assert_eq!(gc.deleted_collections_purged, 0);
    let (material, _) = h.stop();
    // Qdrant is back (here: not configured, nothing left to drop there).
    let h = Harness::start_with(
        material,
        None,
        Options {
            store: StoreChoice::Mem(store.clone()),
            background_tasks: false,
            ..Options::default()
        },
    )
    .await
    .expect("restart");
    h.state.clock.advance(8 * DAY);
    let gc = sec_service::sweeper::gc_all(&h.state).await.expect("gc");
    assert_eq!(gc.deleted_collections_purged, 1);
    assert!(
        store
            .list_deleted_collections(None, 10)
            .await
            .expect("list")
            .is_empty()
    );
    assert!(
        store
            .get_projection_generation(&t, &c, 1)
            .await
            .expect("gen")
            .is_none()
    );
    h.finish().await;
}

/// An administrative unfreeze of a collection whose session expired with reads while frozen
/// hands it to the owner's recovery (`recovery_required`) instead of refusing: the freeze also
/// refused recovery and abandon, so nothing but a delete could end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_unfreeze_with_an_unresolved_session_requires_recovery() {
    let store = MemStore::new(StoreConfig::default());
    let h = Harness::start(Options {
        store: StoreChoice::Mem(store.clone()),
        background_tasks: false,
        ..Options::default()
    })
    .await
    .expect("harness");
    let now = h.state.clock.now_ms();
    let fx = PrivateFixture::loaded(&store).await;
    let (t, c): (_, CollectionId) = (fx.tenant.clone(), fx.collection);
    let g = fx.open(&store, SessionKind::Search, now).await;
    fx.record(&store, &g, 0..1, now).await;
    let st = sec_service::admin::set_status(&h.state, &t, &c, CollectionStatus::Frozen)
        .await
        .expect("freeze");
    assert_eq!(st, CollectionStatus::Frozen);
    h.state.clock.advance(DAY);
    store
        .expire_sessions(h.state.clock.now_ms())
        .await
        .expect("expire");
    let st = sec_service::admin::set_status(&h.state, &t, &c, CollectionStatus::Active)
        .await
        .expect("unfreeze");
    assert_eq!(st, CollectionStatus::RecoveryRequired);
    let e = sec_service::admin::set_status(&h.state, &t, &c, CollectionStatus::Active)
        .await
        .expect_err("still unresolved");
    assert_eq!(e.code, ErrorCode::RecoveryRequired);
    h.finish().await;
}
