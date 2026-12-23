//! The conformance cases. Each runs on a fresh, empty backend and panics on the first violated
//! invariant.

use std::collections::BTreeSet;
use std::sync::Arc;

use sec_crypto::merkle;
use sec_crypto::nonce::NonceAllocator;
use sec_crypto::sign;
use sec_protocol::ids::{CollectionId, ExportId, FenceToken, KeyEpoch, SessionId, TenantId};
use sec_protocol::profile::Operation;
use sec_protocol::request::{OperationStatus, SignedReceipt};
use sec_protocol::wire::{
    BucketWire, CollectionStatus, IndexedBucket, RecordedWindow, SessionKind,
    read_transcript_digest,
};
use sec_protocol::{Digest32, ErrorCode};

use super::Backend;
use super::fixtures::*;
use crate::{DurableNonceAllocator, StateStore, types::*};

use ErrorCode::*;

/// The pin of a created export, for cases that do not look at who owns it.
async fn create_export(
    s: &dyn StateStore,
    input: CreateExportInput,
) -> crate::StoreResult<ExportPin> {
    Ok(s.create_export(input).await?.pin)
}

async fn store(b: &Arc<dyn Backend>) -> Arc<dyn StateStore> {
    ok(b.open(StoreConfig::default()).await, "open store")
}

async fn head_of(
    s: &dyn StateStore,
    t: &TenantId,
    c: &CollectionId,
) -> sec_protocol::head::StateHead {
    ok(s.get_collection(t, c).await, "get collection").head.head
}

async fn status_of(s: &dyn StateStore, t: &TenantId, c: &CollectionId) -> CollectionStatus {
    ok(s.get_collection(t, c).await, "get collection").status
}

async fn scan_all(s: &dyn StateStore, fx: &ManagedFixture, g: u64) -> Vec<(String, String)> {
    let page = ok(
        s.scan_records(&fx.tenant, &fx.collection, g, None, 100)
            .await,
        "scan",
    );
    assert!(page.next.is_none(), "scan fits one page");
    ManagedFixture::summary(&page.records)
}

fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

async fn session_of(s: &dyn StateStore, fx: &PrivateFixture, id: &SessionId) -> SessionRecord {
    ok(
        s.get_session(&fx.tenant, &fx.collection, id).await,
        "get session",
    )
}

// =============================================================================================
// Collections
// =============================================================================================

pub async fn collection_lifecycle(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::new();
    let view = ok(s.create_collection(fx.create_input()).await, "create");
    assert_eq!(view.status, CollectionStatus::Active);
    assert_eq!(view.head.head.data_generation, 0);
    assert_eq!(view.head.head.access_revision, 0);
    assert_eq!(view.manifest_digest, fx.manifest.manifest.manifest_digest());
    assert_eq!(view.policy_digest, fx.manifest.manifest.policy_digest());
    expect_code(
        s.create_collection(fx.create_input()).await,
        AlreadyExists,
        "duplicate create",
    );

    // A restarted handle sees the same collection.
    let s2 = store(&b).await;
    let got = ok(s2.get_collection(&fx.tenant, &fx.collection).await, "get");
    assert_eq!(got.manifest, view.manifest);
    assert_eq!(got.head, view.head);
    sign::verify_signed_head(&fx.signer.key_ref(), &got.head).expect("service head signature");
    let meta = ok(
        s2.get_collection_meta(&fx.tenant, &fx.collection).await,
        "meta",
    );
    assert_eq!(meta.created_at_ms, T0);
    assert_eq!((meta.lease_generation, meta.fence), (0, 0));
    assert_eq!(meta.frozen_by_export, None);

    expect_code(
        s.get_collection(&fx.tenant, &CollectionId::new_random())
            .await,
        NotFound,
        "unknown collection",
    );
    expect_code(
        s.get_collection(&TenantId::new("tenant-b").expect("tenant"), &fx.collection)
            .await,
        NotFound,
        "other tenant",
    );

    // Manifest signature, genesis head and head authority are re-checked.
    let bad = ManagedFixture::new();
    let mut input = bad.create_input();
    input.manifest.signature.bytes[0] ^= 1;
    expect_code(
        s.create_collection(input).await,
        SignatureInvalid,
        "bad manifest signature",
    );
    let mut input = bad.create_input();
    input.genesis_head.head.data_generation = 1;
    expect_code(
        s.create_collection(input).await,
        InvalidArgument,
        "non-genesis head",
    );
    let mut input = bad.create_input();
    let owner = OwnerKey::new();
    input.genesis_head.signature =
        sign::sign_head(&owner.key, &owner.key_id, &input.genesis_head.head);
    expect_code(
        s.create_collection(input).await,
        SignatureInvalid,
        "head by wrong authority",
    );
    expect_code(
        s.get_collection(&bad.tenant, &bad.collection).await,
        NotFound,
        "rejected create stored nothing",
    );

    // Private collections: owner-signed manifest and head.
    let pfx = PrivateFixture::create(&*s).await;
    let pv = ok(
        s.get_collection(&pfx.tenant, &pfx.collection).await,
        "get private",
    );
    sign::verify_signed_head(&pfx.owner.key_ref(), &pv.head).expect("owner head signature");

    // Status transitions.
    ok(
        s.set_collection_status(&fx.tenant, &fx.collection, CollectionStatus::Frozen, T0)
            .await,
        "freeze",
    );
    expect_code(
        s.write_records(fx.put("frozen", None, &[("a", "en")], T0), &fx.signer)
            .await,
        Unavailable,
        "write while frozen",
    );
    ok(
        s.set_collection_status(&fx.tenant, &fx.collection, CollectionStatus::Active, T0)
            .await,
        "unfreeze",
    );
    ok(
        s.write_records(fx.put("w1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "write after unfreeze",
    );
    ok(
        s.set_collection_status(&fx.tenant, &fx.collection, CollectionStatus::Deleted, T0)
            .await,
        "delete",
    );
    expect_code(
        s.get_collection(&fx.tenant, &fx.collection).await,
        NotFound,
        "deleted collection",
    );
    expect_code(
        s.write_records(fx.put("w2", None, &[("a", "en")], T0), &fx.signer)
            .await,
        NotFound,
        "write to deleted collection",
    );
    expect_code(
        s.scan_records(&fx.tenant, &fx.collection, 1, None, 10)
            .await,
        NotFound,
        "scan deleted collection",
    );
}

/// Display-name lookup for the Qdrant compat layer: live collections of one tenant only.
pub async fn find_collections_by_name_is_tenant_scoped(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let a = ManagedFixture::create(&*s).await;
    let twin = ManagedFixture::create(&*s).await;
    let mut both = vec![a.collection, twin.collection];
    both.sort();
    assert_eq!(
        ok(
            s.find_collections_by_name(&a.tenant, "managed").await,
            "find"
        ),
        both
    );
    assert!(
        ok(
            s.find_collections_by_name(&a.tenant, "other").await,
            "find other"
        )
        .is_empty()
    );
    assert!(
        ok(
            s.find_collections_by_name(&TenantId::new("tenant-b").expect("tenant"), "managed")
                .await,
            "find in another tenant"
        )
        .is_empty()
    );
    ok(
        s.set_collection_status(&a.tenant, &twin.collection, CollectionStatus::Deleted, T0)
            .await,
        "delete",
    );
    assert_eq!(
        ok(
            s.find_collections_by_name(&a.tenant, "managed").await,
            "find live"
        ),
        vec![a.collection]
    );
}

// =============================================================================================
// Records
// =============================================================================================

pub async fn write_idempotency_and_replay(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let op = fx.put("w1", None, &[("a", "en"), ("b", "fr")], T0 + 1);
    let r1 = ok(s.write_records(op.clone(), &fx.signer).await, "write");
    assert_eq!(r1.receipt.status, OperationStatus::Committed);
    assert_eq!(r1.receipt.operation, Operation::WriteRecords);
    assert_eq!(r1.receipt.request_digest, op.request_digest);
    assert_eq!(
        (r1.receipt.data_generation, r1.receipt.access_revision),
        (1, 1)
    );
    sign::verify_receipt(&fx.signer.key_ref(), &r1).expect("receipt signature");

    // Exact retries (also from a restarted handle, also after the request expired) return the
    // stored receipt without executing again.
    let s2 = store(&b).await;
    let mut retry = op.clone();
    retry.now_ms = T0 + 5;
    assert_eq!(ok(s2.write_records(retry, &fx.signer).await, "retry"), r1);
    let mut late = op.clone();
    late.now_ms = FAR + 1;
    assert_eq!(
        ok(s2.write_records(late, &fx.signer).await, "late retry"),
        r1
    );
    let head = head_of(&*s2, &fx.tenant, &fx.collection).await;
    assert_eq!((head.data_generation, head.access_revision), (1, 1));
    assert_eq!(head.last_request_digest, Some(op.request_digest));

    // Same request id, different request.
    expect_code(
        s.write_records(fx.put("w1", None, &[("a", "de")], T0 + 2), &fx.signer)
            .await,
        ReplayConflict,
        "changed request",
    );
    assert_eq!(head_of(&*s, &fx.tenant, &fx.collection).await, head);

    let opr = ok(
        s.get_operation(&fx.tenant, &fx.collection, &rid("w1"))
            .await,
        "get op",
    )
    .expect("operation recorded");
    assert_eq!(opr.status, OperationStatus::Committed);
    assert_eq!(opr.receipt.as_ref(), Some(&r1));
    assert!(!opr.acked);
    assert_eq!(
        ok(
            s.get_operation(&fx.tenant, &fx.collection, &rid("nope"))
                .await,
            "get op"
        ),
        None
    );

    // ACK of a record write carries no checkpoint.
    expect_code(
        s.ack_operation(
            &fx.tenant,
            &fx.collection,
            &op.request_digest,
            Some(dg("x")),
            T0 + 3,
        )
        .await,
        InvalidArgument,
        "ack with checkpoint",
    );
    let acked = ok(
        s.ack_operation(&fx.tenant, &fx.collection, &op.request_digest, None, T0 + 3)
            .await,
        "ack",
    );
    assert!(acked.acked);
    ok(
        s.ack_operation(&fx.tenant, &fx.collection, &op.request_digest, None, T0 + 4)
            .await,
        "ack retry",
    );
    expect_code(
        s.ack_operation(&fx.tenant, &fx.collection, &dg("unknown"), None, T0 + 4)
            .await,
        NotFound,
        "ack unknown",
    );

    // Exactly one outbox row for the one executed write.
    let items = ok(s.claim_outbox(10, MIN, T0 + 5).await, "claim");
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].kind,
        OutboxKind::RebuildProjection { target_revision: 1 }
    );
    assert_eq!(
        (items[0].tenant_id.clone(), items[0].collection_id),
        (fx.tenant.clone(), fx.collection)
    );

    // New requests past their expiry are refused.
    let mut expired = fx.put("w2", None, &[("c", "en")], T0);
    expired.now_ms = expired.expires_at_ms + 1;
    expect_code(
        s.write_records(expired, &fx.signer).await,
        InvalidArgument,
        "expired request",
    );
}

pub async fn stale_revision_cas(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    ok(
        s.write_records(fx.put("w1", Some(0), &[("a", "en")], T0), &fx.signer)
            .await,
        "cas 0",
    );
    expect_code(
        s.write_records(fx.put("w2", Some(0), &[("b", "en")], T0), &fx.signer)
            .await,
        StaleRevision,
        "stale cas",
    );
    assert_eq!(
        head_of(&*s, &fx.tenant, &fx.collection)
            .await
            .access_revision,
        1
    );
    assert!(
        ok(
            s.get_operation(&fx.tenant, &fx.collection, &rid("w2"))
                .await,
            "op"
        )
        .is_none(),
        "a refused write records no operation"
    );
    ok(
        s.write_records(fx.put("w3", Some(1), &[("b", "en")], T0), &fx.signer)
            .await,
        "cas 1",
    );
    expect_code(
        s.write_records(fx.delete("d1", Some(1), &["a"], T0), &fx.signer)
            .await,
        StaleRevision,
        "stale delete",
    );
    let r = ok(
        s.write_records(fx.delete("d2", Some(2), &["a"], T0), &fx.signer)
            .await,
        "delete cas 2",
    );
    assert_eq!(r.receipt.operation, Operation::DeleteRecords);
    assert_eq!(r.receipt.data_generation, 3);
    // The refused request id is free to be used for a new request.
    ok(
        s.write_records(fx.put("w2", Some(3), &[("c", "en")], T0), &fx.signer)
            .await,
        "reuse refused id",
    );
    assert_eq!(
        scan_all(&*s, &fx, 4).await,
        pairs(&[("b", "en"), ("c", "en")])
    );
}

pub async fn batch_validation(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let mut op = fx.put("e", None, &[("a", "en")], T0);
    op.mutations.clear();
    expect_code(
        s.write_records(op, &fx.signer).await,
        InvalidArgument,
        "empty batch",
    );
    let many: Vec<(String, String)> = (0..9).map(|i| (format!("r{i}"), "en".to_owned())).collect();
    let many: Vec<(&str, &str)> = many.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    expect_code(
        s.write_records(fx.put("big", None, &many, T0), &fx.signer)
            .await,
        LimitExceeded,
        "batch over the manifest limit",
    );
    expect_code(
        s.write_records(
            fx.put("dup", None, &[("a", "en"), ("a", "fr")], T0),
            &fx.signer,
        )
        .await,
        InvalidArgument,
        "duplicate id",
    );
    let mut mixed = fx.put("mixed", None, &[("a", "en")], T0);
    mixed.mutations.push(RecordMutation::Delete {
        logical_id: lid("b"),
    });
    expect_code(
        s.write_records(mixed, &fx.signer).await,
        InvalidArgument,
        "mixed batch",
    );
    let mut wrong = fx.put("wrong", None, &[("a", "en")], T0);
    wrong.operation = Operation::PrivateCommit;
    expect_code(
        s.write_records(wrong, &fx.signer).await,
        InvalidArgument,
        "wrong operation",
    );
    let mut unknown = fx.put("unknown", None, &[("a", "en")], T0);
    unknown.collection_id = CollectionId::new_random();
    expect_code(
        s.write_records(unknown, &fx.signer).await,
        NotFound,
        "unknown collection",
    );

    let pfx = PrivateFixture::create(&*s).await;
    let mut private = fx.put("p", None, &[("a", "en")], T0);
    private.collection_id = pfx.collection;
    expect_code(
        s.write_records(private, &pfx.signer).await,
        UnsupportedCapability,
        "record write on a private collection",
    );
    assert_eq!(
        head_of(&*s, &fx.tenant, &fx.collection)
            .await
            .data_generation,
        0
    );
    let max: Vec<(String, String)> = (0..8).map(|i| (format!("r{i}"), "en".to_owned())).collect();
    let max: Vec<(&str, &str)> = max.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    ok(
        s.write_records(fx.put("max", None, &max, T0), &fx.signer)
            .await,
        "batch at the limit",
    );
}

pub async fn scans_pinned_to_generation(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let w = |r: &str, recs: &'static [(&'static str, &'static str)]| fx.put(r, None, recs, T0);
    ok(
        s.write_records(
            w("g1", &[("a", "en"), ("b", "en"), ("c", "en")]),
            &fx.signer,
        )
        .await,
        "g1",
    );
    ok(
        s.write_records(w("g2", &[("b", "fr"), ("d", "fr")]), &fx.signer)
            .await,
        "g2",
    );
    ok(
        s.write_records(fx.delete("g3", None, &["c"], T0), &fx.signer)
            .await,
        "g3",
    );

    let g1 = pairs(&[("a", "en"), ("b", "en"), ("c", "en")]);
    assert_eq!(scan_all(&*s, &fx, 1).await, g1);
    assert_eq!(
        scan_all(&*s, &fx, 2).await,
        pairs(&[("a", "en"), ("b", "fr"), ("c", "en"), ("d", "fr")])
    );
    assert_eq!(
        scan_all(&*s, &fx, 3).await,
        pairs(&[("a", "en"), ("b", "fr"), ("d", "fr")])
    );
    assert!(scan_all(&*s, &fx, 0).await.is_empty());

    // Keyset pagination at generation 1, interleaved with later writes and tombstones.
    let p1 = ok(
        s.scan_records(&fx.tenant, &fx.collection, 1, None, 2).await,
        "page 1",
    );
    assert_eq!(ManagedFixture::summary(&p1.records), g1[..2].to_vec());
    let cursor = p1.next.clone().expect("more pages");
    assert_eq!(cursor.data_generation, 1);
    assert_eq!(
        ScanCursor::from_token(&cursor.to_token()).expect("token"),
        cursor
    );
    ok(
        s.write_records(w("g4", &[("a", "de"), ("aa", "de")]), &fx.signer)
            .await,
        "g4",
    );
    ok(
        s.write_records(fx.delete("g5", None, &["b"], T0), &fx.signer)
            .await,
        "g5",
    );
    let p2 = ok(
        s.scan_records(&fx.tenant, &fx.collection, 1, Some(cursor.clone()), 2)
            .await,
        "page 2",
    );
    assert_eq!(ManagedFixture::summary(&p2.records), g1[2..].to_vec());
    assert!(p2.next.is_none());
    assert_eq!(scan_all(&*s, &fx, 1).await, g1);
    assert_eq!(
        scan_all(&*s, &fx, 5).await,
        pairs(&[("a", "de"), ("aa", "de"), ("d", "fr")])
    );

    // A cursor is bound to its generation.
    expect_code(
        s.scan_records(&fx.tenant, &fx.collection, 3, Some(cursor), 2)
            .await,
        InvalidArgument,
        "cursor of another generation",
    );
    expect_code(
        ScanCursor::from_token("not a cursor"),
        InvalidArgument,
        "garbage cursor",
    );
    expect_code(
        s.scan_records(&fx.tenant, &fx.collection, 6, None, 2).await,
        InvalidArgument,
        "generation above head",
    );
    expect_code(
        s.scan_records(&fx.tenant, &fx.collection, 1, None, 0).await,
        InvalidArgument,
        "zero limit",
    );

    // Point reads.
    let look = ok(
        s.get_records(
            &fx.tenant,
            &fx.collection,
            &[lid("c"), lid("a"), lid("zz")],
            Some(1),
        )
        .await,
        "get g1",
    );
    assert_eq!(look.data_generation, 1);
    let found: Vec<&str> = look.found.iter().map(|r| r.logical_id.as_str()).collect();
    assert_eq!(found, vec!["c", "a"]);
    assert_eq!(look.missing, vec![lid("zz")]);
    assert_eq!(look.found[1].content, fx.content("en"));
    assert_eq!(look.found[1].version_generation, 1);
    let look = ok(
        s.get_records(&fx.tenant, &fx.collection, &[lid("b"), lid("c")], None)
            .await,
        "get head",
    );
    assert_eq!(look.data_generation, 5);
    assert!(look.found.is_empty());
    assert_eq!(look.missing, vec![lid("b"), lid("c")]);
    let look = ok(
        s.get_records(&fx.tenant, &fx.collection, &[lid("b")], Some(3))
            .await,
        "get g3",
    );
    assert_eq!(look.found[0].version_generation, 2);
    assert_eq!(look.found[0].content, fx.content("fr"));
}

pub async fn lease_protected_record_gc(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    ok(
        s.write_records(
            fx.put("g1", None, &[("a", "v1"), ("b", "v1")], T0),
            &fx.signer,
        )
        .await,
        "g1",
    );
    ok(
        s.write_records(fx.put("g2", None, &[("a", "v2")], T0), &fx.signer)
            .await,
        "g2",
    );
    ok(
        s.write_records(fx.delete("g3", None, &["b"], T0), &fx.signer)
            .await,
        "g3",
    );
    ok(
        s.write_records(fx.put("g4", None, &[("a", "v3")], T0), &fx.signer)
            .await,
        "g4",
    );
    let lease = ok(
        s.acquire_read_lease(AcquireLeaseInput {
            tenant_id: fx.tenant.clone(),
            collection_id: fx.collection,
            purpose: LeasePurpose::Scan,
            data_generation: Some(2),
            ttl_ms: MIN,
            now_ms: T0,
        })
        .await,
        "lease",
    );
    assert_eq!((lease.data_generation, lease.access_revision), (2, 2));

    let gc = ok(
        s.gc_record_versions(&fx.tenant, &fx.collection, T0 + 1)
            .await,
        "gc 1",
    );
    assert_eq!((gc.deleted, gc.floor), (1, 2));
    assert_eq!(
        scan_all(&*s, &fx, 2).await,
        pairs(&[("a", "v2"), ("b", "v1")])
    );
    assert_eq!(scan_all(&*s, &fx, 4).await, pairs(&[("a", "v3")]));
    expect_code(
        s.scan_records(&fx.tenant, &fx.collection, 1, None, 10)
            .await,
        StaleRevision,
        "below the floor",
    );

    // An expired lease no longer protects its generation.
    let gc = ok(
        s.gc_record_versions(&fx.tenant, &fx.collection, T0 + 2 * MIN)
            .await,
        "gc 2",
    );
    assert_eq!((gc.deleted, gc.floor), (3, 4));
    expect_code(
        s.scan_records(&fx.tenant, &fx.collection, 2, None, 10)
            .await,
        StaleRevision,
        "collected generation",
    );
    expect_code(
        s.get_records(&fx.tenant, &fx.collection, &[lid("a")], Some(3))
            .await,
        StaleRevision,
        "point read below the floor",
    );
    assert_eq!(scan_all(&*s, &fx, 4).await, pairs(&[("a", "v3")]));
    expect_code(
        s.acquire_read_lease(AcquireLeaseInput {
            tenant_id: fx.tenant.clone(),
            collection_id: fx.collection,
            purpose: LeasePurpose::Scan,
            data_generation: Some(3),
            ttl_ms: MIN,
            now_ms: T0 + 2 * MIN,
        })
        .await,
        StaleRevision,
        "lease below the floor",
    );
    let gc = ok(
        s.gc_record_versions(&fx.tenant, &fx.collection, T0 + 3 * MIN)
            .await,
        "gc 3",
    );
    assert_eq!((gc.deleted, gc.floor), (0, 4));
}

/// client_ckks_storage owner version marks: a record's owner version must be above every
/// version ever written for its id, also after the id was deleted and its versions collected
/// (before the fix the service compared only with the record at the head, and a deleted id had
/// none, so an old owner-signed record could be written back). Versions above `i64::MAX` keep
/// their order.
pub async fn owner_version_marks_survive_delete_and_gc(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let put = |req: &str, id: &str, v: u64| {
        let mut op = fx.put(req, None, &[(id, "en")], T0);
        op.request_digest = dg(&format!("owner-put|{req}|{id}|{v}"));
        for m in &mut op.mutations {
            if let RecordMutation::Put { content, .. } = m {
                content.owner_version = Some(v);
            }
        }
        op
    };
    ok(s.write_records(put("w1", "a", 10), &fx.signer).await, "v10");
    expect_code(
        s.write_records(put("w2", "a", 10), &fx.signer).await,
        StaleRevision,
        "same version again",
    );
    ok(
        s.write_records(put("w1", "a", 10), &fx.signer).await,
        "exact retry of the committed write",
    );
    ok(s.write_records(put("w3", "a", 11), &fx.signer).await, "v11");
    ok(
        s.write_records(fx.delete("d1", None, &["a"], T0), &fx.signer)
            .await,
        "delete",
    );
    ok(
        s.gc_record_versions(&fx.tenant, &fx.collection, T0 + 60 * MIN)
            .await,
        "gc",
    );
    let lookup = ok(
        s.get_records(&fx.tenant, &fx.collection, &[lid("a")], None)
            .await,
        "lookup",
    );
    assert!(lookup.found.is_empty(), "deleted");
    for (req, v) in [("w4", 10), ("w5", 11)] {
        expect_code(
            s.write_records(put(req, "a", v), &fx.signer).await,
            StaleRevision,
            "an old version after the delete",
        );
    }
    ok(s.write_records(put("w6", "a", 12), &fx.signer).await, "v12");
    // The bigint encoding keeps u64 order above i64::MAX.
    ok(
        s.write_records(put("w7", "b", u64::MAX - 1), &fx.signer)
            .await,
        "huge",
    );
    expect_code(
        s.write_records(put("w8", "b", 5), &fx.signer).await,
        StaleRevision,
        "below a huge version",
    );
    ok(
        s.write_records(put("w9", "b", u64::MAX), &fx.signer).await,
        "max",
    );
}

pub async fn read_lease_lifecycle(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    ok(
        s.write_records(fx.put("g1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "g1",
    );
    let input = |g: Option<u64>, ttl: u64, now: u64| AcquireLeaseInput {
        tenant_id: fx.tenant.clone(),
        collection_id: fx.collection,
        purpose: LeasePurpose::Scan,
        data_generation: g,
        ttl_ms: ttl,
        now_ms: now,
    };
    let l = ok(s.acquire_read_lease(input(None, MIN, T0)).await, "acquire");
    assert_eq!((l.data_generation, l.access_revision), (1, 1));
    assert_eq!(l.expires_at_ms, T0 + MIN);
    assert!(!l.released);
    let (t, c) = (&fx.tenant, &fx.collection);
    ok(s.check_read_lease(t, c, l.lease_id, T0 + 1).await, "check");
    let r = ok(
        s.renew_read_lease(t, c, l.lease_id, 2 * MIN, T0 + MIN / 2)
            .await,
        "renew",
    );
    assert_eq!(r.expires_at_ms, T0 + MIN / 2 + 2 * MIN);
    ok(
        s.check_read_lease(t, c, l.lease_id, T0 + MIN + 1).await,
        "check renewed",
    );
    ok(s.release_read_lease(t, c, l.lease_id).await, "release");
    expect_code(
        s.check_read_lease(t, c, l.lease_id, T0 + 2).await,
        LeaseFenced,
        "released",
    );
    expect_code(
        s.renew_read_lease(t, c, l.lease_id, MIN, T0 + 2).await,
        LeaseFenced,
        "renew released",
    );

    let l2 = ok(
        s.acquire_read_lease(input(Some(0), MIN, T0)).await,
        "acquire g0",
    );
    assert_eq!(l2.data_generation, 0);
    expect_code(
        s.check_read_lease(t, c, l2.lease_id, T0 + MIN).await,
        LeaseFenced,
        "expired",
    );
    expect_code(
        s.renew_read_lease(t, c, l2.lease_id, MIN, T0 + MIN).await,
        LeaseFenced,
        "renew expired",
    );
    expect_code(
        s.check_read_lease(t, c, uuid::Uuid::new_v4(), T0).await,
        LeaseFenced,
        "unknown",
    );
    expect_code(
        s.release_read_lease(t, c, l.lease_id).await,
        NotFound,
        "released leases leave no row",
    );
    expect_code(
        s.acquire_read_lease(input(None, 0, T0)).await,
        InvalidArgument,
        "zero ttl",
    );
    expect_code(
        s.acquire_read_lease(input(None, u64::MAX / 2, T0)).await,
        InvalidArgument,
        "ttl too long",
    );
    expect_code(
        s.acquire_read_lease(input(Some(2), MIN, T0)).await,
        InvalidArgument,
        "future",
    );
}

// =============================================================================================
// Nonces
// =============================================================================================

pub async fn nonce_ranges_survive_restart(b: Arc<dyn Backend>) {
    let key = kid("tenant-a/managed-dek");
    let ep = KeyEpoch(1);
    let s1 = store(&b).await;
    let w1 = ok(s1.register_writer(&key, ep).await, "writer 1");
    let w2 = ok(s1.register_writer(&key, ep).await, "writer 2");
    assert!(w2 > w1);
    let l1 = ok(s1.reserve_nonces(&key, ep, w1, 10).await, "reserve");
    let l2 = ok(s1.reserve_nonces(&key, ep, w1, 5).await, "reserve");
    let l3 = ok(s1.reserve_nonces(&key, ep, w2, 3).await, "reserve");
    assert_eq!((l1.writer_epoch, l1.next, l1.end), (w1, 0, 10));
    assert_eq!((l2.next, l2.end), (10, 15));
    assert_eq!((l3.writer_epoch, l3.next, l3.end), (w2, 0, 3));
    drop(s1);

    // A new store instance over the same database continues monotonically.
    let s2 = store(&b).await;
    let w3 = ok(s2.register_writer(&key, ep).await, "writer after restart");
    assert!(w3 > w2, "writer epochs never repeat");
    let l4 = ok(
        s2.reserve_nonces(&key, ep, w1, 1).await,
        "reserve after restart",
    );
    assert_eq!((l4.next, l4.end), (15, 16));
    let l5 = ok(
        s2.reserve_nonces(&key, ep, w3, 2).await,
        "reserve new writer",
    );
    assert_eq!((l5.next, l5.end), (0, 2));
    let u = ok(s2.nonce_usage(&key, ep).await, "usage");
    assert_eq!(u.used, 10 + 5 + 3 + 1 + 2);
    assert_eq!(u.max_writer_epoch, w3);
    expect_code(
        s2.reserve_nonces(&key, ep, 99, 1).await,
        InvalidArgument,
        "unknown writer",
    );
    assert!(
        s2.reserve_nonces(&key, ep, 99, 1)
            .await
            .is_err_and(|e| crate::is_unknown_nonce_writer(&e)),
        "an unknown writer is recognizable"
    );
    assert!(
        s2.reserve_nonces(&key, ep, w1, 0)
            .await
            .is_err_and(|e| !crate::is_unknown_nonce_writer(&e)),
        "other invalid reservations are not"
    );
    expect_code(
        s2.reserve_nonces(&key, ep, w1, 0).await,
        InvalidArgument,
        "zero count",
    );
    let other = ok(s2.register_writer(&key, KeyEpoch(2)).await, "other epoch");
    assert_eq!(other, 1, "epochs of another key epoch are independent");
}

/// `register_writer_above` skips past an epoch used outside the database (the service's nonce
/// floor after a restore) and stays monotonic for plain registrations.
pub async fn writer_epoch_above_floor(b: Arc<dyn Backend>) {
    let key = kid("tenant-a/managed-floor");
    let ep = KeyEpoch(1);
    let s = store(&b).await;
    let w1 = ok(s.register_writer(&key, ep).await, "writer 1");
    assert_eq!(w1, 1);
    let w2 = ok(s.register_writer_above(&key, ep, 10).await, "above floor");
    assert_eq!(w2, 11, "strictly above the floor");
    let w3 = ok(
        s.register_writer_above(&key, ep, 5).await,
        "floor below stored",
    );
    assert_eq!(w3, 12, "strictly above the stored maximum");
    let w4 = ok(s.register_writer(&key, ep).await, "plain");
    assert_eq!(w4, 13);
    let l = ok(s.reserve_nonces(&key, ep, w2, 4).await, "reserve");
    assert_eq!((l.writer_epoch, l.next, l.end), (11, 0, 4));
    let u = ok(s.nonce_usage(&key, ep).await, "usage");
    assert_eq!(u.max_writer_epoch, 13);
    expect_code(
        s.register_writer_above(&key, ep, u32::MAX).await,
        BudgetExceeded,
        "writer epochs exhausted",
    );
}

pub async fn nonce_budget_exhaustion(b: Arc<dyn Backend>) {
    let cfg = StoreConfig {
        nonce_limit_per_key: 100,
        max_nonce_reservation: 64,
        ..StoreConfig::default()
    };
    let key = kid("tenant-a/managed-dek");
    let ep = KeyEpoch(1);
    let s = ok(b.open(cfg.clone()).await, "open");
    let w1 = ok(s.register_writer(&key, ep).await, "writer");
    ok(s.reserve_nonces(&key, ep, w1, 60).await, "reserve 60");
    expect_code(
        s.reserve_nonces(&key, ep, w1, 65).await,
        InvalidArgument,
        "over max reservation",
    );
    expect_code(
        s.reserve_nonces(&key, ep, w1, 50).await,
        BudgetExceeded,
        "over budget",
    );
    let w2 = ok(s.register_writer(&key, ep).await, "writer 2");
    let l = ok(s.reserve_nonces(&key, ep, w2, 40).await, "fill budget");
    assert_eq!((l.next, l.end), (0, 40));
    expect_code(
        s.reserve_nonces(&key, ep, w2, 1).await,
        BudgetExceeded,
        "exhausted",
    );
    drop(s);
    let s = ok(b.open(cfg).await, "reopen");
    let w3 = ok(s.register_writer(&key, ep).await, "writer 3");
    expect_code(
        s.reserve_nonces(&key, ep, w3, 1).await,
        BudgetExceeded,
        "exhausted after restart",
    );
    let u = ok(s.nonce_usage(&key, ep).await, "usage");
    assert_eq!((u.used, u.limit), (100, 100));
}

pub async fn durable_nonce_allocator(b: Arc<dyn Backend>) {
    let key = kid("tenant-a/managed-dek");
    let ep = KeyEpoch(3);
    let s = store(&b).await;
    let a1 = DurableNonceAllocator::new(Arc::clone(&s), tokio::runtime::Handle::current());
    let l1 = ok(a1.allocate_async(&key, ep, 10).await, "allocate");
    let w = a1.writer_epoch(&key, ep).expect("writer registered");
    assert_eq!((l1.writer_epoch, l1.next, l1.end), (w, 0, 10));
    // The synchronous trait entry point (multi-threaded runtime).
    let l2 = ok(NonceAllocator::allocate(&a1, &key, ep, 5), "sync allocate");
    assert_eq!((l2.writer_epoch, l2.next, l2.end), (w, 10, 15));
    let a2 = DurableNonceAllocator::new(store(&b).await, tokio::runtime::Handle::current());
    let l3 = ok(
        a2.allocate_async(&key, ep, 1).await,
        "allocate after restart",
    );
    assert!(l3.writer_epoch > w);
    assert_eq!(l3.next, 0);
}

// =============================================================================================
// Outbox and projections
// =============================================================================================

pub async fn outbox_claims(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    ok(
        s.write_records(fx.put("g1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "g1",
    );
    ok(
        s.write_records(fx.put("g2", None, &[("b", "en")], T0), &fx.signer)
            .await,
        "g2",
    );
    let items = ok(s.claim_outbox(10, MIN, T0).await, "claim");
    let targets: Vec<OutboxKind> = items.iter().map(|i| i.kind).collect();
    assert_eq!(
        targets,
        vec![
            OutboxKind::RebuildProjection { target_revision: 1 },
            OutboxKind::RebuildProjection { target_revision: 2 }
        ]
    );
    assert!(
        items
            .iter()
            .all(|i| i.attempts == 1 && i.claimed_until_ms == T0 + MIN)
    );
    assert!(ok(s.claim_outbox(10, MIN, T0 + 1).await, "claim").is_empty());
    ok(
        s.complete_outbox(items[0].id, items[0].claim_token, T0 + 2)
            .await,
        "complete",
    );
    ok(
        s.complete_outbox(items[0].id, items[0].claim_token, T0 + 3)
            .await,
        "complete retry",
    );

    let again = ok(s.claim_outbox(10, MIN, T0 + 2 * MIN).await, "reclaim");
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].id, items[1].id);
    assert_eq!(again[0].attempts, 2);
    assert_ne!(again[0].claim_token, items[1].claim_token);
    expect_code(
        s.complete_outbox(items[1].id, items[1].claim_token, T0 + 2 * MIN)
            .await,
        LeaseFenced,
        "superseded claim",
    );
    ok(
        s.complete_outbox(again[0].id, again[0].claim_token, T0 + 2 * MIN)
            .await,
        "complete",
    );
    assert!(ok(s.claim_outbox(10, MIN, T0 + 10 * MIN).await, "claim").is_empty());
    expect_code(
        s.complete_outbox(9999, again[0].claim_token, T0).await,
        NotFound,
        "unknown row",
    );
}

pub async fn projection_generations(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (&fx.tenant, &fx.collection);
    ok(
        s.write_records(fx.put("g1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "g1",
    );
    ok(
        s.write_records(fx.put("g2", None, &[("b", "en")], T0), &fx.signer)
            .await,
        "g2",
    );
    let p1 = ok(
        s.register_projection_generation(t, c, 1, T0).await,
        "register 1",
    );
    assert_eq!(
        (p1.generation, p1.source_revision, p1.status),
        (1, 1, ProjectionStatus::Building)
    );
    expect_code(
        s.activate_projection_generation(t, c, 1, None, T0).await,
        InvalidArgument,
        "activate building",
    );
    let r = ok(s.mark_projection_ready(t, c, 1, 10).await, "ready");
    assert_eq!(
        (r.status, r.point_count),
        (ProjectionStatus::Ready, Some(10))
    );
    ok(s.mark_projection_ready(t, c, 1, 10).await, "ready retry");
    expect_code(
        s.mark_projection_ready(t, c, 1, 11).await,
        InvalidArgument,
        "ready changed",
    );
    expect_code(
        s.activate_projection_generation(t, c, 1, Some(5), T0).await,
        StaleRevision,
        "bad expected",
    );
    let a = ok(
        s.activate_projection_generation(t, c, 1, None, T0).await,
        "activate 1",
    );
    assert_eq!(a.status, ProjectionStatus::Active);
    ok(
        s.activate_projection_generation(t, c, 1, None, T0).await,
        "activate retry",
    );

    let p2 = ok(
        s.register_projection_generation(t, c, 2, T0).await,
        "register 2",
    );
    assert_eq!(p2.generation, 2);
    ok(s.mark_projection_ready(t, c, 2, 12).await, "ready 2");
    expect_code(
        s.activate_projection_generation(t, c, 2, None, T0).await,
        StaleRevision,
        "lost CAS",
    );
    ok(
        s.activate_projection_generation(t, c, 2, Some(1), T0).await,
        "activate 2",
    );
    let meta = ok(s.get_collection_meta(t, c).await, "meta");
    assert_eq!(meta.active_projection_generation, Some(2));

    let p3 = ok(
        s.register_projection_generation(t, c, 1, T0).await,
        "register 3 (old source)",
    );
    ok(
        s.mark_projection_ready(t, c, p3.generation, 10).await,
        "ready 3",
    );
    expect_code(
        s.activate_projection_generation(t, c, p3.generation, Some(2), T0)
            .await,
        StaleRevision,
        "older source revision",
    );
    expect_code(
        s.activate_projection_generation(t, c, 1, Some(2), T0).await,
        InvalidArgument,
        "retired",
    );

    let lease = ok(
        s.acquire_read_lease(AcquireLeaseInput {
            tenant_id: t.clone(),
            collection_id: *c,
            purpose: LeasePurpose::Projection { generation: 1 },
            data_generation: Some(1),
            ttl_ms: MIN,
            now_ms: T0,
        })
        .await,
        "projection lease",
    );
    assert!(
        ok(
            s.droppable_projection_generations(t, c, T0).await,
            "droppable"
        )
        .is_empty()
    );
    expect_code(
        s.mark_projection_dropped(t, c, 1, T0).await,
        Unavailable,
        "drop leased",
    );
    expect_code(
        s.begin_drop_projection(t, c, 1, T0).await,
        Unavailable,
        "claim leased",
    );
    ok(s.release_read_lease(t, c, lease.lease_id).await, "release");
    let d = ok(
        s.droppable_projection_generations(t, c, T0).await,
        "droppable",
    );
    assert_eq!(d.iter().map(|g| g.generation).collect::<Vec<_>>(), vec![1]);
    // Claimed for deletion: a search racing the drop can no longer lease the generation.
    ok(s.begin_drop_projection(t, c, 1, T0).await, "claim");
    ok(s.begin_drop_projection(t, c, 1, T0).await, "claim retry");
    expect_code(
        s.acquire_read_lease(AcquireLeaseInput {
            tenant_id: t.clone(),
            collection_id: *c,
            purpose: LeasePurpose::Projection { generation: 1 },
            data_generation: Some(1),
            ttl_ms: MIN,
            now_ms: T0,
        })
        .await,
        Unavailable,
        "lease on a dropping generation",
    );
    ok(s.mark_projection_dropped(t, c, 1, T0).await, "drop");
    ok(s.mark_projection_dropped(t, c, 1, T0).await, "drop retry");
    let list = ok(s.list_projection_generations(t, c).await, "list");
    let st: Vec<(u64, ProjectionStatus)> = list.iter().map(|g| (g.generation, g.status)).collect();
    // Listing returns live generations only; a dropped one is still found by key.
    assert_eq!(
        st,
        vec![(2, ProjectionStatus::Active), (3, ProjectionStatus::Ready)]
    );
    assert_eq!(
        ok(s.get_projection_generation(t, c, 1).await, "get dropped").map(|g| g.status),
        Some(ProjectionStatus::Dropped)
    );
    assert_eq!(
        ok(s.get_projection_generation(t, c, 7).await, "get missing"),
        None
    );
    expect_code(
        s.register_projection_generation(t, c, 99, T0).await,
        InvalidArgument,
        "future source",
    );
    let pfx = PrivateFixture::create(&*s).await;
    expect_code(
        s.register_projection_generation(&pfx.tenant, &pfx.collection, 0, T0)
            .await,
        UnsupportedCapability,
        "ids_hidden projection",
    );
}

/// Deleting a collection claims its projection generations for dropping in the same step; an
/// exact retry of the delete is answered again; once every generation is dropped and the
/// retention has passed, the purge removes the collection's data and keeps the tombstone.
pub async fn delete_lifecycle_and_purge(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (&fx.tenant, &fx.collection);
    ok(
        s.write_records(fx.put("d1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "write",
    );
    ok(s.register_projection_generation(t, c, 1, T0).await, "g1");
    ok(s.mark_projection_ready(t, c, 1, 1).await, "ready 1");
    ok(
        s.activate_projection_generation(t, c, 1, None, T0).await,
        "activate 1",
    );
    ok(s.register_projection_generation(t, c, 1, T0).await, "g2");
    ok(
        s.acquire_read_lease(AcquireLeaseInput {
            tenant_id: t.clone(),
            collection_id: *c,
            purpose: LeasePurpose::Projection { generation: 1 },
            data_generation: Some(1),
            ttl_ms: MIN,
            now_ms: T0,
        })
        .await,
        "lease",
    );

    let del = ok(
        s.delete_collection(t, c, &rid("delete-1"), T0 + 1).await,
        "delete",
    );
    assert_eq!(
        (del.status, del.replayed, del.pending_generations.clone()),
        (CollectionStatus::Deleted, false, vec![1, 2])
    );
    let again = ok(
        s.delete_collection(t, c, &rid("delete-1"), T0 + 2).await,
        "delete retry",
    );
    assert_eq!(
        (again.status, again.replayed, again.pending_generations),
        (CollectionStatus::Deleted, true, vec![1, 2])
    );
    expect_code(
        s.delete_collection(t, c, &rid("delete-2"), T0 + 2).await,
        NotFound,
        "another delete",
    );
    expect_code(
        s.set_collection_status(t, c, CollectionStatus::Deleted, T0 + 2)
            .await,
        NotFound,
        "status delete of a deleted collection",
    );
    expect_code(s.get_collection(t, c).await, NotFound, "get");
    let key = CollectionKey {
        tenant_id: t.clone(),
        collection_id: *c,
    };
    assert!(ok(s.list_deleted_collections(None, 100).await, "list deleted").contains(&key));
    let owner = ok(s.projection_generation_owner(c, 1).await, "owner").expect("owner");
    assert_eq!(
        (
            &owner.tenant_id,
            owner.deleted,
            owner.active,
            owner.generation.map(|g| g.status)
        ),
        (t, true, None, Some(ProjectionStatus::Dropping))
    );
    assert_eq!(
        ok(
            s.projection_generation_owner(&CollectionId::new_random(), 1)
                .await,
            "unknown owner"
        ),
        None
    );

    let retention = Retention {
        history_ms: 60 * MIN,
    };
    let later = T0 + 1 + retention.history_ms;
    assert_eq!(
        ok(
            s.purge_deleted_collection(t, c, retention, later).await,
            "purge with live generations"
        ),
        PurgeReport::default()
    );
    ok(s.mark_projection_dropped(t, c, 1, T0 + 3).await, "drop 1");
    ok(s.mark_projection_dropped(t, c, 2, T0 + 3).await, "drop 2");
    assert!(ok(s.list_projection_generations(t, c).await, "live after drop").is_empty());
    assert_eq!(
        ok(
            s.purge_deleted_collection(t, c, retention, later - 1).await,
            "purge before retention"
        ),
        PurgeReport::default()
    );
    let mut rows = 0;
    for _ in 0..100 {
        let r = ok(
            s.purge_deleted_collection(t, c, retention, later).await,
            "purge",
        );
        rows += r.rows;
        if r.purged {
            break;
        }
    }
    assert!(rows > 0, "purged rows");
    assert_eq!(
        ok(
            s.purge_deleted_collection(t, c, retention, later).await,
            "purge again"
        ),
        PurgeReport {
            rows: 0,
            purged: true
        }
    );
    assert!(!ok(s.list_deleted_collections(None, 100).await, "list deleted").contains(&key));
    let owner = ok(s.projection_generation_owner(c, 1).await, "owner").expect("tombstone");
    assert!(owner.deleted && owner.generation.is_none());
    // The id stays taken.
    expect_code(
        s.create_collection(fx.create_input()).await,
        AlreadyExists,
        "recreate",
    );

    // An administrative delete has the same effects; deleted collections are listed in
    // (tenant, collection) order, one page after the other.
    let fx2 = ManagedFixture::create(&*s).await;
    ok(
        s.register_projection_generation(&fx2.tenant, &fx2.collection, 0, T0)
            .await,
        "fx2 g1",
    );
    let fx3 = ManagedFixture::create(&*s).await;
    for f in [&fx2, &fx3] {
        ok(
            s.set_collection_status(&f.tenant, &f.collection, CollectionStatus::Deleted, T0)
                .await,
            "status delete",
        );
    }
    let st: Vec<ProjectionStatus> = ok(
        s.list_projection_generations(&fx2.tenant, &fx2.collection)
            .await,
        "fx2 gens",
    )
    .iter()
    .map(|g| g.status)
    .collect();
    assert_eq!(st, vec![ProjectionStatus::Dropping]);
    let mut want: Vec<CollectionKey> = [&fx2, &fx3]
        .iter()
        .map(|f| CollectionKey {
            tenant_id: f.tenant.clone(),
            collection_id: f.collection,
        })
        .collect();
    want.sort();
    let first = ok(s.list_deleted_collections(None, 1).await, "page 1");
    let second = ok(
        s.list_deleted_collections(first.last().cloned(), 10).await,
        "page 2",
    );
    assert_eq!(first, want[..1].to_vec());
    assert_eq!(second, want[1..].to_vec());
}

/// A `building` or `ready` generation below the active one lost its build (or its builder
/// died): it is droppable like a retired one, unless a live projection lease holds it.
pub async fn losing_builds_are_droppable(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (&fx.tenant, &fx.collection);
    ok(
        s.write_records(fx.put("l1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "write",
    );
    ok(
        s.register_projection_generation(t, c, 1, T0).await,
        "g1 building",
    );
    ok(s.register_projection_generation(t, c, 1, T0).await, "g2");
    ok(s.mark_projection_ready(t, c, 2, 1).await, "g2 ready");
    ok(s.register_projection_generation(t, c, 1, T0).await, "g3");
    ok(s.mark_projection_ready(t, c, 3, 1).await, "g3 ready");
    let gens = |v: Vec<ProjectionGeneration>| v.iter().map(|g| g.generation).collect::<Vec<_>>();
    // Nothing is active yet: no build has lost.
    assert!(ok(s.droppable_projection_generations(t, c, T0).await, "none").is_empty());
    ok(
        s.activate_projection_generation(t, c, 3, None, T0).await,
        "activate 3",
    );
    ok(
        s.register_projection_generation(t, c, 1, T0).await,
        "g4 building",
    );
    assert_eq!(
        gens(ok(
            s.droppable_projection_generations(t, c, T0).await,
            "losers"
        )),
        vec![1, 2]
    );
    let lease = ok(
        s.acquire_read_lease(AcquireLeaseInput {
            tenant_id: t.clone(),
            collection_id: *c,
            purpose: LeasePurpose::Projection { generation: 2 },
            data_generation: Some(1),
            ttl_ms: MIN,
            now_ms: T0,
        })
        .await,
        "lease on a loser",
    );
    assert_eq!(
        gens(ok(
            s.droppable_projection_generations(t, c, T0).await,
            "leased"
        )),
        vec![1]
    );
    expect_code(
        s.begin_drop_projection(t, c, 2, T0).await,
        Unavailable,
        "leased loser",
    );
    expect_code(
        s.begin_drop_projection(t, c, 4, T0).await,
        Unavailable,
        "newer build",
    );
    ok(s.begin_drop_projection(t, c, 1, T0).await, "claim loser");
    ok(s.mark_projection_dropped(t, c, 1, T0).await, "drop loser");
    ok(s.release_read_lease(t, c, lease.lease_id).await, "release");
    ok(
        s.mark_projection_dropped(t, c, 2, T0).await,
        "drop ready loser",
    );
    let live: Vec<(u64, ProjectionStatus)> = ok(s.list_projection_generations(t, c).await, "list")
        .iter()
        .map(|g| (g.generation, g.status))
        .collect();
    assert_eq!(
        live,
        vec![
            (3, ProjectionStatus::Active),
            (4, ProjectionStatus::Building)
        ]
    );
}

// =============================================================================================
// Private: genesis
// =============================================================================================

pub async fn genesis_via_staged_chunks(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::create(&*s).await;
    let grant = fx.open(&*s, SessionKind::Genesis, T0).await;
    assert_eq!(grant.kind, SessionKind::Genesis);
    assert_eq!(grant.baseline_revision, 0);
    assert!(grant.baseline_roots.is_empty() && grant.recorded_windows.is_empty());
    assert_eq!(grant.original_commit_digest, None);
    assert_eq!(grant.expires_at_unix_ms, T0 + 10 * MIN);
    let pc = fx.plan_genesis(&grant, "genesis", 1);

    let prep = ok(
        s.prepare_commit(fx.prepare_input(&pc, T0 + 1)).await,
        "prepare",
    );
    assert_eq!(prep.status, OperationStatus::Prepared);
    assert_eq!(prep.operation, Operation::PrivateBulkLoad);
    assert_eq!(prep.prepared_binding.as_ref(), Some(&pc.binding));
    assert_eq!(
        ok(
            s.prepare_commit(fx.prepare_input(&pc, T0 + 1)).await,
            "prepare retry"
        ),
        prep
    );
    let mut other = pc.clone();
    other.binding.checkpoint_commitment = dg("other");
    expect_code(
        s.prepare_commit(fx.prepare_input(&other, T0 + 1)).await,
        ReplayConflict,
        "second prepare with another commit",
    );

    let hnsw = idx("hnsw");
    let result = idx("result");
    let full = fx.stage_input(&pc, &hnsw, 0, T0 + 2);
    let mut c0 = full.clone();
    c0.buckets.truncate(3);
    let mut c1 = full.clone();
    c1.chunk_seq = 1;
    c1.buckets.drain(..3);
    let r = ok(s.stage_buckets(c0.clone()).await, "stage chunk 0");
    assert_eq!((r.chunk_seq, r.staged_buckets), (0, 3));
    assert_eq!(
        ok(s.stage_buckets(c0.clone()).await, "stage retry").staged_buckets,
        3
    );
    let mut c0x = c0.clone();
    c0x.buckets[0].ciphertext[0] ^= 1;
    expect_code(s.stage_buckets(c0x).await, ReplayConflict, "chunk changed");
    assert_eq!(
        ok(s.stage_buckets(c1).await, "stage chunk 1").staged_buckets,
        7
    );
    let c2 = fx.stage_input(&pc, &result, 2, T0 + 2);
    assert_eq!(
        ok(s.stage_buckets(c2).await, "stage chunk 2").staged_buckets,
        14
    );

    // Staged buckets are invisible until commit.
    assert_eq!(head_of(&*s, &fx.tenant, &fx.collection).await, fx.head);
    expect_code(
        s.read_buckets(&fx.tenant, &fx.collection, &hnsw, 1, &[0])
            .await,
        InvalidArgument,
        "read above head",
    );

    let input = fx.commit_input(&pc, false, T0 + 3);
    let digest = input.request_digest;
    let r = ok(s.commit_private(input, &fx.signer).await, "commit");
    sign::verify_receipt(&fx.signer.key_ref(), &r).expect("receipt signature");
    assert_eq!(r.receipt.status, OperationStatus::Committed);
    assert_eq!(r.receipt.operation, Operation::PrivateBulkLoad);
    assert_eq!(
        (r.receipt.data_generation, r.receipt.access_revision),
        (1, 1)
    );
    assert_eq!(r.receipt.root_set, pc.new_head.root_set);
    assert_eq!(r.receipt.request_digest, digest);
    assert_eq!(
        r.receipt.checkpoint_commitment,
        Some(pc.binding.checkpoint_commitment)
    );
    fx.apply(&pc);
    let view = ok(s.get_collection(&fx.tenant, &fx.collection).await, "get");
    assert_eq!(view.head.head, fx.head);
    sign::verify_signed_head(&fx.owner.key_ref(), &view.head).expect("owner head");

    for l in &fx.layouts {
        let ids: Vec<u64> = (0..l.params.bucket_count()).collect();
        let got = ok(
            s.read_buckets(&fx.tenant, &fx.collection, &l.index, 1, &ids)
                .await,
            "read",
        );
        let want: Vec<BucketWire> = fx.model[&l.index].values().cloned().collect();
        assert_eq!(
            got.iter().map(StoredBucket::to_wire).collect::<Vec<_>>(),
            want
        );
        let root = view.head.head.root(&l.index).copied().expect("root");
        assert_eq!(got[0].node_hash, root, "bucket 0 carries the root hash");
    }
    let op = ok(
        s.get_operation(&fx.tenant, &fx.collection, &rid("genesis"))
            .await,
        "op",
    )
    .expect("op");
    assert_eq!(op.status, OperationStatus::Committed);
    assert_eq!(op.receipt, Some(r));
    assert_eq!(
        session_of(&*s, &fx, &grant.session_id).await.status,
        SessionStatus::Committed
    );
}

pub async fn genesis_inline_and_retry(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::create(&*s).await;
    let grant = fx.open(&*s, SessionKind::Genesis, T0).await;
    // Missing bucket.
    let mut short = fx.plan_genesis(&grant, "genesis", 1);
    short.buckets.pop();
    expect_code(
        s.commit_private(fx.commit_input(&short, true, T0 + 1), &fx.signer)
            .await,
        IntegrityViolation,
        "incomplete bulk load",
    );
    let pc = fx.plan_genesis(&grant, "genesis", 1);
    let input = fx.commit_input(&pc, true, T0 + 1);
    let r1 = ok(s.commit_private(input.clone(), &fx.signer).await, "commit");
    // Exact retry, even long after the session expired and from a new handle.
    let s2 = store(&b).await;
    let mut retry = input.clone();
    retry.now_ms = T0 + 60 * MIN;
    assert_eq!(ok(s2.commit_private(retry, &fx.signer).await, "retry"), r1);
    let mut changed = input.clone();
    changed.request_digest = dg("changed");
    expect_code(
        s2.commit_private(changed, &fx.signer).await,
        ReplayConflict,
        "changed digest",
    );
    fx.apply(&pc);
    assert_eq!(head_of(&*s2, &fx.tenant, &fx.collection).await, fx.head);
    expect_code(
        s2.open_session(fx.open_input(SessionKind::Genesis, T0 + 2))
            .await,
        StaleRevision,
        "second genesis",
    );
    let g = fx.open(&*s2, SessionKind::Search, T0 + 2).await;
    assert_eq!(g.baseline_revision, 1);
    assert_eq!(g.baseline_roots, fx.head.root_set);
}

// =============================================================================================
// Private: sessions and windows
// =============================================================================================

pub async fn one_active_session_and_fences(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let mut bad_key = fx.open_input(SessionKind::Search, now);
    bad_key.owner_key_id = kid("tenant-a/unknown");
    expect_code(
        s.open_session(bad_key).await,
        InvalidArgument,
        "unknown owner key",
    );

    let g1 = fx.open(&*s, SessionKind::Search, now).await;
    expect_code(
        s.open_session(fx.open_input(SessionKind::Search, now))
            .await,
        LeaseFenced,
        "second open",
    );
    expect_code(
        s.open_session(fx.open_input(SessionKind::Genesis, now))
            .await,
        LeaseFenced,
        "second open (genesis)",
    );
    expect_code(
        s.record_read_window(fx.window_input(g1.session_id, FenceToken(g1.fence.0 + 7), 0, now))
            .await,
        LeaseFenced,
        "wrong fence",
    );
    expect_code(
        s.renew_session(&t, &c, &g1.session_id, FenceToken(g1.fence.0 + 7), MIN, now)
            .await,
        LeaseFenced,
        "renew with wrong fence",
    );
    let renewed = ok(
        s.renew_session(&t, &c, &g1.session_id, g1.fence, 20 * MIN, now)
            .await,
        "renew",
    );
    assert_eq!(renewed.expires_at_ms, now + 20 * MIN);
    ok(
        s.abort_session(&t, &c, &g1.session_id, g1.fence, now, &fx.signer)
            .await,
        "abort",
    );
    expect_code(
        s.record_read_window(fx.window_input(g1.session_id, g1.fence, 0, now))
            .await,
        LeaseFenced,
        "aborted session",
    );

    let g2 = fx.open(&*s, SessionKind::Search, now).await;
    assert!(g2.fence.0 > g1.fence.0 && g2.lease_generation > g1.lease_generation);
    expect_code(
        s.record_read_window(fx.window_input(g2.session_id, g1.fence, 0, now))
            .await,
        LeaseFenced,
        "old fence on new session",
    );
    let windows = fx.record(&*s, &g2, 0..WINDOWS, now).await;
    // The old session cannot commit (its plan is otherwise valid against the head).
    let stale_windows: Vec<RecordedWindow> = (0..WINDOWS)
        .map(|q| fx.expected_window(g1.session_id, q))
        .collect();
    let old = fx.plan_search(&g1, "old", &stale_windows, None, 3);
    expect_code(
        s.commit_private(fx.commit_input(&old, true, now), &fx.signer)
            .await,
        LeaseFenced,
        "commit by an old session",
    );
    let pc = fx.plan_search(&g2, "s2", &windows, None, 2);
    ok(
        s.commit_private(fx.commit_input(&pc, true, now + 1), &fx.signer)
            .await,
        "commit",
    );
    fx.apply(&pc);

    // A session that timed out without reads is fenced by the next open.
    let g3 = fx.open(&*s, SessionKind::Search, now + MIN).await;
    let later = now + 12 * MIN;
    let g4 = fx.open(&*s, SessionKind::Search, later).await;
    assert!(g4.fence.0 > g3.fence.0);
    assert_eq!(
        session_of(&*s, &fx, &g3.session_id).await.status,
        SessionStatus::Expired
    );
    expect_code(
        s.record_read_window(fx.window_input(g3.session_id, g3.fence, 0, later))
            .await,
        LeaseFenced,
        "expired session record",
    );
    let w3: Vec<RecordedWindow> = (0..WINDOWS)
        .map(|q| fx.expected_window(g3.session_id, q))
        .collect();
    let p3 = fx.plan_search(&g3, "g3", &w3, None, 3);
    expect_code(
        s.commit_private(fx.commit_input(&p3, true, later), &fx.signer)
            .await,
        LeaseFenced,
        "expired session commit",
    );
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    let meta = ok(s.get_collection_meta(&t, &c).await, "meta");
    assert_eq!(meta.fence, g4.fence.0);
    assert_eq!(meta.lease_generation, g4.lease_generation);
}

pub async fn abort_rules(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    fx.record(&*s, &g, 0..1, now).await;
    expect_code(
        s.abort_session(&t, &c, &g.session_id, g.fence, now, &fx.signer)
            .await,
        RecoveryRequired,
        "abort after reads",
    );
    assert_eq!(
        session_of(&*s, &fx, &g.session_id).await.status,
        SessionStatus::Open
    );
    let mut windows = vec![fx.expected_window(g.session_id, 0)];
    windows.extend(fx.record(&*s, &g, 1..WINDOWS, now).await);
    let pc = fx.plan_search(&g, "s1", &windows, None, 2);
    ok(
        s.commit_private(fx.commit_input(&pc, true, now), &fx.signer)
            .await,
        "complete",
    );
    fx.apply(&pc);

    let g2 = fx.open(&*s, SessionKind::Search, now).await;
    let w2: Vec<RecordedWindow> = (0..WINDOWS)
        .map(|q| fx.expected_window(g2.session_id, q))
        .collect();
    let p2 = fx.plan_search(&g2, "s2", &w2, None, 2);
    ok(
        s.prepare_commit(fx.prepare_input(&p2, now)).await,
        "prepare",
    );
    expect_code(
        s.abort_session(&t, &c, &g2.session_id, FenceToken(1), now, &fx.signer)
            .await,
        LeaseFenced,
        "abort with wrong fence",
    );
    expect_code(
        s.abort_session(&t, &c, &SessionId::new_random(), g2.fence, now, &fx.signer)
            .await,
        NotFound,
        "abort unknown",
    );
    ok(
        s.abort_session(&t, &c, &g2.session_id, g2.fence, now, &fx.signer)
            .await,
        "abort",
    );
    let op = ok(s.get_operation(&t, &c, &rid("s2")).await, "op").expect("op");
    assert_eq!(op.status, OperationStatus::Aborted);
    let receipt = op.receipt.expect("abort receipt");
    assert_eq!(receipt.receipt.status, OperationStatus::Aborted);
    assert_eq!(receipt.receipt.access_revision, fx.head.access_revision);
    sign::verify_receipt(&fx.signer.key_ref(), &receipt).expect("abort receipt signature");
    assert_eq!(
        session_of(&*s, &fx, &g2.session_id).await.status,
        SessionStatus::Aborted
    );
    expect_code(
        s.commit_private(fx.commit_input(&p2, true, now), &fx.signer)
            .await,
        InvalidArgument,
        "commit of an aborted operation",
    );
    expect_code(
        s.ack_operation(
            &t,
            &c,
            &PrivateFixture::request_digest(&p2.binding),
            Some(dg("x")),
            now,
        )
        .await,
        InvalidArgument,
        "ack of an aborted operation",
    );
    assert_eq!(head_of(&*s, &t, &c).await, fx.head);
}

/// Lease renewal by progress: every accepted read window (exact retries included) restarts
/// the session's lease for its own TTL, so a long search outlives its first lease while it
/// makes progress; a session still expires one TTL after its last request.
pub async fn reads_renew_the_session_lease(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    assert_eq!(g.expires_at_unix_ms, now + 10 * MIN);
    let input = |seq: u32, at: u64| fx.window_input(g.session_id, g.fence, seq, at);
    ok(
        s.record_read_window(input(0, now + 9 * MIN)).await,
        "window 0",
    );
    let rec = ok(s.get_session(&t, &c, &g.session_id).await, "session");
    assert_eq!(rec.expires_at_ms, now + 19 * MIN);
    // Past the first lease, inside the renewed one.
    ok(
        s.record_read_window(input(1, now + 15 * MIN)).await,
        "window 1",
    );
    // An exact retry renews as well.
    ok(
        s.record_read_window(input(1, now + 24 * MIN)).await,
        "window 1 retry",
    );
    let rec = ok(s.get_session(&t, &c, &g.session_id).await, "session");
    assert_eq!(rec.expires_at_ms, now + 34 * MIN);
    // Without progress the session expires one TTL after its last request.
    expect_code(
        s.record_read_window(input(2, now + 34 * MIN)).await,
        LeaseFenced,
        "expired after the renewed lease",
    );
}

pub async fn window_idempotency_and_shape(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    let input = |seq: u32| fx.window_input(g.session_id, g.fence, seq, now);
    let r0 = ok(s.record_read_window(input(0)).await, "record 0");
    assert!(!r0.repeated);
    assert_eq!(r0.window, fx.expected_window(g.session_id, 0));
    assert_eq!(r0.baseline_revision, 1);
    assert_eq!(r0.incarnation_id, fx.head.incarnation_id);
    let again = ok(s.record_read_window(input(0)).await, "record 0 again");
    assert!(again.repeated);
    assert_eq!(again.window, r0.window);

    let mut changed = input(0);
    changed.leaves = vec![2, 3];
    expect_code(
        s.record_read_window(changed).await,
        ReplayConflict,
        "seq 0 changed",
    );
    expect_code(
        s.record_read_window(input(2)).await,
        InvalidArgument,
        "out of order",
    );
    let mut wrong_index = input(1);
    wrong_index.index = idx("result");
    expect_code(
        s.record_read_window(wrong_index).await,
        InvalidArgument,
        "wrong index",
    );
    let mut unknown_index = input(1);
    unknown_index.index = idx("other");
    expect_code(
        s.record_read_window(unknown_index).await,
        InvalidArgument,
        "unknown index",
    );
    let mut too_many = input(1);
    too_many.leaves = vec![0, 1, 2];
    expect_code(
        s.record_read_window(too_many).await,
        InvalidArgument,
        "too many leaves",
    );
    let mut too_few = input(1);
    too_few.leaves = vec![0];
    expect_code(
        s.record_read_window(too_few).await,
        InvalidArgument,
        "too few leaves",
    );
    let mut out_of_range = input(1);
    out_of_range.leaves = vec![0, 4];
    expect_code(
        s.record_read_window(out_of_range).await,
        InvalidArgument,
        "leaf out of range",
    );
    ok(s.record_read_window(input(1)).await, "record 1");
    ok(s.record_read_window(input(2)).await, "record 2");
    let mut beyond = input(3);
    beyond.index = idx("result");
    expect_code(
        s.record_read_window(beyond).await,
        BudgetExceeded,
        "beyond the budget",
    );

    let sess = session_of(&*s, &fx, &g.session_id).await;
    assert_eq!(sess.windows.len(), 3);
    assert_eq!(sess.new_window_count(), 3);
    let seqs: Vec<u32> = sess.windows.iter().map(|w| w.window.seq).collect();
    assert_eq!(seqs, vec![0, 1, 2]);
    assert!(sess.windows.iter().all(|w| !w.replay));

    // Genesis sessions read nothing; managed collections have no sessions.
    let fresh = PrivateFixture::create(&*s).await;
    let gg = fresh.open(&*s, SessionKind::Genesis, now).await;
    expect_code(
        s.record_read_window(fresh.window_input(gg.session_id, gg.fence, 0, now))
            .await,
        BudgetExceeded,
        "genesis window",
    );
    let mfx = ManagedFixture::create(&*s).await;
    let mut managed = fx.open_input(SessionKind::Search, now);
    managed.collection_id = mfx.collection;
    expect_code(
        s.open_session(managed).await,
        UnsupportedCapability,
        "managed session",
    );
}

pub async fn load_window_verifies_against_head(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    fx.search(&*s, "s1", T0 + MIN).await;
    let g = fx.open(&*s, SessionKind::Search, T0 + 2 * MIN).await;
    assert_eq!(g.baseline_revision, 2);
    let windows = fx.record(&*s, &g, 0..WINDOWS, T0 + 2 * MIN).await;
    // Buckets already served by an earlier window of the same index are elided; the rest
    // of each union is filled in from what was served before and must verify.
    let mut served: std::collections::BTreeMap<_, std::collections::BTreeMap<u64, BucketWire>> =
        std::collections::BTreeMap::new();
    let mut elided = 0usize;
    for w in &windows {
        let resp = ok(
            s.load_window(&fx.tenant, &fx.collection, &g.session_id, w.seq)
                .await,
            "load window",
        );
        assert_eq!(resp.baseline_revision, 2);
        assert_eq!(resp.window_digest, w.window_digest);
        assert_eq!(resp.index, w.index);
        let l = fx.layout(&w.index);
        let root = fx.head.root(&w.index).copied().expect("root");
        let union = merkle::union_of_paths(&w.leaves, l.params.tree_height).expect("union");
        let seen = served.entry(w.index.clone()).or_default();
        let fresh: Vec<u64> = union
            .iter()
            .copied()
            .filter(|b| !seen.contains_key(b))
            .collect();
        let sent: Vec<u64> = resp.buckets.iter().map(|b| b.bucket_id).collect();
        assert_eq!(sent, fresh, "exactly the buckets not served before");
        elided += union.len() - fresh.len();
        for bw in &resp.buckets {
            assert_eq!(&fx.model[&w.index][&bw.bucket_id], bw, "bucket content");
            seen.insert(bw.bucket_id, bw.clone());
        }
        let full: Vec<BucketWire> = union.iter().map(|b| seen[b].clone()).collect();
        merkle::verify_window(
            &w.index,
            l.params.tree_height,
            &w.leaves,
            &full,
            &resp.frontier,
            &root,
        )
        .expect("window verifies against the head root");
    }
    assert!(elided > 0, "later windows elide buckets already served");
    expect_code(
        s.load_window(&fx.tenant, &fx.collection, &g.session_id, 7)
            .await,
        NotFound,
        "unrecorded window",
    );
    let hnsw = idx("hnsw");
    let h = ok(
        s.node_hashes(&fx.tenant, &fx.collection, &hnsw, 2, &[0, 3])
            .await,
        "node hashes",
    );
    assert_eq!(h[0], (0, *fx.head.root(&hnsw).expect("root")));
    assert_eq!(h[1].0, 3);
    // Older revisions stay readable until collected.
    let old = ok(
        s.read_buckets(&fx.tenant, &fx.collection, &hnsw, 1, &[0])
            .await,
        "old version",
    );
    assert_eq!(old[0].write_revision, 1);
}

// =============================================================================================
// Private: commits
// =============================================================================================

pub async fn search_commit_and_retry(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    let windows = fx.record(&*s, &g, 0..WINDOWS, now).await;
    let pc = fx.plan_search(&g, "s1", &windows, None, 2);
    let input = fx.commit_input(&pc, true, now + 1);
    let r = ok(s.commit_private(input.clone(), &fx.signer).await, "commit");
    assert_eq!(r.receipt.operation, Operation::PrivateCommit);
    assert_eq!(
        (r.receipt.data_generation, r.receipt.access_revision),
        (1, 2)
    );
    assert_eq!(r.receipt.root_set, pc.binding.new_root_set);
    fx.apply(&pc);
    let view = ok(s.get_collection(&fx.tenant, &fx.collection).await, "get");
    assert_eq!(view.head.head, fx.head);
    sign::verify_signed_head(&fx.owner.key_ref(), &view.head).expect("owner head");
    assert_eq!(
        ok(s.commit_private(input.clone(), &fx.signer).await, "retry"),
        r
    );
    let mut changed = input;
    changed.request_digest = dg("changed");
    expect_code(
        s.commit_private(changed, &fx.signer).await,
        ReplayConflict,
        "changed digest",
    );
    assert_eq!(
        session_of(&*s, &fx, &g.session_id).await.status,
        SessionStatus::Committed
    );

    // Untouched buckets keep their old version; touched ones are at revision 2.
    let result = idx("result");
    let untouched = ok(
        s.read_buckets(&fx.tenant, &fx.collection, &result, 2, &[3, 6])
            .await,
        "untouched",
    );
    assert!(untouched.iter().all(|b| b.write_revision == 1));
    let touched = ok(
        s.read_buckets(&fx.tenant, &fx.collection, &result, 2, &[0, 1, 2, 4, 5])
            .await,
        "touched",
    );
    assert!(touched.iter().all(|b| b.write_revision == 2));
    // The next search builds on the new head.
    fx.search(&*s, "s2", now + 2).await;
    assert_eq!(head_of(&*s, &fx.tenant, &fx.collection).await, fx.head);
}

pub async fn commit_validations_leave_no_partial_state(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    let windows = fx.record(&*s, &g, 0..WINDOWS, now).await;
    let base = fx.plan_search(&g, "s1", &windows, None, 2);
    let head_before = head_of(&*s, &t, &c).await;

    type Tamper = Box<dyn Fn(&mut PlannedCommit) + Send + Sync>;
    let result = idx("result");
    let extra = BucketWire {
        bucket_id: 3,
        write_revision: 2,
        ciphertext: base
            .buckets
            .last()
            .expect("bucket")
            .bucket
            .ciphertext
            .clone(),
    };
    let cases: Vec<(&str, Tamper, ErrorCode)> = vec![
        (
            "wrong old revision",
            Box::new(|p: &mut PlannedCommit| p.binding.old_access_revision = 0),
            StaleRevision,
        ),
        (
            "wrong old roots",
            Box::new(|p: &mut PlannedCommit| p.binding.old_root_set[0].root = dg("x")),
            StaleRevision,
        ),
        (
            "wrong new revision",
            Box::new(|p: &mut PlannedCommit| p.binding.new_access_revision = 3),
            InvalidArgument,
        ),
        (
            "data generation changed",
            Box::new(|p: &mut PlannedCommit| p.binding.new_data_generation = 2),
            InvalidArgument,
        ),
        (
            "transcript digest",
            Box::new(|p: &mut PlannedCommit| p.binding.read_transcript_digest = dg("t")),
            IntegrityViolation,
        ),
        (
            "writeback missing a bucket",
            Box::new(|p: &mut PlannedCommit| {
                p.buckets.pop();
            }),
            IntegrityViolation,
        ),
        (
            "writeback outside the read paths",
            Box::new(move |p: &mut PlannedCommit| {
                p.buckets.push(IndexedBucket {
                    index: result.clone(),
                    bucket: extra.clone(),
                })
            }),
            IntegrityViolation,
        ),
        (
            "wrong write revision",
            Box::new(|p: &mut PlannedCommit| p.buckets[0].bucket.write_revision = 3),
            InvalidArgument,
        ),
        (
            "wrong ciphertext size",
            Box::new(|p: &mut PlannedCommit| p.buckets[0].bucket.ciphertext.push(0)),
            InvalidArgument,
        ),
        (
            "writeback digest",
            Box::new(|p: &mut PlannedCommit| p.binding.writeback_digest = dg("w")),
            IntegrityViolation,
        ),
        (
            "wrong root",
            Box::new(|p: &mut PlannedCommit| {
                p.binding.new_root_set[1].root = dg("r");
                p.new_head.root_set[1].root = dg("r");
            }),
            IntegrityViolation,
        ),
        (
            "head differs from binding",
            Box::new(|p: &mut PlannedCommit| p.new_head.data_generation = 7),
            IntegrityViolation,
        ),
        (
            "head checkpoint differs",
            Box::new(|p: &mut PlannedCommit| p.new_head.client_checkpoint_commitment = None),
            IntegrityViolation,
        ),
        (
            "binding lease generation",
            Box::new(|p: &mut PlannedCommit| p.binding.lease_generation += 1),
            LeaseFenced,
        ),
        (
            "binding fence",
            Box::new(|p: &mut PlannedCommit| p.binding.fence = FenceToken(p.binding.fence.0 + 1)),
            LeaseFenced,
        ),
        (
            "binding kind",
            Box::new(|p: &mut PlannedCommit| p.binding.kind = SessionKind::Genesis),
            InvalidArgument,
        ),
        (
            "recovery grant on a search",
            Box::new(|p: &mut PlannedCommit| p.binding.recovery_grant_digest = Some(dg("g"))),
            InvalidArgument,
        ),
        (
            "other incarnation",
            Box::new(|p: &mut PlannedCommit| {
                p.binding.incarnation_id = sec_protocol::ids::IncarnationId::new_random()
            }),
            ContextMismatch,
        ),
        (
            "other session",
            Box::new(|p: &mut PlannedCommit| p.binding.session_id = SessionId::new_random()),
            NotFound,
        ),
    ];
    let check_clean = |what: &'static str| {
        let s = Arc::clone(&s);
        let (t, c) = (t.clone(), c);
        let head_before = head_before.clone();
        let sid = g.session_id;
        async move {
            assert_eq!(
                head_of(&*s, &t, &c).await,
                head_before,
                "{what}: head moved"
            );
            let sess = ok(s.get_session(&t, &c, &sid).await, "session");
            assert_eq!(sess.status, SessionStatus::Open, "{what}: session state");
            assert_eq!(sess.windows.len(), 3);
            assert!(
                ok(s.get_operation(&t, &c, &rid("s1")).await, "op").is_none(),
                "{what}: an operation row was left behind"
            );
            expect_code(
                s.read_buckets(&t, &c, &idx("hnsw"), 2, &[0]).await,
                InvalidArgument,
                what,
            );
            assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
        }
    };
    for (what, tamper, code) in &cases {
        let mut pc = base.clone();
        tamper(&mut pc);
        expect_code(
            s.commit_private(fx.commit_input(&pc, true, now), &fx.signer)
                .await,
            *code,
            what,
        );
        check_clean(what).await;
    }
    // Signatures: forged by another key, binding altered after signing, head altered after
    // signing.
    expect_code(
        s.commit_private(
            fx.commit_input_signed_by(&base, true, now, &OwnerKey::other()),
            &fx.signer,
        )
        .await,
        SignatureInvalid,
        "forged signature",
    );
    let mut altered = fx.commit_input(&base, true, now);
    altered.binding.checkpoint_commitment = dg("altered");
    expect_code(
        s.commit_private(altered, &fx.signer).await,
        SignatureInvalid,
        "altered binding",
    );
    let mut altered = fx.commit_input(&base, true, now);
    altered.new_head.head.client_checkpoint_commitment = Some(dg("altered"));
    expect_code(
        s.commit_private(altered, &fx.signer).await,
        SignatureInvalid,
        "altered head",
    );
    let mut altered = fx.commit_input(&base, true, now);
    altered.tenant_id = TenantId::new("tenant-b").expect("tenant");
    expect_code(
        s.commit_private(altered, &fx.signer).await,
        NotFound,
        "other tenant",
    );
    check_clean("signatures").await;

    // The untampered commit still succeeds afterwards.
    let r = ok(
        s.commit_private(fx.commit_input(&base, true, now), &fx.signer)
            .await,
        "commit",
    );
    assert_eq!(r.receipt.access_revision, 2);
    fx.apply(&base);
    assert_eq!(head_of(&*s, &t, &c).await, fx.head);
}

pub async fn staging_rules(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    let windows = fx.record(&*s, &g, 0..WINDOWS, now).await;
    let pc = fx.plan_search(&g, "s1", &windows, None, 2);
    let hnsw = idx("hnsw");
    let result = idx("result");
    let good = fx.stage_input(&pc, &result, 0, now);

    let mut outside = good.clone();
    outside.chunk_seq = 10;
    outside.buckets[0].bucket_id = 3;
    expect_code(
        s.stage_buckets(outside).await,
        IntegrityViolation,
        "outside the read paths",
    );
    let mut rev = good.clone();
    rev.chunk_seq = 11;
    rev.buckets[0].write_revision = 1;
    expect_code(
        s.stage_buckets(rev).await,
        InvalidArgument,
        "wrong revision",
    );
    let mut empty = good.clone();
    empty.chunk_seq = 12;
    empty.buckets.clear();
    expect_code(s.stage_buckets(empty).await, InvalidArgument, "empty chunk");
    let mut twice = good.clone();
    twice.chunk_seq = 13;
    twice.buckets.push(twice.buckets[0].clone());
    expect_code(
        s.stage_buckets(twice).await,
        InvalidArgument,
        "bucket twice in a chunk",
    );
    let mut fenced = good.clone();
    fenced.fence = FenceToken(g.fence.0 + 1);
    expect_code(s.stage_buckets(fenced).await, LeaseFenced, "stale fence");
    let mut unknown = good.clone();
    unknown.index = idx("other");
    expect_code(
        s.stage_buckets(unknown).await,
        InvalidArgument,
        "unknown index",
    );

    assert_eq!(
        ok(s.stage_buckets(good.clone()).await, "stage result").staged_buckets,
        5
    );
    let mut again = good.clone();
    again.chunk_seq = 1;
    again.buckets.truncate(1);
    expect_code(
        s.stage_buckets(again).await,
        InvalidArgument,
        "bucket staged twice",
    );
    ok(
        s.stage_buckets(fx.stage_input(&pc, &hnsw, 2, now)).await,
        "stage hnsw",
    );
    expect_code(
        s.commit_private(fx.commit_input(&pc, true, now), &fx.signer)
            .await,
        InvalidArgument,
        "inline duplicates staged buckets",
    );
    ok(
        s.commit_private(fx.commit_input(&pc, false, now), &fx.signer)
            .await,
        "commit staged",
    );
    fx.apply(&pc);
    let mut after = good;
    after.chunk_seq = 20;
    expect_code(
        s.stage_buckets(after).await,
        LeaseFenced,
        "stage after commit",
    );
    assert_eq!(head_of(&*s, &fx.tenant, &fx.collection).await, fx.head);
}

// =============================================================================================
// Private: expiry and recovery
// =============================================================================================

pub async fn expired_session_requires_recovery(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let g1 = fx.open(&*s, SessionKind::Search, now).await;
    fx.record(&*s, &g1, 0..2, now).await;
    let later = now + 11 * MIN;
    assert_eq!(ok(s.expire_sessions(later).await, "expire"), 1);
    assert_eq!(ok(s.expire_sessions(later).await, "expire again"), 0);
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::RecoveryRequired
    );
    assert_eq!(
        session_of(&*s, &fx, &g1.session_id).await.status,
        SessionStatus::Expired
    );
    expect_code(
        s.open_session(fx.open_input(SessionKind::Search, later))
            .await,
        RecoveryRequired,
        "search while recovery is required",
    );
    expect_code(
        s.set_collection_status(&t, &c, CollectionStatus::Active, later)
            .await,
        RecoveryRequired,
        "clear recovery_required",
    );
    expect_code(
        create_export(
            &*s,
            CreateExportInput {
                request: None,
                tenant_id: t.clone(),
                collection_id: c,
                export_id: ExportId::new_random(),
                data_generation: None,
                ttl_ms: MIN,
                now_ms: later,
            },
        )
        .await,
        RecoveryRequired,
        "export while recovery is required",
    );
    expect_code(
        s.record_read_window(fx.window_input(g1.session_id, g1.fence, 2, later))
            .await,
        LeaseFenced,
        "expired session continues",
    );
    expect_code(
        s.open_session(fx.open_input(
            SessionKind::Recovery {
                original_session_id: SessionId::new_random(),
            },
            later,
        ))
        .await,
        NotFound,
        "recovery of an unknown session",
    );
    let gr = fx
        .open(
            &*s,
            SessionKind::Recovery {
                original_session_id: g1.session_id,
            },
            later,
        )
        .await;
    assert_eq!(
        gr.recorded_windows,
        vec![
            fx.expected_window(g1.session_id, 0),
            fx.expected_window(g1.session_id, 1)
        ]
    );
    assert_eq!(gr.original_commit_digest, None);
    assert_eq!(gr.baseline_revision, fx.head.access_revision);
    assert_eq!(gr.baseline_roots, fx.head.root_set);
    expect_code(
        s.open_session(fx.open_input(
            SessionKind::Recovery {
                original_session_id: g1.session_id,
            },
            later,
        ))
        .await,
        LeaseFenced,
        "second recovery while one is open",
    );
}

pub async fn recovery_commit_completes_original(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let mut now = T0 + MIN;

    // A) The original recorded every window and prepared + staged its commit, then vanished.
    let g1 = fx.open(&*s, SessionKind::Search, now).await;
    let w1 = fx.record(&*s, &g1, 0..WINDOWS, now).await;
    let orig = fx.plan_search(&g1, "orig", &w1, None, 2);
    let orig_digest = PrivateFixture::request_digest(&orig.binding);
    ok(
        s.prepare_commit(fx.prepare_input(&orig, now)).await,
        "prepare original",
    );
    ok(
        s.stage_buckets(fx.stage_input(&orig, &idx("hnsw"), 0, now))
            .await,
        "stage original",
    );
    now += 11 * MIN;
    let rec_kind = SessionKind::Recovery {
        original_session_id: g1.session_id,
    };
    let gr = fx.open(&*s, rec_kind.clone(), now).await;
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::RecoveryRequired
    );
    assert_eq!(gr.recorded_windows, w1);
    assert_eq!(gr.original_commit_digest, Some(orig_digest));
    // Replays: identical windows are accepted without new budget; a changed one is refused.
    let replay = ok(
        s.record_read_window(fx.window_input(gr.session_id, gr.fence, 0, now))
            .await,
        "replay",
    );
    assert!(replay.repeated);
    let mut bad = fx.window_input(gr.session_id, gr.fence, 1, now);
    bad.leaves = vec![0, 1];
    expect_code(
        s.record_read_window(bad).await,
        ReplayConflict,
        "replay differs",
    );
    let mut beyond = fx.window_input(gr.session_id, gr.fence, 3, now);
    beyond.index = idx("result");
    expect_code(
        s.record_read_window(beyond).await,
        BudgetExceeded,
        "beyond the budget",
    );

    let grant_digest = sign::signed_session_grant_digest(&fx.signer.sign_grant(gr.clone()));
    let finish = |mut p: PlannedCommit| {
        p.binding.checkpoint_commitment = orig.binding.checkpoint_commitment;
        p.new_head.client_checkpoint_commitment = Some(orig.binding.checkpoint_commitment);
        p
    };
    let differs = finish(fx.plan_search(&gr, "rec", &gr.recorded_windows, Some(grant_digest), 9));
    expect_code(
        s.commit_private(fx.commit_input(&differs, true, now), &fx.signer)
            .await,
        ReplayConflict,
        "recovery writes something else than the prepared commit",
    );
    let no_grant = finish(fx.plan_search(&gr, "rec", &gr.recorded_windows, None, 2));
    expect_code(
        s.commit_private(fx.commit_input(&no_grant, true, now), &fx.signer)
            .await,
        InvalidArgument,
        "recovery without its grant",
    );
    let rec = finish(fx.plan_search(&gr, "rec", &gr.recorded_windows, Some(grant_digest), 2));
    assert_eq!(rec.binding.writeback_digest, orig.binding.writeback_digest);
    assert_eq!(rec.binding.new_root_set, orig.binding.new_root_set);
    let r = ok(
        s.commit_private(fx.commit_input(&rec, true, now), &fx.signer)
            .await,
        "recover",
    );
    assert_eq!(r.receipt.operation, Operation::PrivateRecover);
    assert_eq!(r.receipt.access_revision, 2);
    fx.apply(&rec);
    assert_eq!(head_of(&*s, &t, &c).await, fx.head);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    assert_eq!(
        session_of(&*s, &fx, &g1.session_id).await.status,
        SessionStatus::Recovered
    );
    assert_eq!(
        session_of(&*s, &fx, &gr.session_id).await.status,
        SessionStatus::Committed
    );
    let o = ok(s.get_operation(&t, &c, &rid("orig")).await, "op").expect("op");
    assert_eq!(
        o.status,
        OperationStatus::Aborted,
        "superseded by the recovery commit"
    );

    // B) The original read part of the transcript; a first recovery reads one more window and
    // also vanishes; a second recovery finishes with the union transcript.
    now += MIN;
    let g2 = fx.open(&*s, SessionKind::Search, now).await;
    let mut transcript = fx.record(&*s, &g2, 0..2, now).await;
    now += 11 * MIN;
    let kind2 = SessionKind::Recovery {
        original_session_id: g2.session_id,
    };
    let r1 = fx.open(&*s, kind2.clone(), now).await;
    assert_eq!(r1.recorded_windows, transcript);
    let rw = ok(
        s.record_read_window(fx.window_input(r1.session_id, r1.fence, 2, now))
            .await,
        "recovery reads the missing window",
    );
    assert!(!rw.repeated);
    assert_eq!(rw.window, fx.expected_window(g2.session_id, 2));
    transcript.push(rw.window);
    now += 11 * MIN;
    assert_eq!(ok(s.expire_sessions(now).await, "expire recovery"), 1);
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::RecoveryRequired
    );
    expect_code(
        s.open_session(fx.open_input(
            SessionKind::Recovery {
                original_session_id: r1.session_id,
            },
            now,
        ))
        .await,
        InvalidArgument,
        "a recovery session is not a recovery root",
    );
    let r2 = fx.open(&*s, kind2, now).await;
    assert_eq!(
        r2.recorded_windows, transcript,
        "union transcript of the group"
    );
    let gd = sign::signed_session_grant_digest(&fx.signer.sign_grant(r2.clone()));
    // A transcript digest over the wrong session ids is refused.
    let own_ids: Vec<RecordedWindow> = (0..WINDOWS)
        .map(|q| fx.expected_window(r2.session_id, q))
        .collect();
    let wrong = fx.plan_search(&r2, "rec2", &own_ids, Some(gd), 4);
    expect_code(
        s.commit_private(fx.commit_input(&wrong, true, now), &fx.signer)
            .await,
        IntegrityViolation,
        "transcript digest of the wrong sessions",
    );
    let pc = fx.plan_search(&r2, "rec2", &transcript, Some(gd), 4);
    let digests: Vec<Digest32> = transcript.iter().map(|w| w.window_digest).collect();
    assert_eq!(
        pc.binding.read_transcript_digest,
        read_transcript_digest(&digests)
    );
    ok(
        s.commit_private(fx.commit_input(&pc, true, now), &fx.signer)
            .await,
        "second recovery",
    );
    fx.apply(&pc);
    assert_eq!(head_of(&*s, &t, &c).await, fx.head);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    assert_eq!(
        session_of(&*s, &fx, &g2.session_id).await.status,
        SessionStatus::Recovered
    );
    fx.search(&*s, "after", now + 1).await;
}

pub async fn expired_session_without_reads_aborts(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    let w: Vec<RecordedWindow> = (0..WINDOWS)
        .map(|q| fx.expected_window(g.session_id, q))
        .collect();
    let pc = fx.plan_search(&g, "s1", &w, None, 2);
    ok(
        s.prepare_commit(fx.prepare_input(&pc, now)).await,
        "prepare",
    );
    assert_eq!(ok(s.expire_sessions(now + 11 * MIN).await, "expire"), 1);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    let op = ok(s.get_operation(&t, &c, &rid("s1")).await, "op").expect("op");
    assert_eq!(op.status, OperationStatus::Aborted);
    assert_eq!(
        session_of(&*s, &fx, &g.session_id).await.status,
        SessionStatus::Expired
    );
    // Not unresolved: a fresh search may open. (A recovery of the window-less original is
    // allowed too, see recovery_of_windowless_original.)
    fx.open(&*s, SessionKind::Search, now + 11 * MIN).await;
}

// =============================================================================================
// ACK and bucket GC
// =============================================================================================

pub async fn ack_rules_and_bucket_gc(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::create(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let grant = fx.open(&*s, SessionKind::Genesis, T0).await;
    let pc = fx.plan_genesis(&grant, "genesis", 1);
    let input = fx.commit_input(&pc, true, T0);
    let d1 = input.request_digest;
    ok(s.commit_private(input, &fx.signer).await, "genesis");
    fx.apply(&pc);
    let cp1 = pc.binding.checkpoint_commitment;
    let gc = ok(s.gc_bucket_versions(&t, &c, T0).await, "gc before ack");
    assert_eq!((gc.deleted, gc.floor), (0, 0));

    expect_code(
        s.ack_operation(&t, &c, &d1, None, T0).await,
        InvalidArgument,
        "ack without checkpoint",
    );
    expect_code(
        s.ack_operation(&t, &c, &d1, Some(dg("wrong")), T0).await,
        IntegrityViolation,
        "ack with another checkpoint",
    );
    let acked = ok(s.ack_operation(&t, &c, &d1, Some(cp1), T0).await, "ack");
    assert!(acked.acked);
    assert_eq!(acked.ack_checkpoint, Some(cp1));
    ok(
        s.ack_operation(&t, &c, &d1, Some(cp1), T0 + 1).await,
        "ack retry",
    );
    assert_eq!(
        ok(s.get_collection_meta(&t, &c).await, "meta").acked_access_revision,
        1
    );

    let r2 = fx.search(&*s, "s1", T0 + MIN).await;
    let gc = ok(
        s.gc_bucket_versions(&t, &c, T0 + MIN).await,
        "gc before second ack",
    );
    assert_eq!((gc.deleted, gc.floor), (0, 1));
    ok(
        s.read_buckets(&t, &c, &idx("hnsw"), 1, &[0, 1, 2]).await,
        "revision 1 retained until the ack",
    );
    let g3 = fx.open(&*s, SessionKind::Search, T0 + 2 * MIN).await;
    let w3: Vec<RecordedWindow> = (0..WINDOWS)
        .map(|q| fx.expected_window(g3.session_id, q))
        .collect();
    let p3 = fx.plan_search(&g3, "s2", &w3, None, 3);
    ok(
        s.prepare_commit(fx.prepare_input(&p3, T0 + 2 * MIN)).await,
        "prepare",
    );
    expect_code(
        s.ack_operation(
            &t,
            &c,
            &PrivateFixture::request_digest(&p3.binding),
            Some(dg("x")),
            T0,
        )
        .await,
        OutcomePending,
        "ack of a prepared operation",
    );
    ok(
        s.ack_operation(
            &t,
            &c,
            &r2.receipt.request_digest,
            r2.receipt.checkpoint_commitment,
            T0,
        )
        .await,
        "ack search",
    );
    let gc = ok(
        s.gc_bucket_versions(&t, &c, T0 + 2 * MIN).await,
        "gc after ack",
    );
    // hnsw: all 7 buckets rewritten; result: union of leaves 1, 2 = 5 buckets.
    assert_eq!((gc.deleted, gc.floor), (12, 2));
    expect_code(
        s.read_buckets(&t, &c, &idx("hnsw"), 1, &[0]).await,
        StaleRevision,
        "collected revision",
    );
    let kept = ok(
        s.read_buckets(&t, &c, &idx("result"), 2, &[3, 6]).await,
        "kept",
    );
    assert!(kept.iter().all(|b| b.write_revision == 1));
}

// =============================================================================================
// Exports
// =============================================================================================

pub async fn exports_pin_and_freeze(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    fx.search(&*s, "s1", T0 + MIN).await;
    let now = T0 + 2 * MIN;
    let input = |id: ExportId, ttl: u64, now: u64| CreateExportInput {
        request: None,
        tenant_id: t.clone(),
        collection_id: c,
        export_id: id,
        data_generation: None,
        ttl_ms: ttl,
        now_ms: now,
    };
    let g = fx.open(&*s, SessionKind::Search, now).await;
    expect_code(
        create_export(&*s, input(ExportId::new_random(), 10 * MIN, now)).await,
        LeaseFenced,
        "export during a session",
    );
    ok(
        s.abort_session(&t, &c, &g.session_id, g.fence, now, &fx.signer)
            .await,
        "abort",
    );

    let e1 = ExportId::new_random();
    let pin = ok(create_export(&*s, input(e1, 10 * MIN, now)).await, "export");
    assert!(pin.freezes_sessions);
    assert_eq!((pin.data_generation, pin.access_revision), (1, 2));
    assert_eq!(pin.root_set, fx.head.root_set);
    assert_eq!(
        pin.checkpoint_commitment,
        fx.head.client_checkpoint_commitment
    );
    assert_eq!(pin.status, ExportStatus::Producing);
    assert_eq!(pin.manifest, fx.manifest);
    assert_eq!(ok(s.get_export(&t, &c, &e1).await, "get export"), pin);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Frozen);
    assert_eq!(
        ok(s.get_collection_meta(&t, &c).await, "meta").frozen_by_export,
        Some(e1)
    );
    expect_code(
        s.open_session(fx.open_input(SessionKind::Search, now))
            .await,
        Unavailable,
        "session while frozen",
    );
    expect_code(
        s.set_collection_status(&t, &c, CollectionStatus::Active, now)
            .await,
        Unavailable,
        "unfreeze held by export",
    );
    expect_code(
        create_export(&*s, input(e1, MIN, now)).await,
        AlreadyExists,
        "duplicate export",
    );
    expect_code(
        create_export(&*s, input(ExportId::new_random(), MIN, now)).await,
        Unavailable,
        "second freezing export",
    );

    let hnsw = idx("hnsw");
    let p1 = ok(
        s.export_buckets(&t, &c, &e1, &hnsw, None, 4, now).await,
        "page 1",
    );
    let p2 = ok(
        s.export_buckets(&t, &c, &e1, &hnsw, Some(3), 4, now).await,
        "page 2",
    );
    let ids: Vec<u64> = p1.iter().chain(&p2).map(|b| b.bucket_id).collect();
    assert_eq!(ids, (0..7).collect::<Vec<_>>());
    let direct = ok(s.read_buckets(&t, &c, &hnsw, 2, &ids).await, "direct");
    assert_eq!(p1.into_iter().chain(p2).collect::<Vec<_>>(), direct);
    expect_code(
        s.export_buckets(&t, &c, &e1, &idx("other"), None, 4, now)
            .await,
        InvalidArgument,
        "unknown index",
    );
    expect_code(
        s.export_buckets(&t, &c, &ExportId::new_random(), &hnsw, None, 4, now)
            .await,
        NotFound,
        "unknown export",
    );

    let done = ok(
        s.finish_export(&t, &c, &e1, ExportStatus::Completed, now)
            .await,
        "finish",
    );
    assert_eq!(done.status, ExportStatus::Completed);
    ok(
        s.finish_export(&t, &c, &e1, ExportStatus::Completed, now)
            .await,
        "finish retry",
    );
    expect_code(
        s.finish_export(&t, &c, &e1, ExportStatus::Aborted, now)
            .await,
        InvalidArgument,
        "finish twice differently",
    );
    expect_code(
        s.export_buckets(&t, &c, &e1, &hnsw, None, 4, now).await,
        LeaseFenced,
        "finished export",
    );
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    let g = fx.open(&*s, SessionKind::Search, now).await;
    ok(
        s.abort_session(&t, &c, &g.session_id, g.fence, now, &fx.signer)
            .await,
        "abort",
    );

    // An export whose lease expired cannot be read; aborting it lifts the freeze.
    let e2 = ExportId::new_random();
    ok(create_export(&*s, input(e2, MIN, now)).await, "export 2");
    expect_code(
        s.export_buckets(&t, &c, &e2, &hnsw, None, 4, now + 2 * MIN)
            .await,
        LeaseFenced,
        "expired export lease",
    );
    ok(
        s.finish_export(&t, &c, &e2, ExportStatus::Aborted, now + 2 * MIN)
            .await,
        "abort export",
    );
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
}

/// An export request is idempotent: a retry joins the export it started, or pins the same
/// export again at the same revision while that revision is still what was exported.
pub async fn export_retries_are_idempotent(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    ok(
        s.write_records(fx.put("g1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "g1",
    );
    let input = |req: &str, tag: &str, join: bool, now: u64| CreateExportInput {
        request: Some(ExportRequestKey {
            request_id: rid(req),
            request_digest: dg(tag),
            join,
        }),
        tenant_id: t.clone(),
        collection_id: c,
        export_id: ExportId::new_random(),
        data_generation: None,
        ttl_ms: MIN,
        now_ms: now,
    };
    let first = ok(
        create_export(&*s, input("x1", "x1", true, T0)).await,
        "export",
    );
    assert_eq!(first.request, Some((rid("x1"), dg("x1"))));
    assert_eq!(
        first.manifest_digest,
        Some(fx.manifest.manifest.manifest_digest())
    );
    assert_eq!(
        ok(s.get_export(&t, &c, &first.export_id).await, "get"),
        first
    );
    assert_eq!(
        ok(
            create_export(&*s, input("x1", "x1", true, T0 + 1)).await,
            "join"
        ),
        first
    );
    expect_code(
        create_export(&*s, input("x1", "x1", false, T0 + 1)).await,
        OutcomePending,
        "retry of a single-response export still being produced",
    );
    expect_code(
        create_export(&*s, input("x1", "other", true, T0 + 1)).await,
        ReplayConflict,
        "request id reused for another export",
    );
    // A later write moves the head; the retry still answers with the original generation.
    ok(
        s.write_records(fx.put("g2", None, &[("b", "en")], T0 + 2), &fx.signer)
            .await,
        "g2",
    );
    ok(
        s.finish_export(&t, &c, &first.export_id, ExportStatus::Completed, T0 + 3)
            .await,
        "finish",
    );
    let again = ok(
        create_export(&*s, input("x1", "x1", false, T0 + 4)).await,
        "retry after the finish",
    );
    assert_eq!(again.export_id, first.export_id);
    assert_eq!(again.status, ExportStatus::Producing);
    assert_eq!(
        (
            again.data_generation,
            again.access_revision,
            again.created_at_ms
        ),
        (
            first.data_generation,
            first.access_revision,
            first.created_at_ms
        )
    );
    assert_ne!(again.lease_id, first.lease_id);
    let page = ok(
        s.export_records(&t, &c, &first.export_id, None, 10, T0 + 5)
            .await,
        "records of the retried export",
    );
    assert_eq!(
        ManagedFixture::summary(&page.records),
        pairs(&[("a", "en")])
    );
    // Its producer died (the lease ran out): a retry takes over; the old lease is gone.
    let later = T0 + 2 * MIN;
    let third = ok(
        create_export(&*s, input("x1", "x1", false, later)).await,
        "retry after the lease expired",
    );
    assert_eq!(third.export_id, first.export_id);
    expect_code(
        s.check_read_lease(&t, &c, again.lease_id, later).await,
        LeaseFenced,
        "superseded lease",
    );
    ok(
        s.finish_export(&t, &c, &first.export_id, ExportStatus::Completed, later)
            .await,
        "finish again",
    );
    // Once the exported generation was collected, the retry cannot be answered any more.
    ok(s.gc_record_versions(&t, &c, later).await, "gc");
    expect_code(
        create_export(&*s, input("x1", "x1", false, later)).await,
        StaleRevision,
        "retry of a collected generation",
    );
    // Other request ids, and requests without one, are exports of their own.
    let other = ok(
        create_export(&*s, input("x2", "x2", true, later)).await,
        "other request",
    );
    assert_ne!(other.export_id, first.export_id);
    // Only a request that found the export running leaves it to its owner.
    for (what, finish, joined) in [("running", false, true), ("finished", true, false)] {
        if finish {
            ok(
                s.finish_export(&t, &c, &other.export_id, ExportStatus::Completed, later)
                    .await,
                "finish",
            );
        }
        let r = ok(s.create_export(input("x2", "x2", true, later)).await, what);
        assert_eq!(
            (r.pin.export_id, r.joined),
            (other.export_id, joined),
            "{what}"
        );
    }
}

/// A private export's retry is answered only while the head it exported is still current.
pub async fn private_export_retry_needs_the_same_head(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let input = |now: u64| CreateExportInput {
        request: Some(ExportRequestKey {
            request_id: rid("px"),
            request_digest: dg("px"),
            join: true,
        }),
        tenant_id: t.clone(),
        collection_id: c,
        export_id: ExportId::new_random(),
        data_generation: None,
        ttl_ms: MIN,
        now_ms: now,
    };
    let first = ok(create_export(&*s, input(now)).await, "export");
    ok(
        s.finish_export(&t, &c, &first.export_id, ExportStatus::Completed, now)
            .await,
        "finish",
    );
    let again = ok(create_export(&*s, input(now)).await, "retry");
    assert_eq!(again.export_id, first.export_id);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Frozen);
    ok(
        s.finish_export(&t, &c, &first.export_id, ExportStatus::Aborted, now)
            .await,
        "finish the retry",
    );
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    fx.search(&*s, "moves-the-head", now + 1).await;
    expect_code(
        create_export(&*s, input(now + 2)).await,
        StaleRevision,
        "retry after the head moved",
    );
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
}

/// Request nonces of record writes are consumed with the write, durably.
pub async fn write_nonces_are_single_use(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let with_nonce = |req: &str, nonce: u8, now: u64| {
        let mut op = fx.put(req, None, &[(req, "en")], now);
        op.nonce = Some(SingleUseKey {
            key: vec![nonce; 16],
            digest: op.request_digest,
            valid_until_ms: T0 + 10 * MIN,
        });
        op
    };
    let first = ok(
        s.write_records(with_nonce("w1", 1, T0), &fx.signer).await,
        "w1",
    );
    assert_eq!(
        ok(
            s.write_records(with_nonce("w1", 1, T0 + 1), &fx.signer)
                .await,
            "exact retry"
        ),
        first
    );
    expect_code(
        s.write_records(with_nonce("w2", 1, T0 + 1), &fx.signer)
            .await,
        ReplayConflict,
        "nonce of another request",
    );
    // A refused write consumes nothing.
    let mut stale = with_nonce("w3", 3, T0 + 1);
    stale.expected_revision = Some(99);
    expect_code(
        s.write_records(stale, &fx.signer).await,
        StaleRevision,
        "stale write",
    );
    ok(
        s.write_records(with_nonce("w4", 3, T0 + 1), &fx.signer)
            .await,
        "its nonce is still free",
    );
    // Another instance (a restart) sees the consumed nonce.
    let s2 = store(&b).await;
    expect_code(
        s2.write_records(with_nonce("w5", 1, T0 + 2), &fx.signer)
            .await,
        ReplayConflict,
        "nonce after a restart",
    );
    // Past the window the authorization is refused as expired; the key itself is free again.
    ok(
        s.write_records(with_nonce("w6", 1, T0 + 10 * MIN), &fx.signer)
            .await,
        "nonce past its window",
    );
}

/// Owner-signed CKKS queries are single use and every scored query is charged to the
/// collection's budget; both or neither.
pub async fn query_reservations(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let key = |id: &str| SingleUseKey {
        key: id.as_bytes().to_vec(),
        digest: dg(id),
        valid_until_ms: T0 + 5 * MIN,
    };
    let budget = QueryBudget {
        max_queries: 4,
        window_ms: MIN,
    };
    let input = |signed: Vec<SingleUseKey>, queries: u32, now: u64| ReserveQueriesInput {
        tenant_id: fx.tenant.clone(),
        collection_id: fx.collection,
        signed,
        queries,
        budget: Some(budget),
        now_ms: now,
    };
    ok(
        s.reserve_queries(input(vec![key("q1"), key("q2")], 2, T0))
            .await,
        "two signed queries",
    );
    expect_code(
        s.reserve_queries(input(vec![key("q3"), key("q1")], 2, T0))
            .await,
        ReplayConflict,
        "one of them was used",
    );
    expect_code(
        s.reserve_queries(input(vec![key("q4"), key("q4")], 2, T0))
            .await,
        ReplayConflict,
        "the same id twice in one batch",
    );
    // Neither refusal consumed a key or the budget: q3 and one unsigned query still fit.
    ok(
        s.reserve_queries(input(vec![key("q3")], 2, T0 + 1)).await,
        "q3 is still free",
    );
    expect_code(
        s.reserve_queries(input(vec![key("q5")], 1, T0 + 2)).await,
        BudgetExceeded,
        "fifth query of the window",
    );
    let s2 = store(&b).await;
    expect_code(
        s2.reserve_queries(input(vec![key("q1")], 1, T0 + MIN))
            .await,
        ReplayConflict,
        "used query after a restart",
    );
    ok(
        s2.reserve_queries(input(vec![key("q5")], 1, T0 + MIN))
            .await,
        "the next window",
    );
    // Without a budget only the keys count.
    let mut unlimited = input(Vec::new(), 1_000, T0 + MIN);
    unlimited.budget = None;
    ok(s.reserve_queries(unlimited).await, "no budget");
    // Replay keys are collected with the history once their window is past.
    let report = ok(
        s.gc_history(
            &fx.tenant,
            &fx.collection,
            Retention { history_ms: MIN },
            T0 + 6 * MIN,
        )
        .await,
        "gc",
    );
    assert_eq!(report.single_use_keys, 4);
    expect_code(
        s.reserve_queries(ReserveQueriesInput {
            collection_id: CollectionId::new_random(),
            ..input(Vec::new(), 1, T0)
        })
        .await,
        NotFound,
        "unknown collection",
    );
}

/// Tenant quotas refuse new work and never the completion of existing work.
pub async fn tenant_quotas(b: Arc<dyn Backend>) {
    let open = |quotas: TenantQuotas| {
        let b = Arc::clone(&b);
        async move {
            ok(
                b.open(StoreConfig {
                    quotas,
                    ..StoreConfig::default()
                })
                .await,
                "open store",
            )
        }
    };
    let free = open(TenantQuotas::default()).await;
    let fx = ManagedFixture::create(&*free).await;
    let mut pfx = PrivateFixture::loaded(&*free).await;
    assert_eq!(fx.tenant, pfx.tenant, "both fixtures share a tenant");

    // Collections.
    let two = open(TenantQuotas {
        max_collections: Some(2),
        ..TenantQuotas::default()
    })
    .await;
    expect_code(
        two.create_collection(ManagedFixture::new().create_input())
            .await,
        BudgetExceeded,
        "third collection",
    );

    // Operations: one genesis so far. One more fits, then new work is refused while retries,
    // the open session's commit and reads go on.
    let ops = open(TenantQuotas {
        max_retained_operations: Some(2),
        ..TenantQuotas::default()
    })
    .await;
    let now = T0 + MIN;
    let grant = pfx.open(&*ops, SessionKind::Search, now).await;
    let w1 = fx.put("w1", None, &[("a", "en")], now);
    let receipt = ok(ops.write_records(w1.clone(), &fx.signer).await, "w1");
    expect_code(
        ops.write_records(fx.put("w2", None, &[("b", "en")], now), &fx.signer)
            .await,
        BudgetExceeded,
        "write over the quota",
    );
    assert_eq!(
        ok(ops.write_records(w1, &fx.signer).await, "retry of w1"),
        receipt
    );
    let windows = pfx.record(&*ops, &grant, 0..3, now).await;
    let pc = pfx.plan_search(&grant, "s1", &windows, None, 2);
    let commit = pfx.commit_input(&pc, true, now + 1);
    ok(
        ops.commit_private(commit, &pfx.signer).await,
        "the open session still commits",
    );
    pfx.apply(&pc);
    expect_code(
        ops.open_session(pfx.open_input(SessionKind::Search, now + 2))
            .await,
        BudgetExceeded,
        "new session over the quota",
    );
    // Collected history frees the quota.
    ok(
        free.gc_history(&fx.tenant, &fx.collection, Retention { history_ms: 0 }, FAR)
            .await,
        "gc",
    );
    let three = open(TenantQuotas {
        max_retained_operations: Some(3),
        ..TenantQuotas::default()
    })
    .await;
    ok(
        three
            .write_records(fx.put("w2", None, &[("b", "en")], now), &fx.signer)
            .await,
        "write after the collection",
    );

    // Exports being produced.
    let one = open(TenantQuotas {
        max_concurrent_exports: Some(1),
        ..TenantQuotas::default()
    })
    .await;
    let input = |req: &str, now: u64| CreateExportInput {
        request: Some(ExportRequestKey {
            request_id: rid(req),
            request_digest: dg(req),
            join: true,
        }),
        tenant_id: fx.tenant.clone(),
        collection_id: fx.collection,
        export_id: ExportId::new_random(),
        data_generation: None,
        ttl_ms: MIN,
        now_ms: now,
    };
    let e1 = ok(create_export(&*one, input("e1", now)).await, "export 1");
    expect_code(
        create_export(&*one, input("e2", now)).await,
        BudgetExceeded,
        "second concurrent export",
    );
    assert_eq!(
        ok(create_export(&*one, input("e1", now)).await, "join"),
        e1,
        "a retry is not a second export"
    );
    ok(
        create_export(&*one, input("e2", now + 2 * MIN)).await,
        "an export whose lease expired does not count",
    );
}

pub async fn managed_export_pins_generation(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    ok(
        s.write_records(
            fx.put("g1", None, &[("a", "en"), ("b", "en")], T0),
            &fx.signer,
        )
        .await,
        "g1",
    );
    ok(
        s.write_records(fx.put("g2", None, &[("c", "en")], T0), &fx.signer)
            .await,
        "g2",
    );
    let e = ExportId::new_random();
    let pin = ok(
        create_export(
            &*s,
            CreateExportInput {
                request: None,
                tenant_id: t.clone(),
                collection_id: c,
                export_id: e,
                data_generation: None,
                ttl_ms: 10 * MIN,
                now_ms: T0,
            },
        )
        .await,
        "export",
    );
    assert!(!pin.freezes_sessions);
    assert_eq!((pin.data_generation, pin.access_revision), (2, 2));
    assert!(pin.root_set.is_empty());
    ok(
        s.write_records(fx.delete("g3", None, &["a"], T0), &fx.signer)
            .await,
        "g3",
    );
    ok(
        s.write_records(
            fx.put("g4", None, &[("b", "fr"), ("d", "fr")], T0),
            &fx.signer,
        )
        .await,
        "g4",
    );
    let gc = ok(s.gc_record_versions(&t, &c, T0 + 1).await, "gc");
    assert_eq!(gc.floor, 2, "the export lease pins its generation");
    let p1 = ok(
        s.export_records(&t, &c, &e, None, 2, T0 + 1).await,
        "page 1",
    );
    let p2 = ok(
        s.export_records(&t, &c, &e, p1.next.clone(), 2, T0 + 1)
            .await,
        "page 2",
    );
    assert!(p2.next.is_none());
    let all: Vec<(String, String)> = ManagedFixture::summary(&p1.records)
        .into_iter()
        .chain(ManagedFixture::summary(&p2.records))
        .collect();
    assert_eq!(all, pairs(&[("a", "en"), ("b", "en"), ("c", "en")]));
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::Active,
        "managed exports do not freeze"
    );
    ok(
        s.finish_export(&t, &c, &e, ExportStatus::Completed, T0 + 2)
            .await,
        "finish",
    );
    expect_code(
        s.export_records(&t, &c, &e, None, 2, T0 + 2).await,
        LeaseFenced,
        "finished export",
    );
    let gc = ok(
        s.gc_record_versions(&t, &c, T0 + 3).await,
        "gc after finish",
    );
    assert_eq!(gc.floor, 4);
    expect_code(
        create_export(
            &*s,
            CreateExportInput {
                request: None,
                tenant_id: t.clone(),
                collection_id: c,
                export_id: ExportId::new_random(),
                data_generation: Some(1),
                ttl_ms: MIN,
                now_ms: T0 + 3,
            },
        )
        .await,
        StaleRevision,
        "export below the floor",
    );
}

// =============================================================================================
// Concurrency (meaningful for PostgreSQL; MemStore serializes trivially)
// =============================================================================================

pub async fn concurrent_commits_one_wins(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    let windows = fx.record(&*s, &g, 0..WINDOWS, now).await;
    let plans: Vec<PlannedCommit> = (0..8u8)
        .map(|i| fx.plan_search(&g, &format!("c{i}"), &windows, None, 10 + i))
        .collect();
    let mut tasks = Vec::new();
    for p in &plans {
        let input = fx.commit_input(p, true, now + 1);
        let s = Arc::clone(&s);
        tasks.push(tokio::spawn(async move {
            s.commit_private(input, &TestSigner::service()).await
        }));
    }
    let mut winners = Vec::new();
    for (i, task) in tasks.into_iter().enumerate() {
        match task.await.expect("task") {
            Ok(r) => winners.push((i, r)),
            Err(e) => assert!(
                matches!(e.code, LeaseFenced | StaleRevision | ReplayConflict),
                "loser {i}: unexpected {e:?}"
            ),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one concurrent commit wins");
    let (w, receipt) = &winners[0];
    let head = head_of(&*s, &t, &c).await;
    assert_eq!(head.access_revision, 2);
    assert_eq!(head.root_set, plans[*w].binding.new_root_set);
    assert_eq!(receipt.receipt.root_set, head.root_set);
    for (i, p) in plans.iter().enumerate() {
        let op = ok(s.get_operation(&t, &c, &p.binding.request_id).await, "op");
        assert_eq!(op.is_some(), i == *w, "only the winner left an operation");
    }

    // Concurrent CAS writes on a managed collection: exactly one wins.
    let mfx = ManagedFixture::create(&*s).await;
    let mut tasks = Vec::new();
    for i in 0..8 {
        let op = mfx.put(&format!("cas{i}"), Some(0), &[("a", "en")], T0);
        let s = Arc::clone(&s);
        tasks.push(tokio::spawn(async move {
            s.write_records(op, &TestSigner::service()).await
        }));
    }
    let mut ok_count = 0;
    for task in tasks {
        match task.await.expect("task") {
            Ok(_) => ok_count += 1,
            Err(e) => assert_eq!(e.code, StaleRevision, "loser: {e:?}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(
        head_of(&*s, &mfx.tenant, &mfx.collection)
            .await
            .data_generation,
        1
    );
}

pub async fn concurrent_writes_no_duplicates(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let n = 16u64;
    let mut tasks = Vec::new();
    for i in 0..n {
        let op = fx.put(
            &format!("w{i}"),
            None,
            &[(format!("r{i:02}").as_str(), "en")],
            T0,
        );
        let s = Arc::clone(&s);
        tasks.push(tokio::spawn(async move {
            s.write_records(op, &TestSigner::service()).await
        }));
    }
    let mut gens = BTreeSet::new();
    for task in tasks {
        let r: SignedReceipt = ok(task.await.expect("task"), "concurrent write");
        assert!(
            gens.insert(r.receipt.data_generation),
            "generation issued twice"
        );
    }
    assert_eq!(gens, (1..=n).collect::<BTreeSet<u64>>());

    // Concurrent identical retries execute once.
    let dup = fx.put("dup", None, &[("dup", "en")], T0);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let op = dup.clone();
        let s = Arc::clone(&s);
        tasks.push(tokio::spawn(async move {
            s.write_records(op, &TestSigner::service()).await
        }));
    }
    let mut receipts = Vec::new();
    for task in tasks {
        receipts.push(ok(task.await.expect("task"), "concurrent retry"));
    }
    assert!(
        receipts.windows(2).all(|w| w[0] == w[1]),
        "one receipt for all retries"
    );
    assert_eq!(receipts[0].receipt.data_generation, n + 1);
    let head = head_of(&*s, &fx.tenant, &fx.collection).await;
    assert_eq!((head.data_generation, head.access_revision), (n + 1, n + 1));
    let page = ok(
        s.scan_records(&fx.tenant, &fx.collection, n + 1, None, 100)
            .await,
        "scan",
    );
    assert_eq!(page.records.len() as u64, n + 1);
    let versions: BTreeSet<u64> = page.records.iter().map(|r| r.version_generation).collect();
    assert_eq!(versions.len() as u64, n + 1);
    let items = ok(s.claim_outbox(100, MIN, T0).await, "outbox");
    assert_eq!(
        items.len() as u64,
        n + 1,
        "one outbox row per executed write"
    );
}

// =============================================================================================
// Review hardening
// =============================================================================================

/// Collection ids are global: another tenant cannot reuse one (Qdrant names derive from it).
pub async fn collection_ids_are_global(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let mut m = fx.manifest.manifest.clone();
    m.tenant_id = TenantId::new("tenant-b").expect("tenant");
    let manifest = fx.signer.sign_manifest(m.clone());
    let head = sec_protocol::head::StateHead::genesis(
        m.collection_id,
        m.incarnation_id,
        m.manifest_digest(),
    );
    let signature = fx.signer.sign_head(&head).expect("sign head");
    expect_code(
        s.create_collection(CreateCollectionInput {
            manifest,
            genesis_head: sec_protocol::head::SignedStateHead { head, signature },
            now_ms: T0,
            origin_request_id: None,
        })
        .await,
        AlreadyExists,
        "collection id of another tenant",
    );
    expect_code(
        s.get_collection(&m.tenant_id, &fx.collection).await,
        NotFound,
        "nothing was created",
    );
    // The origin request of an import is kept.
    let fx2 = ManagedFixture::new();
    let mut input = fx2.create_input();
    input.origin_request_id = Some(rid("import-1"));
    ok(s.create_collection(input).await, "create with origin");
    let meta = ok(
        s.get_collection_meta(&fx2.tenant, &fx2.collection).await,
        "meta",
    );
    assert_eq!(meta.origin_request_id, Some(rid("import-1")));
}

/// An expired search that recorded no window (the client journaled one the server never saw)
/// can be recovered: the recovery replays the journal as new windows, and if the recovery
/// vanishes too, the group stays unresolved until a recovery commits.
pub async fn recovery_of_windowless_original(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let mut fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let mut now = T0 + MIN;
    let mut open = fx.open_input(SessionKind::Search, now);
    open.request_id = Some(rid("q1"));
    let g = ok(s.open_session(open).await, "open");
    now += 11 * MIN;
    assert_eq!(ok(s.expire_sessions(now).await, "expire"), 1);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    let kind = SessionKind::Recovery {
        original_session_id: g.session_id,
    };
    let mut rec = fx.open_input(kind.clone(), now);
    rec.request_id = Some(rid("other"));
    expect_code(
        s.open_session(rec.clone()).await,
        InvalidArgument,
        "recovery under another request id",
    );
    rec.request_id = Some(rid("q1"));
    let r1 = ok(
        s.open_session(rec.clone()).await,
        "recover a window-less original",
    );
    assert!(r1.recorded_windows.is_empty());
    // The journaled windows are recorded as new windows (bound to the original session id).
    let w = fx.record(&*s, &r1, 0..2, now).await;
    assert_eq!(w[0], fx.expected_window(g.session_id, 0));
    now += 11 * MIN;
    assert_eq!(ok(s.expire_sessions(now).await, "expire recovery"), 1);
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::RecoveryRequired,
        "a recovery that revealed reads leaves its group unresolved"
    );
    expect_code(
        s.open_session(fx.open_input(SessionKind::Search, now))
            .await,
        RecoveryRequired,
        "search while the group is unresolved",
    );
    rec.now_ms = now;
    let r2 = ok(s.open_session(rec).await, "second recovery");
    assert_eq!(r2.recorded_windows, w);
    let mut transcript = w;
    transcript.extend(fx.record(&*s, &r2, 2..WINDOWS, now).await);
    let gd = sign::signed_session_grant_digest(&fx.signer.sign_grant(r2.clone()));
    // A recovery session whose grant digest was never recorded (the service stopped between
    // the open and recording the grant, so the grant never left it) accepts no commit, not
    // even one naming the right grant.
    let unrecorded = fx.plan_search(&r2, "q1", &transcript, Some(gd), 3);
    expect_code(
        s.commit_private(fx.commit_input(&unrecorded, true, now), &fx.signer)
            .await,
        LeaseFenced,
        "recovery commit without a recorded grant",
    );
    ok(
        s.set_session_grant_digest(&t, &c, &r2.session_id, gd).await,
        "grant digest",
    );
    ok(
        s.set_session_grant_digest(&t, &c, &r2.session_id, gd).await,
        "grant digest retry",
    );
    expect_code(
        s.set_session_grant_digest(&t, &c, &r2.session_id, dg("other"))
            .await,
        ReplayConflict,
        "another grant digest",
    );
    let wrong_grant = fx.plan_search(&r2, "q1", &transcript, Some(dg("forged")), 3);
    expect_code(
        s.commit_private(fx.commit_input(&wrong_grant, true, now), &fx.signer)
            .await,
        IntegrityViolation,
        "recovery commit referencing another grant",
    );
    let wrong_request = fx.plan_search(&r2, "q2", &transcript, Some(gd), 3);
    expect_code(
        s.commit_private(fx.commit_input(&wrong_request, true, now), &fx.signer)
            .await,
        InvalidArgument,
        "recovery commit under another request id",
    );
    let pc = fx.plan_search(&r2, "q1", &transcript, Some(gd), 3);
    ok(
        s.commit_private(fx.commit_input(&pc, true, now), &fx.signer)
            .await,
        "recover",
    );
    fx.apply(&pc);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    assert_eq!(
        session_of(&*s, &fx, &g.session_id).await.status,
        SessionStatus::Recovered
    );
    fx.search(&*s, "after", now + 1).await;
}

/// Opening with the request id of the live session returns the same session; anything else
/// is fenced. The owner-signed baseline must be the head.
pub async fn open_is_idempotent_per_request(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let head = head_of(&*s, &t, &c).await;
    let mut input = fx.open_input(SessionKind::Search, now);
    input.request_id = Some(rid("o1"));
    input.expected_baseline = Some(head.access_revision + 1);
    expect_code(
        s.open_session(input.clone()).await,
        StaleRevision,
        "baseline is not the head",
    );
    input.expected_baseline = Some(head.access_revision);
    let g1 = ok(s.open_session(input.clone()).await, "open");
    let mut again = input.clone();
    again.now_ms = now + 1;
    let g2 = ok(s.open_session(again).await, "re-open");
    assert_eq!(g1, g2, "same grant");
    let mut other_kind = input.clone();
    other_kind.kind = SessionKind::Genesis;
    expect_code(
        s.open_session(other_kind).await,
        ReplayConflict,
        "same request id, another kind",
    );
    let mut recovery = input.clone();
    recovery.kind = SessionKind::Recovery {
        original_session_id: g1.session_id,
    };
    expect_code(
        s.open_session(recovery).await,
        LeaseFenced,
        "recovery while the original session is leased",
    );
    let mut other_request = input.clone();
    other_request.request_id = Some(rid("o2"));
    expect_code(
        s.open_session(other_request).await,
        LeaseFenced,
        "another request while a session is open",
    );
    let rec = session_of(&*s, &fx, &g1.session_id).await;
    assert_eq!(rec.request_id, Some(rid("o1")));
    ok(
        s.abort_session(&t, &c, &g1.session_id, g1.fence, now, &fx.signer)
            .await,
        "abort",
    );
}

/// Lease renewal (by progress or explicit) does not change the session's grant: an idempotent
/// re-open after the session made progress gets the identical grant, so the grant digest the
/// service recorded at the first open is accepted again. Before the fix the grant carried the
/// renewed lease end, the re-signed grant had another digest and the re-open failed with
/// `REPLAY_CONFLICT` for the rest of the lease.
pub async fn reopen_after_renewal_keeps_the_grant(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let mut input = fx.open_input(SessionKind::Search, now);
    input.request_id = Some(rid("renewed-open"));
    let g1 = ok(s.open_session(input.clone()).await, "open");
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
    let rec = session_of(&*s, &fx, &g1.session_id).await;
    assert!(rec.expires_at_ms > g1.expires_at_unix_ms, "the lease moved");
    let mut again = input.clone();
    again.now_ms = now + 3 * MIN;
    let g2 = ok(s.open_session(again).await, "re-open after progress");
    assert_eq!(g1, g2, "the re-open gets the identical grant");
    ok(
        s.set_session_grant_digest(&t, &c, &g1.session_id, dg("grant-1"))
            .await,
        "the recorded grant digest is accepted again",
    );
    // Past the first lease end but inside the renewed lease the session is still live.
    let mut late = input.clone();
    late.now_ms = g1.expires_at_unix_ms + MIN;
    let g3 = ok(
        s.open_session(late).await,
        "re-open past the first lease end",
    );
    assert_eq!(g1, g3);
}

/// The owner can abandon an unresolved group without a commit.
pub async fn abandon_unresolved_groups(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let mut now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    fx.record(&*s, &g, 0..2, now).await;
    let head = head_of(&*s, &t, &c).await;
    let input = |rev: u64, now: u64| AbandonInput {
        tenant_id: t.clone(),
        collection_id: c,
        request_id: rid("abandon"),
        baseline_revision: rev,
        owner_request: OwnerRequest {
            digest: dg(&format!("abandon@{rev}")),
            valid_until_ms: FAR,
        },
        now_ms: now,
    };
    // The operation's own session is still live: nothing is abandoned under it.
    expect_code(
        s.abandon_unresolved(input(head.access_revision, now)).await,
        LeaseFenced,
        "abandon while the operation's session is open",
    );
    now += 11 * MIN;
    s.expire_sessions(now).await.expect("expire");
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::RecoveryRequired
    );
    expect_code(
        s.abandon_unresolved(input(head.access_revision + 1, now))
            .await,
        StaleRevision,
        "abandon at another revision",
    );
    let r = fx
        .open(
            &*s,
            SessionKind::Recovery {
                original_session_id: g.session_id,
            },
            now,
        )
        .await;
    // A recovery that is still open is abandoned together with its operation (a replay that
    // can never complete must not fence the owner's abandon until its lease runs out).
    let out = ok(
        s.abandon_unresolved(input(head.access_revision, now)).await,
        "abandon while the recovery is open",
    );
    assert_eq!(out.abandoned, 2);
    assert_eq!(
        session_of(&*s, &fx, &r.session_id).await.status,
        SessionStatus::Aborted
    );
    assert_eq!(out.status, CollectionStatus::Active);
    // The windows the abandoned operation recorded, for the owner's refresh (RECOVERY §7.2).
    assert_eq!(
        out.revealed.iter().map(|w| w.seq).collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    assert_eq!(
        session_of(&*s, &fx, &g.session_id).await.status,
        SessionStatus::Aborted
    );
    let again = ok(
        s.abandon_unresolved(input(head.access_revision, now)).await,
        "abandon again",
    );
    assert_eq!(again.abandoned, 0);
    assert_eq!(
        again.revealed, out.revealed,
        "a retry whose first answer was lost still learns the revealed windows"
    );
    fx.open(&*s, SessionKind::Search, now).await;
}

/// Owner-signed opens and abandons are single use: a consumed replay key only repeats the
/// idempotent re-open of its still open session; afterwards (and past its acceptance window)
/// it is refused, so a captured signature cannot open or abandon anything else (N2).
pub async fn owner_requests_are_single_use(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let mut now = T0 + MIN;
    let stamp = |tag: &str, until: u64| OwnerRequest {
        digest: dg(tag),
        valid_until_ms: until,
    };
    let mut input = fx.open_input(SessionKind::Search, now);
    input.request_id = Some(rid("op-1"));
    input.owner_request = Some(stamp("open-a", now + 5 * MIN));

    // Expired authorization: refused, nothing consumed.
    let mut late = input.clone();
    late.now_ms = now + 5 * MIN;
    expect_code(
        s.open_session(late).await,
        InvalidArgument,
        "expired owner open",
    );
    let g1 = ok(s.open_session(input.clone()).await, "open");
    let g1b = ok(s.open_session(input.clone()).await, "idempotent re-open");
    assert_eq!(g1, g1b);
    // The same operation re-signed (another expiry) is the same idempotent open.
    let mut resigned = input.clone();
    resigned.owner_request = Some(stamp("open-b", now + 5 * MIN));
    assert_eq!(ok(s.open_session(resigned.clone()).await, "re-signed"), g1);
    ok(
        s.abort_session(&t, &c, &g1.session_id, g1.fence, now, &fx.signer)
            .await,
        "abort",
    );
    // Captured signatures of an ended session open nothing.
    expect_code(
        s.open_session(input.clone()).await,
        ReplayConflict,
        "replayed open after abort",
    );
    expect_code(
        s.open_session(resigned).await,
        ReplayConflict,
        "replayed re-signed open after abort",
    );
    // A fresh owner signature for the same request id opens a new session.
    let mut fresh = input.clone();
    fresh.owner_request = Some(stamp("open-c", now + 5 * MIN));
    let g2 = ok(s.open_session(fresh.clone()).await, "fresh open");
    assert_ne!(g2.session_id, g1.session_id);
    fx.record(&*s, &g2, 0..1, now).await;
    now += 11 * MIN;
    s.expire_sessions(now).await.expect("expire");
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::RecoveryRequired
    );
    // The open of the expired session is spent too (and past its window).
    fresh.now_ms = now;
    expect_code(
        s.open_session(fresh).await,
        InvalidArgument,
        "expired after the session",
    );

    let head = head_of(&*s, &t, &c).await;
    let signed_at = now;
    let abandon = |req: &str, tag: &str| AbandonInput {
        tenant_id: t.clone(),
        collection_id: c,
        request_id: rid(req),
        baseline_revision: head.access_revision,
        owner_request: stamp(tag, signed_at + 5 * MIN),
        now_ms: signed_at,
    };
    let mut expired = abandon("ab-1", "abandon-a");
    expired.now_ms = now + 5 * MIN;
    expect_code(
        s.abandon_unresolved(expired).await,
        InvalidArgument,
        "expired abandon",
    );
    let out = ok(
        s.abandon_unresolved(abandon("ab-1", "abandon-a")).await,
        "abandon",
    );
    assert_eq!(out.abandoned, 1);
    expect_code(
        s.abandon_unresolved(abandon("ab-1", "abandon-b")).await,
        ReplayConflict,
        "request id reused with another abandon",
    );
    // A later unresolved operation at the same baseline is not abandoned by a replay.
    let mut later = fx.open_input(SessionKind::Search, now);
    later.request_id = Some(rid("op-2"));
    later.owner_request = Some(stamp("open-d", now + 5 * MIN));
    later.ttl_ms = MIN;
    let g3 = ok(s.open_session(later).await, "open after abandon");
    fx.record(&*s, &g3, 0..1, now).await;
    now += 2 * MIN;
    s.expire_sessions(now).await.expect("expire");
    // Still inside the captured signature's acceptance window.
    let mut replay = abandon("ab-1", "abandon-a");
    replay.now_ms = now;
    let r = ok(s.abandon_unresolved(replay).await, "replayed abandon");
    assert_eq!(r.abandoned, 0, "a replay abandons nothing");
    assert_eq!(r.revealed, out.revealed, "the original's windows, not g3's");
    assert_eq!(
        status_of(&*s, &t, &c).await,
        CollectionStatus::RecoveryRequired
    );
    assert_eq!(
        session_of(&*s, &fx, &g3.session_id).await.status,
        SessionStatus::Expired
    );
    // Keys outlive their window by the retention (an instance whose clock lags the collecting
    // one may still accept the signature, F4); the expiry check refuses them from then on.
    let keep = Retention {
        history_ms: 365 * 24 * 60 * MIN,
    };
    let gc = ok(s.gc_history(&t, &c, keep, now + 10 * MIN).await, "gc");
    assert_eq!(gc.owner_requests, 0, "every key is inside the retention");
    assert_eq!(gc.sessions, 0, "nothing inside the retention window");
    let short = Retention {
        history_ms: 2 * MIN,
    };
    // The first operation's keys ended at signed_at - 6 min, the later ones at signed_at + 5.
    let gc = ok(s.gc_history(&t, &c, short, now).await, "gc");
    assert_eq!(
        gc.owner_requests, 3,
        "the three keys of the first operation"
    );
    let gc = ok(
        s.gc_history(&t, &c, short, signed_at + 5 * MIN + MIN).await,
        "gc",
    );
    assert_eq!(gc.owner_requests, 0, "still inside the margin");
    let gc = ok(
        s.gc_history(&t, &c, short, signed_at + 5 * MIN + 2 * MIN)
            .await,
        "gc",
    );
    assert_eq!(gc.owner_requests, 2);
}

/// Released leases are deleted, and `gc_history` bounds every other history table: expired
/// leases, done outbox rows, finished sessions with their windows, operations whose receipts
/// no retry can need any more, finished exports and dropped projection generations (N1).
pub async fn history_is_collected_after_retention(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    const RET: u64 = 60 * MIN;
    let retention = Retention { history_ms: RET };

    // --- managed: leases, operations, outbox, exports, projections ---
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    for (i, g) in ["g1", "g2", "g3"].into_iter().enumerate() {
        ok(
            s.write_records(fx.put(g, None, &[(g, "en")], T0 + i as u64), &fx.signer)
                .await,
            g,
        );
    }
    let lease = |ttl: u64| AcquireLeaseInput {
        tenant_id: t.clone(),
        collection_id: c,
        purpose: LeasePurpose::Scan,
        data_generation: None,
        ttl_ms: ttl,
        now_ms: T0,
    };
    let released = ok(s.acquire_read_lease(lease(MIN)).await, "lease");
    ok(
        s.release_read_lease(&t, &c, released.lease_id).await,
        "release",
    );
    let _expiring = ok(s.acquire_read_lease(lease(MIN)).await, "lease");
    let live = ok(s.acquire_read_lease(lease(3 * RET)).await, "lease");
    let items = ok(s.claim_outbox(10, MIN, T0).await, "claim");
    assert_eq!(items.len(), 3);
    for i in &items[..2] {
        ok(
            s.complete_outbox(i.id, i.claim_token, T0 + 1).await,
            "complete",
        );
    }
    let g = ok(
        s.register_projection_generation(&t, &c, 1, T0).await,
        "gen 1",
    );
    let g2 = ok(
        s.register_projection_generation(&t, &c, 2, T0).await,
        "gen 2",
    );
    ok(
        s.mark_projection_ready(&t, &c, g.generation, 1).await,
        "ready 1",
    );
    ok(
        s.activate_projection_generation(&t, &c, g.generation, None, T0)
            .await,
        "activate 1",
    );
    ok(
        s.mark_projection_ready(&t, &c, g2.generation, 2).await,
        "ready 2",
    );
    ok(
        s.activate_projection_generation(&t, &c, g2.generation, Some(g.generation), T0)
            .await,
        "activate 2",
    );
    ok(
        s.begin_drop_projection(&t, &c, g.generation, T0).await,
        "drop 1",
    );
    ok(
        s.mark_projection_dropped(&t, &c, g.generation, T0).await,
        "dropped 1",
    );
    let e = ExportId::new_random();
    ok(
        create_export(
            &*s,
            CreateExportInput {
                request: None,
                tenant_id: t.clone(),
                collection_id: c,
                export_id: e,
                data_generation: None,
                ttl_ms: MIN,
                now_ms: T0,
            },
        )
        .await,
        "export",
    );
    ok(
        s.finish_export(&t, &c, &e, ExportStatus::Completed, T0 + 1)
            .await,
        "finish export",
    );

    // Inside the retention window only the expired lease goes.
    let early = ok(
        s.gc_history(&t, &c, retention, T0 + 2 * MIN).await,
        "gc early",
    );
    assert_eq!(
        early,
        HistoryGcReport {
            leases: 1,
            ..HistoryGcReport::default()
        }
    );
    assert!(ok(s.get_operation(&t, &c, &rid("g1")).await, "op").is_some());
    ok(
        s.check_read_lease(&t, &c, live.lease_id, T0 + 2 * MIN)
            .await,
        "live lease kept",
    );
    // Done outbox rows: only rows completed at or before the bound, never pending ones.
    assert_eq!(ok(s.gc_outbox(T0, 100).await, "outbox gc"), 0);
    assert_eq!(ok(s.gc_outbox(T0 + 1, 1).await, "outbox gc"), 1);
    assert_eq!(ok(s.gc_outbox(T0 + 1, 100).await, "outbox gc"), 1);
    assert_eq!(ok(s.gc_outbox(FAR, 100).await, "outbox gc"), 0);
    ok(
        s.complete_outbox(items[2].id, items[2].claim_token, T0 + 3)
            .await,
        "pending row survived",
    );

    let late = T0 + RET + MIN;
    let r = ok(s.gc_history(&t, &c, retention, late).await, "gc late");
    assert_eq!(r.operations, 3, "managed receipts past the retention");
    assert_eq!(r.exports, 1);
    assert_eq!(r.projection_generations, 1, "dropped generation 1");
    assert_eq!(r.leases, 0, "the live lease stays");
    assert!(ok(s.get_operation(&t, &c, &rid("g1")).await, "op").is_none());
    expect_code(s.get_export(&t, &c, &e).await, NotFound, "export collected");
    let gens = ok(s.list_projection_generations(&t, &c).await, "gens");
    assert_eq!(
        gens.iter().map(|g| g.generation).collect::<Vec<_>>(),
        vec![g2.generation]
    );
    // A new generation number never reuses a collected one.
    let g3 = ok(
        s.register_projection_generation(&t, &c, 3, late).await,
        "gen 3",
    );
    assert_eq!(g3.generation, g2.generation + 1);
    // Records are untouched.
    assert_eq!(scan_all(&*s, &fx, 3).await.len(), 3);

    // --- private: sessions, windows, unacked receipts, unresolved roots ---
    let mut px = PrivateFixture::loaded(&*s).await;
    let (pt, pc) = (px.tenant.clone(), px.collection);
    let mut now = T0 + MIN;
    let receipt = px.search(&*s, "search-1", now).await;
    let search_rid = rid("search-1");
    // A windowless session that expired.
    let idle = px.open(&*s, SessionKind::Search, now).await;
    now += 11 * MIN;
    s.expire_sessions(now).await.expect("expire idle");
    // An unresolved root: reads, then expiry.
    let lost = px.open(&*s, SessionKind::Search, now).await;
    px.record(&*s, &lost, 0..1, now).await;
    now += 11 * MIN;
    s.expire_sessions(now).await.expect("expire lost");
    assert_eq!(
        status_of(&*s, &pt, &pc).await,
        CollectionStatus::RecoveryRequired
    );

    let far = now + RET + MIN;
    let r = ok(s.gc_history(&pt, &pc, retention, far).await, "gc private");
    // genesis + search-1 collected. The unresolved root stays, and so does the windowless
    // expired search while the head is at its baseline: a recovery open may still name it (the
    // client may have journaled a window the server never recorded, GC-2).
    assert_eq!(r.sessions, 2);
    let kept_idle = session_of(&*s, &px, &idle.session_id).await;
    assert_eq!(kept_idle.status, SessionStatus::Expired);
    let kept = session_of(&*s, &px, &lost.session_id).await;
    assert_eq!(kept.status, SessionStatus::Expired);
    assert_eq!(kept.windows.len(), 1, "unresolved transcript kept");
    // Committed private receipts stay for the incarnation's lifetime, the acknowledged genesis
    // receipt as well as the unacknowledged search receipt (spec §15, GC-1).
    assert_eq!(r.operations, 0);
    let op = ok(s.get_operation(&pt, &pc, &search_rid).await, "op").expect("unacked op kept");
    assert_eq!(op.receipt.as_ref(), Some(&receipt));
    let ack = |at: u64| {
        s.ack_operation(
            &pt,
            &pc,
            &op.request_digest,
            receipt.receipt.checkpoint_commitment,
            at,
        )
    };
    ok(ack(far).await, "late ack");
    let r = ok(s.gc_history(&pt, &pc, retention, far).await, "gc after ack");
    assert_eq!((r.sessions, r.operations), (0, 0));
    let acked = ok(s.get_operation(&pt, &pc, &search_rid).await, "op").expect("acked op kept");
    assert!(acked.acked);
    // An owner whose ACK response was lost repeats it after any amount of GC.
    let much_later = far + 10 * RET;
    let r = ok(
        s.gc_history(&pt, &pc, retention, much_later).await,
        "gc much later",
    );
    assert_eq!((r.sessions, r.operations), (0, 0));
    ok(ack(much_later).await, "repeated ack after GC");
    // The unresolved root is still recoverable after any amount of GC.
    let rec = px
        .open(
            &*s,
            SessionKind::Recovery {
                original_session_id: lost.session_id,
            },
            much_later,
        )
        .await;
    assert_eq!(rec.recorded_windows.len(), 1);
    ok(
        s.abort_session(&pt, &pc, &rec.session_id, rec.fence, much_later, &px.signer)
            .await,
        "abort recovery",
    );
    // Once the owner abandoned the unresolved root and a new search moved the head, neither
    // group can be recovered any more: both go after the retention.
    let head = head_of(&*s, &pt, &pc).await;
    let out = ok(
        s.abandon_unresolved(AbandonInput {
            tenant_id: pt.clone(),
            collection_id: pc,
            request_id: rid("abandon-1"),
            baseline_revision: head.access_revision,
            owner_request: OwnerRequest {
                digest: dg("abandon-1"),
                valid_until_ms: much_later + 5 * MIN,
            },
            now_ms: much_later,
        })
        .await,
        "abandon",
    );
    assert_eq!(out.abandoned, 1);
    let r = ok(
        s.gc_history(&pt, &pc, retention, much_later + RET + 11 * MIN)
            .await,
        "gc after abandon",
    );
    assert_eq!(
        r.sessions, 2,
        "the abandoned group; the windowless root stays while the head is at its baseline"
    );
    px.search(&*s, "search-2", much_later + 1).await;
    let r = ok(
        s.gc_history(&pt, &pc, retention, much_later + RET + 12 * MIN)
            .await,
        "gc after the head moved",
    );
    assert_eq!(r.sessions, 2, "the windowless root and search-2");
    expect_code(
        s.get_session(&pt, &pc, &idle.session_id).await,
        NotFound,
        "windowless expired session collected once the head moved",
    );
    assert_eq!(r.operations, 0, "private receipts stay");
    assert!(ok(s.get_operation(&pt, &pc, &rid("search-2")).await, "op").is_some());
}

/// `gc_history` deletes in pages (`StoreConfig::history_gc_page`): a backlog larger than one
/// page is collected completely by one pass, with the same report as an unpaged pass.
pub async fn history_gc_pages_through_a_backlog(b: Arc<dyn Backend>) {
    let cfg = StoreConfig {
        history_gc_page: 2,
        ..StoreConfig::default()
    };
    let s = ok(b.open(cfg).await, "open");
    const RET: u64 = 60 * MIN;
    let retention = Retention { history_ms: RET };
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    for i in 0..7u64 {
        let g = format!("w{i}");
        ok(
            s.write_records(fx.put(&g, None, &[(g.as_str(), "en")], T0 + i), &fx.signer)
                .await,
            "write",
        );
    }
    for _ in 0..5 {
        ok(
            s.acquire_read_lease(AcquireLeaseInput {
                tenant_id: t.clone(),
                collection_id: c,
                purpose: LeasePurpose::Scan,
                data_generation: None,
                ttl_ms: MIN,
                now_ms: T0,
            })
            .await,
            "lease",
        );
    }
    let r = ok(s.gc_history(&t, &c, retention, T0 + RET + MIN).await, "gc");
    assert_eq!((r.operations, r.leases), (7, 5));
    let r = ok(
        s.gc_history(&t, &c, retention, T0 + RET + MIN).await,
        "gc again",
    );
    assert_eq!(r, HistoryGcReport::default());

    let mut px = PrivateFixture::loaded(&*s).await;
    let (pt, pc) = (px.tenant.clone(), px.collection);
    for i in 0..5u64 {
        px.search(&*s, &format!("search-{i}"), T0 + MIN + i).await;
    }
    let r = ok(
        s.gc_history(&pt, &pc, retention, T0 + 2 * RET).await,
        "gc private",
    );
    assert_eq!(r.sessions, 6, "genesis and five searches");
    assert_eq!(r.operations, 0, "private receipts stay");
}

/// Session expiry does not overwrite an administrative freeze.
pub async fn frozen_collection_stays_frozen_on_expiry(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let mut now = T0 + MIN;
    let g = fx.open(&*s, SessionKind::Search, now).await;
    fx.record(&*s, &g, 0..1, now).await;
    ok(
        s.set_collection_status(&t, &c, CollectionStatus::Frozen, now)
            .await,
        "freeze",
    );
    now += 11 * MIN;
    s.expire_sessions(now).await.expect("expire");
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Frozen);
    expect_code(
        s.open_session(fx.open_input(
            SessionKind::Recovery {
                original_session_id: g.session_id,
            },
            now,
        ))
        .await,
        Unavailable,
        "recovery while frozen",
    );
    // Unfreezing hands the collection to the owner's recovery instead of refusing (the
    // freeze also refuses recovery and abandon, so a refusal left no way out but delete).
    let v = ok(
        s.set_collection_status(&t, &c, CollectionStatus::Active, now)
            .await,
        "unfreeze with an unresolved session",
    );
    assert_eq!(v.status, CollectionStatus::RecoveryRequired);
    // Clearing recovery_required itself is still refused while the session is unresolved.
    expect_code(
        s.set_collection_status(&t, &c, CollectionStatus::Active, now)
            .await,
        RecoveryRequired,
        "clear recovery_required with an unresolved session",
    );
    let r = fx
        .open(
            &*s,
            SessionKind::Recovery {
                original_session_id: g.session_id,
            },
            now,
        )
        .await;
    ok(
        s.abort_session(&t, &c, &r.session_id, r.fence, now, &fx.signer)
            .await,
        "abort the recovery",
    );
    // The owner may also give the operation up.
    let head = head_of(&*s, &t, &c).await;
    let out = ok(
        s.abandon_unresolved(AbandonInput {
            tenant_id: t.clone(),
            collection_id: c,
            request_id: rid("abandon-frozen"),
            baseline_revision: head.access_revision,
            owner_request: OwnerRequest {
                digest: dg("abandon-frozen"),
                valid_until_ms: now + MIN,
            },
            now_ms: now,
        })
        .await,
        "abandon after unfreeze",
    );
    assert_eq!(out.status, CollectionStatus::Active);
    // A freeze without an unresolved session unfreezes to active.
    ok(
        s.set_collection_status(&t, &c, CollectionStatus::Frozen, now)
            .await,
        "freeze again",
    );
    let v = ok(
        s.set_collection_status(&t, &c, CollectionStatus::Active, now)
            .await,
        "unfreeze",
    );
    assert_eq!(v.status, CollectionStatus::Active);
}

/// An export whose producer died (lease expired) no longer freezes the collection.
pub async fn stale_export_freeze_is_lifted(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = PrivateFixture::loaded(&*s).await;
    let (t, c) = (fx.tenant.clone(), fx.collection);
    let now = T0 + MIN;
    let e = ExportId::new_random();
    let pin = ok(
        create_export(
            &*s,
            CreateExportInput {
                request: None,
                tenant_id: t.clone(),
                collection_id: c,
                export_id: e,
                data_generation: None,
                ttl_ms: MIN,
                now_ms: now,
            },
        )
        .await,
        "export",
    );
    assert!(pin.freezes_sessions);
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Frozen);
    // Still live: nothing changes.
    s.expire_sessions(now + 1).await.expect("sweep");
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Frozen);
    let later = now + 2 * MIN;
    s.expire_sessions(later).await.expect("sweep");
    assert_eq!(status_of(&*s, &t, &c).await, CollectionStatus::Active);
    let meta = ok(s.get_collection_meta(&t, &c).await, "meta");
    assert_eq!(meta.frozen_by_export, None);
    let p = ok(s.get_export(&t, &c, &e).await, "export");
    assert_eq!(p.status, ExportStatus::Aborted);
    fx.open(&*s, SessionKind::Search, later).await;

    // Lazily as well: a second dead export is lifted by the next open.
    let e2 = ExportId::new_random();
    // The search opened above (no reads) expires first.
    let t2 = later + 11 * MIN;
    assert_eq!(ok(s.expire_sessions(t2).await, "expire"), 1);
    ok(
        create_export(
            &*s,
            CreateExportInput {
                request: None,
                tenant_id: t.clone(),
                collection_id: c,
                export_id: e2,
                data_generation: None,
                ttl_ms: MIN,
                now_ms: t2,
            },
        )
        .await,
        "export 2",
    );
    fx.open(&*s, SessionKind::Search, t2 + 2 * MIN).await;
    assert_eq!(
        ok(s.get_export(&t, &c, &e2).await, "export 2").status,
        ExportStatus::Aborted
    );
}

/// Managed key rotation commits a new manifest that only raises the key epoch.
pub async fn rotate_manifest_raises_key_epoch(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let fx = ManagedFixture::create(&*s).await;
    let (t, c) = (&fx.tenant, &fx.collection);
    ok(
        s.write_records(fx.put("w1", None, &[("a", "en")], T0), &fx.signer)
            .await,
        "write",
    );
    let before = ok(s.get_collection(t, c).await, "get");
    // An export pinned before the rotation: its items are sealed under the old key epoch.
    let export = |now: u64| CreateExportInput {
        request: Some(ExportRequestKey {
            request_id: rid("x"),
            request_digest: dg("x"),
            join: true,
        }),
        tenant_id: t.clone(),
        collection_id: *c,
        export_id: ExportId::new_random(),
        data_generation: None,
        ttl_ms: MIN,
        now_ms: now,
    };
    let pinned = ok(create_export(&*s, export(T0)).await, "export");
    // A write planned (and sealed) against the pre-rotation manifest, committed only after the
    // rotation below: it must not land under the superseded key epoch.
    let mut slow = fx.put("slow", None, &[("b", "en")], T0);
    slow.manifest_digest = Some(fx.manifest.manifest.manifest_digest());
    let mut m = fx.manifest.manifest.clone();
    m.key_epoch = KeyEpoch(2);
    let input = |m: sec_protocol::manifest::SecurityManifest, req: &str| RotateManifestInput {
        tenant_id: t.clone(),
        collection_id: *c,
        new_manifest: fx.signer.sign_manifest(m),
        request_id: rid(req),
        request_digest: dg(req),
        now_ms: T0,
    };
    let mut changed = m.clone();
    changed.limits.max_batch_records = 4;
    expect_code(
        s.rotate_manifest(input(changed, "bad"), &fx.signer).await,
        InvalidArgument,
        "rotation changes another field",
    );
    let mut same = m.clone();
    same.key_epoch = KeyEpoch(1);
    expect_code(
        s.rotate_manifest(input(same, "same"), &fx.signer).await,
        InvalidArgument,
        "epoch does not increase",
    );
    let r = ok(
        s.rotate_manifest(input(m.clone(), "rot"), &fx.signer).await,
        "rotate",
    );
    assert_eq!(r.receipt.operation, Operation::RotateKey);
    let r2 = ok(
        s.rotate_manifest(input(m.clone(), "rot"), &fx.signer).await,
        "rotate retry",
    );
    assert_eq!(r, r2);
    let after = ok(s.get_collection(t, c).await, "get");
    assert_eq!(after.manifest.manifest.key_epoch, KeyEpoch(2));
    assert_eq!(after.manifest_digest, m.manifest_digest());
    assert_eq!(after.head.head.manifest_digest, m.manifest_digest());
    assert_ne!(after.policy_digest, before.policy_digest);
    assert_eq!(
        after.head.head.access_revision,
        before.head.head.access_revision + 1
    );
    // The running export stays readable; a retry of its request is not answered with the new
    // manifest, neither while it runs nor later.
    ok(
        s.export_records(t, c, &pinned.export_id, None, 10, T0 + 1)
            .await,
        "page of the export",
    );
    for now in [T0 + 1, T0 + 2 * MIN] {
        expect_code(
            s.create_export(export(now)).await,
            StaleRevision,
            "export retry after a rotation",
        );
    }
    // Records remain readable at the new head.
    let page = ok(
        s.scan_records(t, c, after.head.head.data_generation, None, 10)
            .await,
        "scan",
    );
    assert_eq!(page.records.len(), 1);
    expect_code(
        s.write_records(slow, &fx.signer).await,
        StaleRevision,
        "write planned against the pre-rotation manifest",
    );
    let mut fresh = fx.put("fresh", None, &[("b", "en")], T0);
    fresh.manifest_digest = Some(m.manifest_digest());
    ok(
        s.write_records(fresh, &fx.signer).await,
        "write planned against the rotated manifest",
    );
}

/// The GC sweep lists live collections in a stable order, page by page.
pub async fn gc_listing_pages(b: Arc<dyn Backend>) {
    let s = store(&b).await;
    let a = ManagedFixture::create(&*s).await;
    let p = PrivateFixture::create(&*s).await;
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page = ok(s.list_collections_for_gc(after.clone(), 1).await, "list");
        if page.is_empty() {
            break;
        }
        assert_eq!(page.len(), 1);
        after = page.last().cloned();
        all.extend(page);
    }
    let mut sorted = all.clone();
    sorted.sort();
    assert_eq!(all, sorted);
    for (t, c) in [(&a.tenant, a.collection), (&p.tenant, p.collection)] {
        assert!(
            all.iter()
                .any(|k| k.tenant_id == *t && k.collection_id == c),
            "listed"
        );
    }
}
