//! Collection freshness anchor (`HeadFreshness`), batch search and paged exports through the
//! SDK, on MemStore.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::private::*;
use common::*;
use sec_ckks::CkksBackend;
use sec_ckks::fake::FakeBackend;
use sec_client::records::{
    delete_request, managed_record, trusted_plaintext_record, write_request,
};
use sec_client::verify::verify_export_content;
use sec_client::{
    ErrorCode, HeadFreshness, ManifestBuilder, RetryPolicy, SecClient, new_request_id,
};
use sec_protocol::ids::{CollectionId, DisplayName, KeyEpoch, KeyId};
use sec_protocol::manifest::{Limits, SecurityManifest};
use sec_protocol::profile::{Distance, PublicFieldKind};
use sec_protocol::wire::{
    CreateCollectionRequest, CreateExportRequest, ExportItem, GetRecordsRequest, PublicFilter,
    PublicValue, SearchBatchRequest, SearchQuery, SearchRequest,
};

fn builder(name: &str, limits: Limits) -> ManifestBuilder {
    ManifestBuilder::new(
        tenant(),
        DisplayName::new(name).expect("name"),
        4,
        Distance::Cosine,
    )
    .limits(limits)
    .public_field(path("lang"), PublicFieldKind::Keyword)
    .public_field(path("year"), PublicFieldKind::Integer)
}

fn fake() -> Arc<dyn CkksBackend> {
    Arc::new(FakeBackend::new(64))
}

async fn trusted_harness(material: Arc<Material>) -> Harness {
    Harness::start_with(
        material,
        None,
        Options {
            ckks_backends: vec![fake()],
            ..Options::default()
        },
    )
    .await
    .expect("harness")
}

/// Client of `h` whose collection heads are anchored at `path`.
fn anchored(h: &Harness, path: &std::path::Path) -> SecClient {
    SecClient::builder(&h.base)
        .bearer_token(TOKEN)
        .authority_key(h.authority())
        .no_proxy()
        .retry_policy(RetryPolicy::none())
        .head_freshness(Arc::new(HeadFreshness::at(path)))
        .build()
        .expect("client")
}

async fn trusted_manifest(c: &SecClient) -> SecurityManifest {
    let caps = c.capabilities().await.expect("caps");
    builder(
        "sdk-trusted",
        Limits {
            max_batch_records: 64,
            ..Limits::default()
        },
    )
    .trusted_ckks(
        &caps.authority_key,
        KeyId::new(MANAGED_KEY).expect("kid"),
        KeyEpoch(1),
        &caps.ckks_profiles[0],
        None,
        true,
        true,
    )
    .expect("manifest")
}

async fn create(c: &SecClient, m: &SecurityManifest) {
    c.create_collection(&CreateCollectionRequest {
        request_id: rid("create"),
        manifest: m.clone(),
        owner_signature: None,
    })
    .await
    .expect("create");
}

async fn write(c: &SecClient, id: &CollectionId, record: &str) -> sec_client::Result<()> {
    let meta = c.meta(id).await?.build()?;
    let r = trusted_plaintext_record(lid(record), vec![1.0, 0.0, 0.0, 0.0], public("en", 1));
    c.write_records(&write_request(meta, vec![r])).await?;
    Ok(())
}

fn search(request: &str, vector: [f32; 4], filter: Option<PublicFilter>) -> SearchRequest {
    SearchRequest {
        tenant_id: tenant(),
        request_id: rid(request),
        query: SearchQuery::Vector(vector.to_vec()),
        filter,
        limit: 3,
        with_public: true,
        revision: None,
    }
}

fn get(record: &str, revision: Option<u64>) -> GetRecordsRequest {
    GetRecordsRequest {
        tenant_id: tenant(),
        ids: vec![lid(record)],
        revision,
        decrypt: false,
    }
}

fn export(request: &str) -> CreateExportRequest {
    CreateExportRequest {
        tenant_id: tenant(),
        request_id: rid(request),
        revision: None,
        paged: false,
    }
}

/// Two services with the same authority key stand in for one service before and after its
/// database was restored from an old backup: the second store holds a validly signed earlier
/// state of the same collection. Without an anchor every answer of it is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchored_client_refuses_a_restored_older_state() {
    let material = Arc::new(Material::new());
    let now = trusted_harness(material.clone()).await;
    let restored = trusted_harness(material).await;
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("heads");
    let c = anchored(&now, &path);
    let m = trusted_manifest(&c).await;
    let id = m.collection_id;
    for (h, writes) in [(&now, 3), (&restored, 1)] {
        let plain = h.client();
        create(&plain, &m).await;
        for i in 0..writes {
            write(&plain, &id, &format!("r{i}")).await.expect("write");
        }
    }
    // The current state: reads, searches, exports and writes pass and raise the mark.
    c.get_records(&id, &get("r2", None)).await.expect("read");
    write(&c, &id, "r3").await.expect("write");
    let found = c
        .search(&id, &search("s-1", [1.0, 0.0, 0.0, 0.0], None))
        .await
        .expect("search");
    assert_eq!(found.scanned, Some(4));
    c.create_export(&id, &export("e-1")).await.expect("export");

    // The older state, seen by a new client process over the same anchor file.
    let old = anchored(&restored, &path);
    let refused = |r: sec_client::Result<()>, what: &str| {
        let e = r.expect_err(what);
        assert_eq!(e.code, ErrorCode::IntegrityViolation, "{what}: {e:?}");
    };
    refused(old.get_collection(&id).await.map(|_| ()), "view");
    refused(
        old.create_export(&id, &export("e-2")).await.map(|_| ()),
        "export",
    );
    refused(write(&old, &id, "r9").await, "write");
    let request = |i| search(i, [1.0, 0.0, 0.0, 0.0], None);
    refused(old.search(&id, &request("s-2")).await.map(|_| ()), "search");
    let batch = SearchBatchRequest {
        tenant_id: tenant(),
        searches: vec![request("s-3"), request("s-4")],
    };
    refused(old.search_batch(&id, &batch).await.map(|_| ()), "batch");
    refused(
        old.get_records(&id, &get("r0", None)).await.map(|_| ()),
        "read",
    );
    // A write sent anyway (its metadata from a client without the anchor) gets a receipt that
    // is not above the mark: the head then shows the rollback.
    let meta = restored
        .client()
        .meta(&id)
        .await
        .expect("meta")
        .build()
        .expect("meta");
    let r = trusted_plaintext_record(lid("x"), vec![1.0, 0.0, 0.0, 0.0], public("en", 1));
    refused(
        old.write_records(&write_request(meta, vec![r]))
            .await
            .map(|_| ()),
        "receipt",
    );
    // Without the anchor the same reads pass: the signatures are valid.
    restored
        .client()
        .get_records(&id, &get("r0", None))
        .await
        .expect("unanchored read");
    // After an announced restore the client accepts the state and anchors it again.
    HeadFreshness::at(&path).forget(&id).expect("forget");
    old.get_collection(&id).await.expect("accepted");
    refused(
        {
            write(&old, &id, "r5").await.expect("write");
            HeadFreshness::at(&path)
                .floor(&id)
                .expect("floor")
                .check_generation(1)
        },
        "the new mark",
    );

    // A deleted collection that is served again.
    let plain = now.client();
    plain.get_collection(&id).await.expect("still there");
    let c2 = anchored(&now, &dir.path().join("other"));
    c2.get_collection(&id).await.expect("view");
    let gone = anchored(&restored, &dir.path().join("other"));
    c2.delete_collection(&id, &rid("drop"))
        .await
        .expect("delete");
    refused(gone.get_collection(&id).await.map(|_| ()), "deleted");
    now.finish().await;
    restored.finish().await;
}

/// An exact retry returns the earlier receipt; that alone is no rollback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchored_client_accepts_retries() {
    let h = trusted_harness(Arc::new(Material::new())).await;
    let dir = tempfile::tempdir().expect("dir");
    let c = anchored(&h, &dir.path().join("heads"));
    let m = trusted_manifest(&c).await;
    let id = m.collection_id;
    create(&c, &m).await;
    let meta = c.meta(&id).await.expect("meta").build().expect("meta");
    let record = trusted_plaintext_record(lid("a"), vec![1.0, 0.0, 0.0, 0.0], public("en", 1));
    let first = write_request(meta, vec![record]);
    let receipt = c.write_records(&first).await.expect("write");
    write(&c, &id, "b").await.expect("write");
    assert_eq!(c.write_records(&first).await.expect("retry"), receipt);
    let whole = c.create_export(&id, &export("e")).await.expect("export");
    write(&c, &id, "c").await.expect("write");
    let again = c.create_export(&id, &export("e")).await.expect("retry");
    assert_eq!(again.manifest, whole.manifest);
    // An explicit past revision is no rollback either.
    let past = c.get_records(&id, &get("b", Some(1))).await.expect("past");
    assert_eq!(past.missing, vec![lid("b")]);
    create(&c, &m).await;
    let meta = c.meta(&id).await.expect("meta").build().expect("meta");
    c.delete_records(&delete_request(meta, vec![lid("a")]))
        .await
        .expect("delete");
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_search_equals_single_searches() {
    let h = trusted_harness(Arc::new(Material::new())).await;
    let c = h.client();
    let m = trusted_manifest(&c).await;
    let id = m.collection_id;
    create(&c, &m).await;
    let data = vectors(30, 4, 3);
    let records = data
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let lang = if i % 2 == 0 { "ko" } else { "en" };
            trusted_plaintext_record(lid(&format!("r{i:02}")), v.clone(), public(lang, i as i64))
        })
        .collect();
    let meta = c.meta(&id).await.expect("meta").build().expect("meta");
    c.write_records(&write_request(meta, records))
        .await
        .expect("write");
    let korean = PublicFilter::Match {
        path: path("lang"),
        value: PublicValue::Keyword("ko".into()),
    };
    let queries = |tag: &str| {
        vec![
            search(&format!("{tag}-1"), [1.0, 0.2, 0.0, 0.0], None),
            search(
                &format!("{tag}-2"),
                [0.0, 1.0, -0.5, 0.0],
                Some(korean.clone()),
            ),
        ]
    };
    let batch = |searches| SearchBatchRequest {
        tenant_id: tenant(),
        searches,
    };
    let all = c
        .search_batch(&id, &batch(queries("b")))
        .await
        .expect("batch");
    for (q, got) in queries("s").iter().zip(&all.results) {
        assert_eq!(&c.search(&id, q).await.expect("search"), got);
    }
    let e = c
        .search_batch(&id, &batch(vec![]))
        .await
        .expect_err("empty");
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    h.finish().await;
}

/// A managed collection whose whole export does not fit one response.
async fn large_collection(c: &SecClient) -> CollectionId {
    let caps = c.capabilities().await.expect("caps");
    let m = builder(
        "sdk-large",
        Limits {
            max_batch_records: 64,
            max_response_bytes: 16 << 10,
            ..Limits::default()
        },
    )
    .managed_payload(
        &caps.authority_key,
        KeyId::new(MANAGED_KEY).expect("kid"),
        KeyEpoch(1),
    )
    .expect("manifest");
    create(c, &m).await;
    for b in 0..2 {
        let records = (0..60)
            .map(|i| {
                managed_record(
                    lid(&format!("r{b}-{i:02}")),
                    vec![1.0, 0.0, 0.0, 0.0],
                    BTreeMap::from([(path("body"), format!("body {i}"))]),
                    public("en", i),
                )
            })
            .collect();
        let meta = c
            .meta(&m.collection_id)
            .await
            .expect("meta")
            .build()
            .expect("meta");
        c.write_records(&write_request(meta, records))
            .await
            .expect("write");
    }
    m.collection_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exports_are_read_in_verified_pages() {
    let h = Harness::start(Options::default()).await.expect("harness");
    let c = h.client();
    let id = large_collection(&c).await;
    let e = c
        .create_export(&id, &export("whole"))
        .await
        .expect_err("one response");
    assert_eq!(e.code, ErrorCode::LimitExceeded);
    let mut raw = export("whole");
    raw.paged = true;
    let e = c.create_export(&id, &raw).await.expect_err("paged");
    assert_eq!(e.code, ErrorCode::InvalidArgument);

    let all = c.export_all(&id, rid("all"), None).await.expect("export");
    assert_eq!(all.items.len(), 120);
    verify_export_content(&all).expect("content");
    let status = c
        .get_export(&id, &all.manifest.manifest.export_id)
        .await
        .expect("status");
    assert_eq!(status.status, sec_client::views::ExportState::Completed);

    // Page by page; the lease expires in between and the export goes on where it was.
    let mut p = c
        .paged_export(&id, rid("pages"), None)
        .await
        .expect("start");
    let first = p.next_page().await.expect("page").expect("items");
    assert_eq!(p.items_read(), first.len() as u64);
    let meta = c.meta(&id).await.expect("meta").build().expect("meta");
    c.delete_records(&delete_request(meta, vec![lid("r1-59")]))
        .await
        .expect("a later write does not change the export");
    h.clock.advance(3_600_000);
    let mut items = first;
    let mut pages = 1;
    while let Some(page) = p.next_page().await.expect("page") {
        items.extend(page);
        pages += 1;
    }
    assert!(pages > 2, "{pages} pages");
    assert_eq!(items.len(), 120);
    p.verify().expect("complete");
    let manifest = p.finish().await.expect("finish");
    assert_eq!(manifest.manifest.item_count, 120);

    // An export that was not read to its end does not finish; it is released.
    let mut p = c.paged_export(&id, rid("part"), None).await.expect("start");
    p.next_page().await.expect("page");
    let export_id = p.export_id();
    let e = p.finish().await.expect_err("incomplete");
    assert_eq!(e.code, ErrorCode::IntegrityViolation);
    let status = c.get_export(&id, &export_id).await.expect("status");
    assert_eq!(status.status, sec_client::views::ExportState::Aborted);
    // An empty collection.
    let caps = c.capabilities().await.expect("caps");
    let m = builder("sdk-empty", Limits::default())
        .managed_payload(
            &caps.authority_key,
            KeyId::new(MANAGED_KEY).expect("kid"),
            KeyEpoch(1),
        )
        .expect("manifest");
    create(&c, &m).await;
    let none = c
        .export_all(&m.collection_id, rid("none"), None)
        .await
        .expect("empty export");
    assert!(none.items.is_empty());
    h.finish().await;
}

/// A private collection exports its ORAM buckets in pages. It is frozen until the export is
/// finished, so the exported tree is one state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_export_in_pages_freezes_until_it_is_finished() {
    let h = Harness::start(Options::default()).await.expect("harness");
    let f = PrivateFixture::new(true);
    let c = h.client();
    let mut pc = f.create_and_build(c.clone(), 60_000).await;
    let id = f.collection_id;
    let mut p = c
        .paged_export(&id, new_request_id("exp").expect("rid"), None)
        .await
        .expect("start");
    let mut buckets = 0;
    let mut frozen = false;
    while let Some(page) = p.next_page().await.expect("page") {
        assert!(page.iter().all(|i| matches!(i, ExportItem::Bucket(_))));
        buckets += page.len() as u64;
        if !frozen {
            let e = pc.search(&f.vector(0), 1).await.expect_err("frozen");
            assert_eq!(e.code, ErrorCode::Unavailable, "{e:?}");
            frozen = true;
        }
    }
    assert!(frozen);
    let m = p.finish().await.expect("finish");
    assert_eq!(m.manifest.item_count, buckets);
    assert!(!m.manifest.root_set.is_empty());
    pc.search(&f.vector(0), 1).await.expect("thawed");
    h.finish().await;
}
