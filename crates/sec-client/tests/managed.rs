//! managed_payload through the SDK: authority pinning, writes with verified receipts,
//! dropped-response retries, request-id reuse, operations, exports, search (Qdrant) and
//! collection deletion. MemStore always; PgStore + Qdrant when configured.

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::*;
use sec_client::records::{delete_request, managed_record, write_request};
use sec_client::{ErrorCode, ManifestBuilder, SecClient, new_request_id};
use sec_crypto::sign::SigningKey;
use sec_protocol::ids::{DisplayName, KeyEpoch, KeyId};
use sec_protocol::manifest::Limits;
use sec_protocol::profile::{Distance, PublicFieldKind};
use sec_protocol::request::OperationStatus;
use sec_protocol::wire::{
    AckRequest, CreateCollectionRequest, CreateExportRequest, GetRecordsRequest, PublicFilter,
    PublicValue, SearchQuery, SearchRequest,
};

#[tokio::test]
async fn authority_must_be_pinned_or_tofu() {
    let h = Harness::start(Options::default()).await.expect("harness");

    // No pin and no TOFU: refused at build time.
    let e = SecClient::builder(&h.base)
        .bearer_token(TOKEN)
        .no_proxy()
        .build()
        .expect_err("pin required");
    assert_eq!(e.code, ErrorCode::InvalidArgument);

    // Wrong pinned key: the served authority is refused.
    let wrong = SigningKey::generate()
        .expect("key")
        .key_ref(KeyId::new("authority-1").expect("kid"));
    let c = SecClient::builder(&h.base)
        .bearer_token(TOKEN)
        .authority_key(wrong)
        .no_proxy()
        .build()
        .expect("client");
    let e = c.capabilities().await.expect_err("wrong authority");
    assert!(
        matches!(
            e.code,
            ErrorCode::SignatureInvalid | ErrorCode::IntegrityViolation
        ),
        "{e:?}"
    );

    // Explicit TOFU accepts the served key; the pinned client agrees with it.
    let tofu = SecClient::builder(&h.base)
        .bearer_token(TOKEN)
        .trust_on_first_use(true)
        .no_proxy()
        .build()
        .expect("client");
    let caps = tofu.capabilities().await.expect("caps");

    // Response bodies are capped: a body above max_response_bytes is LIMIT_EXCEEDED.
    let small = SecClient::builder(&h.base)
        .bearer_token(TOKEN)
        .authority_key(h.authority())
        .max_response_bytes(64)
        .no_proxy()
        .build()
        .expect("client");
    let e = small.capabilities().await.expect_err("capped response");
    assert_eq!(e.code, ErrorCode::LimitExceeded);
    assert!(sec_client::verify::same_key(
        &caps.authority_key,
        &h.authority()
    ));
    let pinned = h.client().capabilities().await.expect("caps");
    assert!(
        pinned
            .managed_keys
            .iter()
            .any(|k| k.key_id.as_str() == MANAGED_KEY)
    );
    h.finish().await;
}

#[tokio::test]
async fn managed_flow_mem() {
    let h = Harness::start(Options::default()).await.expect("harness");
    managed_flow(&h, None).await;
    h.finish().await;
}

#[tokio::test]
async fn managed_flow_pg_qdrant() {
    let Some(q) = qdrant_env() else { return };
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        qdrant: Some(q.clone()),
        ..Options::default()
    })
    .await
    else {
        return;
    };
    managed_flow(&h, Some(&q)).await;
    h.finish().await;
}

async fn managed_flow(h: &Harness, qdrant: Option<&QdrantEnv>) {
    let proxy = FaultProxy::start(&h.base).await;
    let client = h.client_at(&proxy.base, fast_retry(4));
    let caps = client.capabilities().await.expect("capabilities");
    assert!(caps.supports(
        sec_protocol::profile::Profile::ManagedPayload,
        sec_protocol::profile::Operation::WriteRecords
    ));

    let manifest = ManifestBuilder::new(
        tenant(),
        DisplayName::new("sdk-managed").expect("name"),
        4,
        Distance::Cosine,
    )
    .limits(Limits {
        max_batch_records: 16,
        ..Limits::default()
    })
    .public_field(path("lang"), PublicFieldKind::Keyword)
    .public_field(path("year"), PublicFieldKind::Integer)
    .managed_payload(
        &caps.authority_key,
        KeyId::new(MANAGED_KEY).expect("kid"),
        KeyEpoch(1),
    )
    .expect("manifest");
    let cid = manifest.collection_id;
    let create = CreateCollectionRequest {
        request_id: new_request_id("create").expect("rid"),
        manifest: manifest.clone(),
        owner_signature: None,
    };
    let view = client.create_collection(&create).await.expect("create");
    // Creating again with the same request is idempotent.
    let again = client
        .create_collection(&create)
        .await
        .expect("create again");
    assert_eq!(again.manifest, view.manifest);

    // ---- write with a dropped response: the SDK retries the same bytes, same receipt ----
    let data: Vec<(String, Vec<f32>)> = vectors(6, 4, 7)
        .into_iter()
        .enumerate()
        .map(|(i, v)| (format!("doc-{i}"), v))
        .collect();
    let records = data
        .iter()
        .enumerate()
        .map(|(i, (id, v))| {
            let mut prot = BTreeMap::new();
            prot.insert(path("body"), format!("secret body {i}"));
            managed_record(
                lid(id),
                v.clone(),
                prot,
                public(if i % 2 == 0 { "ko" } else { "en" }, 2020 + i as i64),
            )
        })
        .collect::<Vec<_>>();
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .build()
        .expect("meta");
    let req = write_request(meta.clone(), records.clone());
    proxy.add_rule(Rule::new("/records:write", Fault::DropResponse).times(1));
    let receipt = client.write_records(&req).await.expect("write after retry");
    let sent = proxy.matching("/records:write");
    assert_eq!(sent.len(), 2, "one dropped response and one retry");
    assert!(sent.iter().all(|e| e.forwarded));
    assert_eq!(sent[0].body, sent[1].body, "retry resent identical bytes");
    assert_eq!(receipt.receipt.status, OperationStatus::Committed);
    assert_eq!(receipt.receipt.data_generation, 1);

    // An explicit resend of the same prepared request returns the same receipt.
    let prepared = client.prepare_write(&req).expect("prepare");
    assert_eq!(prepared.body(), sent[0].body.as_slice());
    let resent = client.send_write(&prepared, &req).await.expect("resend");
    assert_eq!(resent, receipt);

    // The operation is visible with the same receipt; acknowledge it.
    let op = client
        .get_operation(&meta.request_id, Some(&cid))
        .await
        .expect("operation");
    assert_eq!(op.status, OperationStatus::Committed);
    assert_eq!(op.receipt.as_ref(), Some(&receipt));
    client
        .ack_operation(
            &meta.request_id,
            &AckRequest {
                tenant_id: tenant(),
                collection_id: cid,
                request_digest: receipt.receipt.request_digest,
                checkpoint_commitment: None,
            },
        )
        .await
        .expect("ack");

    // ---- same request id, different body: REPLAY_CONFLICT ----
    let mut changed = req.clone();
    changed.records.truncate(1);
    let e = client
        .write_records(&changed)
        .await
        .expect_err("replay conflict");
    assert_eq!(e.code, ErrorCode::ReplayConflict);

    // ---- reads ----
    let got = client
        .get_records(
            &cid,
            &GetRecordsRequest {
                tenant_id: tenant(),
                ids: vec![lid("doc-0"), lid("doc-1"), lid("nope")],
                revision: None,
                decrypt: true,
            },
        )
        .await
        .expect("get");
    assert_eq!(got.records.len(), 2);
    assert_eq!(got.missing, vec![lid("nope")]);
    let r0 = got
        .records
        .iter()
        .find(|r| r.logical_id == lid("doc-0"))
        .expect("doc-0");
    assert_eq!(
        r0.protected.as_ref().expect("decrypted")[&path("body")],
        "secret body 0"
    );

    // ---- search (managed projection in Qdrant) ----
    if let Some(_q) = qdrant {
        h.state
            .wait_projected(&tenant(), &cid, 1, Duration::from_secs(30))
            .await
            .expect("projection");
        let query = data[3].1.clone();
        let sr = client
            .search(
                &cid,
                &SearchRequest {
                    tenant_id: tenant(),
                    request_id: new_request_id("search").expect("rid"),
                    query: SearchQuery::Vector(query.clone()),
                    filter: None,
                    limit: 3,
                    with_public: true,
                    revision: None,
                },
            )
            .await
            .expect("search");
        let ids: Vec<String> = sr.hits.iter().map(|h| h.logical_id.to_string()).collect();
        assert_eq!(ids, brute_top_k(&data, &query, 3));
        let filtered = client
            .search(
                &cid,
                &SearchRequest {
                    tenant_id: tenant(),
                    request_id: new_request_id("search").expect("rid"),
                    query: SearchQuery::Vector(query.clone()),
                    filter: Some(PublicFilter::Match {
                        path: path("lang"),
                        value: PublicValue::Keyword("ko".into()),
                    }),
                    limit: 6,
                    with_public: false,
                    revision: None,
                },
            )
            .await
            .expect("filtered search");
        let ko: Vec<(String, Vec<f32>)> = data.iter().step_by(2).cloned().collect();
        let ids: Vec<String> = filtered
            .hits
            .iter()
            .map(|h| h.logical_id.to_string())
            .collect();
        assert_eq!(ids, brute_top_k(&ko, &query, 6));
    }

    // ---- delete records ----
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .build()
        .expect("meta");
    let del = client
        .delete_records(&delete_request(meta, vec![lid("doc-5")]))
        .await
        .expect("delete");
    assert_eq!(del.receipt.data_generation, 2);

    // ---- export (verified export manifest) ----
    let export = client
        .create_export(
            &cid,
            &CreateExportRequest {
                paged: false,
                tenant_id: tenant(),
                request_id: new_request_id("export").expect("rid"),
                revision: None,
            },
        )
        .await
        .expect("export");
    assert_eq!(export.items.len(), 5);
    let status = client
        .get_export(&cid, &export.manifest.manifest.export_id)
        .await
        .expect("export status");
    assert_eq!(status.status, sec_client::views::ExportState::Completed);
    assert_eq!(status.export_id, export.manifest.manifest.export_id);

    // A tampered export manifest is rejected by the verifier.
    let mut tampered = export.manifest.clone();
    tampered.manifest.item_count += 1;
    let verifier = client.verifier().await.expect("verifier");
    assert!(verifier.verify_export_manifest(&tampered).is_err());
    // The service's content digest matches the client's item digests; a changed, dropped or
    // reordered item is detected under the authentic manifest.
    sec_client::verify::verify_export_content(&export).expect("content digest");
    let mut changed = export.clone();
    if let sec_protocol::wire::ExportItem::Record(r) = &mut changed.items[0] {
        r.version_revision += 1;
    } else {
        panic!("managed export items are records");
    }
    let e = sec_client::verify::verify_export_content(&changed).expect_err("changed item");
    assert_eq!(e.code, ErrorCode::IntegrityViolation);
    let mut reordered = export.clone();
    reordered.items.swap(0, 1);
    assert!(sec_client::verify::verify_export_content(&reordered).is_err());
    let mut dropped = export.clone();
    dropped.items.pop();
    dropped.manifest.manifest.item_count -= 1;
    assert!(sec_client::verify::verify_export_content(&dropped).is_err());

    // ---- delete the collection (drops its projections) ----
    client
        .delete_collection(&cid, &new_request_id("drop").expect("rid"))
        .await
        .expect("delete collection");
    let e = client.get_collection(&cid).await.expect_err("deleted");
    assert_eq!(e.code, ErrorCode::NotFound);
    if let Some(q) = qdrant {
        q.wait_dropped(&cid).await;
    }
}

/// The profile of a collection comes from the served manifest, which an operator holding the
/// service authority key can replace. An anchor that pinned a client_ckks_storage manifest for
/// a collection id refuses reads and exports of that id served under another profile (here a
/// real managed_payload collection with the same id stands in for the substitute). Before the
/// fix every owner and freshness check was skipped as soon as the served profile was not
/// client_ckks_storage. A collection the anchor never pinned reads as before and is not pinned.
#[tokio::test]
async fn anchored_collection_id_refuses_a_manifest_of_another_profile() {
    use std::sync::Arc;

    use sec_client::RecordFreshness;
    use sec_protocol::profile::Profile;

    let h = Harness::start(Options::default()).await.expect("harness");
    let client = h.client();
    let caps = client.capabilities().await.expect("capabilities");
    let manifest = ManifestBuilder::new(
        tenant(),
        DisplayName::new("sdk-profile-swap").expect("name"),
        4,
        Distance::Cosine,
    )
    .managed_payload(
        &caps.authority_key,
        KeyId::new(MANAGED_KEY).expect("kid"),
        KeyEpoch(1),
    )
    .expect("manifest");
    let cid = manifest.collection_id;
    client
        .create_collection(&CreateCollectionRequest {
            request_id: new_request_id("create").expect("rid"),
            manifest: manifest.clone(),
            owner_signature: None,
        })
        .await
        .expect("create");
    let meta = client
        .meta(&cid)
        .await
        .expect("meta")
        .build()
        .expect("meta");
    let records = vec![managed_record(
        lid("doc-0"),
        vec![1.0, 0.0, 0.0, 0.0],
        BTreeMap::new(),
        Default::default(),
    )];
    client
        .write_records(&write_request(meta, records))
        .await
        .expect("write");

    let dir = tempfile::tempdir().expect("dir");
    let anchored = |anchor| {
        SecClient::builder(&h.base)
            .bearer_token(TOKEN)
            .authority_key(h.authority())
            .no_proxy()
            .record_freshness(anchor)
            .build()
            .expect("client")
    };
    let get = GetRecordsRequest {
        tenant_id: tenant(),
        ids: vec![lid("doc-0")],
        revision: None,
        decrypt: false,
    };
    let export = || CreateExportRequest {
        paged: false,
        tenant_id: tenant(),
        request_id: new_request_id("export").expect("rid"),
        revision: None,
    };

    // The anchor knows this collection id as client_ckks_storage.
    let mut owned = manifest.clone();
    owned.profile = Profile::ClientCkksStorage;
    let anchor = Arc::new(RecordFreshness::at(dir.path().join("pinned")));
    anchor.check_manifest(&owned).expect("pin");
    let c = anchored(anchor);
    let e = c.get_records(&cid, &get).await.expect_err("profile swap");
    assert_eq!(e.code, ErrorCode::IntegrityViolation, "{e:?}");
    let e = c
        .create_export(&cid, &export())
        .await
        .expect_err("profile swap");
    assert_eq!(e.code, ErrorCode::IntegrityViolation, "{e:?}");

    // An anchor that never saw the collection reads it and pins nothing for it.
    let fresh = Arc::new(RecordFreshness::at(dir.path().join("fresh")));
    let c = anchored(fresh.clone());
    assert_eq!(
        c.get_records(&cid, &get).await.expect("get").records.len(),
        1
    );
    c.create_export(&cid, &export()).await.expect("export");
    fresh
        .check_manifest(&owned)
        .expect("the managed collection was not pinned");
    h.finish().await;
}
