//! Every route on MemStore + the fake CKKS backend (no Qdrant, no PostgreSQL).

mod common;

use std::sync::Arc;

use common::suite::{HookedBackend, fake_backend};
use common::*;
use sec_ckks::CkksBackend;
use sec_protocol::wire::{
    CollectionView, GetRecordsRequest, SearchQuery, SearchRequest, WriteRecordsRequest,
};
use sec_service::clock::Clock;
use sec_state::{MemStore, StoreConfig};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_on_memstore() {
    let fake = fake_backend();
    let h = Harness::start(Options {
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    })
    .await
    .expect("harness");
    common::suite::run(&h, &fake).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fake_backend_needs_explicit_opt_in() {
    let fake = fake_backend();
    let material = Arc::new(Material::new());
    let text = config_text(
        &material,
        &Options {
            allow_fake: false,
            ..Options::default()
        },
    );
    let cfg = sec_service::Config::from_toml_str(&text).expect("config");
    let err = sec_service::ServiceBuilder::new(cfg)
        .with_store(Arc::new(MemStore::new(StoreConfig::default())))
        .with_ckks_backend(fake as Arc<dyn CkksBackend>)
        .build()
        .await
        .expect_err("fake backend must be refused");
    assert!(err.to_string().contains("fake"), "{err}");
}

/// A CKKS context dedicated to tenant A (`ckks.contexts.tenants`) is invisible and unusable for
/// tenant B: no profile in its capabilities, no public key, no collection on it. Shared
/// contexts let B decrypt A's ciphertexts by ingesting them into its own collection and
/// searching basis vectors (SECURITY_MODEL §2.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tenant_scoped_ckks_context_is_refused_to_other_tenants() {
    let fake = fake_backend();
    let digest = fake.context_info().await.unwrap().context_digest;
    let name = fake.context_info().await.unwrap().profile_name;
    let h = Harness::start(Options {
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ckks_tenants: Some(vec![TENANT_A]),
        ..Options::default()
    })
    .await
    .expect("harness");
    let public = format!("/sec/v1/ckks/{}/public", digest.to_b64());
    let listed = |v: &serde_json::Value| {
        v["ckks_profiles"]
            .as_array()
            .expect("profiles")
            .iter()
            .any(|p| p["context_digest"] == json!(digest))
    };
    // Tenant A sees and uses the context.
    let (s, v) = h.get("/sec/v1/capabilities", TOK_ADMIN).await;
    assert_eq!(s, 200, "{v}");
    assert!(listed(&v), "{v}");
    let (s, v) = h.get(&public, TOK_ADMIN).await;
    assert_eq!(s, 200, "{v}");
    let owner = Owner::new();
    let m = trusted_manifest(&h, TENANT_A, 4, &name, digest, &owner);
    h.create(TOK_ADMIN, &m, None).await;
    // Tenant B gets the same answers as for an unknown context.
    let (s, v) = h.get("/sec/v1/capabilities", TOK_B).await;
    assert_eq!(s, 200, "{v}");
    assert!(!listed(&v), "{v}");
    let (s, v) = h.get(&public, TOK_B).await;
    assert_eq!(code(&v), "CONTEXT_MISMATCH", "{s} {v}");
    let m = trusted_manifest(&h, TENANT_B, 4, &name, digest, &owner);
    let (s, v) = h
        .post(
            "/sec/v1/collections",
            TOK_B,
            &json!({"request_id": "b-create", "manifest": m, "owner_signature": null}),
        )
        .await;
    assert_eq!(code(&v), "CONTEXT_MISMATCH", "{s} {v}");
    h.finish().await;
}

/// Spec §18: a manifest whose `max_public_context_bytes` the context's public material
/// exceeds is refused at creation (`LIMIT_EXCEEDED`); the measured size fits the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ckks_public_context_limit_is_enforced_at_create() {
    let fake = fake_backend();
    let info = fake.context_info().await.unwrap();
    let h = Harness::start(Options {
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    })
    .await
    .expect("harness");
    let owner = Owner::new();
    let mut m = trusted_manifest(
        &h,
        TENANT_A,
        4,
        &info.profile_name,
        info.context_digest,
        &owner,
    );
    m.limits.max_public_context_bytes = 1;
    let (s, v) = h
        .post(
            "/sec/v1/collections",
            TOK_ADMIN,
            &json!({"request_id": "small-ctx", "manifest": m, "owner_signature": null}),
        )
        .await;
    assert_eq!(code(&v), "LIMIT_EXCEEDED", "{s} {v}");
    let m = trusted_manifest(
        &h,
        TENANT_A,
        4,
        &info.profile_name,
        info.context_digest,
        &owner,
    );
    h.create(TOK_ADMIN, &m, None).await;
    h.finish().await;
}

async fn trusted_collection(
    h: &Harness,
    digest: sec_protocol::Digest32,
    name: &str,
) -> CollectionView {
    let owner = Owner::new();
    let m = trusted_manifest(h, TENANT_A, 4, name, digest, &owner);
    let created = h.create(TOK_ADMIN, &m, None).await;
    let recs = (0..40)
        .map(|i| {
            plain_ckks_record(
                &format!("p{i:02}"),
                vec![1.0, i as f32 / 10.0, 0.0, 0.0],
                "en",
                2000 + i,
            )
        })
        .collect();
    let body = WriteRecordsRequest {
        meta: meta(h, &created, "seed", None),
        records: recs,
    };
    // 40 records > batch limit 16: write in three requests.
    let WriteRecordsRequest { meta: _, records } = body;
    let mut it = records.into_iter();
    let mut n = 0;
    loop {
        let chunk: Vec<_> = it.by_ref().take(16).collect();
        if chunk.is_empty() {
            break;
        }
        let (s, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
        assert_eq!(s, 200);
        let view: CollectionView = serde_json::from_value(v).expect("view");
        h.ok(
            &coll_path(&created, "/records:write"),
            TOK_ADMIN,
            &WriteRecordsRequest {
                meta: meta(h, &view, &format!("seed{n}"), None),
                records: chunk,
            },
        )
        .await;
        n += 1;
    }
    created
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scan_fails_without_partial_results_when_its_lease_expires() {
    let fake = fake_backend();
    let clock = Clock::new();
    let hooked = Arc::new(HookedBackend {
        inner: fake.clone(),
        hook: tokio::sync::Mutex::new(None),
    });
    let h = Harness::start(Options {
        ckks_backends: vec![hooked.clone() as Arc<dyn CkksBackend>],
        clock: clock.clone(),
        ..Options::default()
    })
    .await
    .expect("harness");
    let info = fake.info().clone();
    let created = trusted_collection(&h, info.context_digest, &info.profile_name).await;
    // Advance the clock past the scan lease while the first batch is being scored.
    let c = clock.clone();
    *hooked.hook.lock().await = Some(Box::pin(async move { c.advance(10 * 60_000) }));
    let mut req = SearchRequest {
        tenant_id: tenant(TENANT_A),
        request_id: rid("lease"),
        query: SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
        filter: None,
        limit: 3,
        with_public: false,
        revision: None,
    };
    let (s, v) = h
        .post(&coll_path(&created, "/search"), TOK_READER, &req)
        .await;
    assert_eq!(code(&v), "LEASE_FENCED", "{v}");
    assert_eq!(s, sec_protocol::ErrorCode::LeaseFenced.http_status());
    assert!(v.get("hits").is_none());
    // Without the hook the same search succeeds.
    req.request_id = rid("lease2");
    let ok = h
        .ok(&coll_path(&created, "/search"), TOK_READER, &req)
        .await;
    assert_eq!(ok["hits"].as_array().expect("hits").len(), 3);
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_after_scan_start_is_not_visible() {
    let fake = fake_backend();
    let hooked = Arc::new(HookedBackend {
        inner: fake.clone(),
        hook: tokio::sync::Mutex::new(None),
    });
    let h = Arc::new(
        Harness::start(Options {
            ckks_backends: vec![hooked.clone() as Arc<dyn CkksBackend>],
            ..Options::default()
        })
        .await
        .expect("harness"),
    );
    let info = fake.info().clone();
    let created = trusted_collection(&h, info.context_digest, &info.profile_name).await;
    let (_, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    let before: CollectionView = serde_json::from_value(v).expect("view");
    // While the first batch is scored, write a record that would be the best match.
    let h2 = h.clone();
    let view2 = before.clone();
    *hooked.hook.lock().await = Some(Box::pin(async move {
        let w = WriteRecordsRequest {
            meta: meta(&h2, &view2, "during-scan", None),
            records: vec![plain_ckks_record(
                "zbest",
                vec![0.0, 0.0, 0.0, 1.0],
                "en",
                1,
            )],
        };
        let (s, v) = h2
            .post(&coll_path(&view2, "/records:write"), TOK_ADMIN, &w)
            .await;
        assert_eq!(s, 200, "{v}");
    }));
    let req = SearchRequest {
        tenant_id: tenant(TENANT_A),
        request_id: rid("pin"),
        query: SearchQuery::Vector(vec![0.0, 0.0, 0.0, 1.0]),
        filter: None,
        limit: 1,
        with_public: false,
        revision: None,
    };
    let r = h
        .ok(&coll_path(&created, "/search"), TOK_READER, &req)
        .await;
    assert_eq!(r["applied_revision"], before.head.head.data_generation);
    assert_ne!(r["hits"][0]["logical_id"], "zbest");
    assert_eq!(r["scanned"], 40);
    // The next search sees it.
    let mut req2 = req.clone();
    req2.request_id = rid("pin2");
    let r = h
        .ok(&coll_path(&created, "/search"), TOK_READER, &req2)
        .await;
    assert_eq!(r["hits"][0]["logical_id"], "zbest");
    let h = Arc::try_unwrap(h).ok().expect("sole owner");
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_key_reseals_under_the_new_epoch() {
    let store = MemStore::new(StoreConfig::default());
    let h = Harness::start(Options {
        store: StoreChoice::Mem(store.clone()),
        ..Options::default()
    })
    .await
    .expect("harness");
    let m = managed_manifest(&h, TENANT_A, 4);
    let created = h.create(TOK_ADMIN, &m, None).await;
    let recs: Vec<_> = (0..16)
        .map(|i| {
            managed_record(
                &format!("k{i:02}"),
                vec![1.0, i as f32, 0.0, 0.0],
                &format!("body {i}"),
                "en",
                2000,
            )
        })
        .collect();
    for (n, chunk) in recs.chunks(8).enumerate() {
        let (_, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
        let view: CollectionView = serde_json::from_value(v).expect("view");
        h.ok(
            &coll_path(&created, "/records:write"),
            TOK_ADMIN,
            &WriteRecordsRequest {
                meta: meta(&h, &view, &format!("kw{n}"), None),
                records: chunk.to_vec(),
            },
        )
        .await;
    }
    // Rotation without a newer epoch is a no-op.
    let r = h
        .ok(
            &coll_path(&created, "/keys:rotate"),
            TOK_ADMIN,
            &json!({"request_id": "rot0"}),
        )
        .await;
    assert_eq!(r["rotated_records"], 0);
    let (material, _) = h.stop();
    // The operator adds epoch 2 and restarts.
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
    .expect("restart");
    let (s, v) = h
        .post(
            &coll_path(&created, "/keys:rotate"),
            TOK_READER,
            &json!({"request_id": "rot1"}),
        )
        .await;
    assert_eq!(code(&v), "PERMISSION_DENIED", "{s} {v}");
    let r = h
        .ok(
            &coll_path(&created, "/keys:rotate"),
            TOK_ADMIN,
            &json!({"request_id": "rot1"}),
        )
        .await;
    assert_eq!(r["key_epoch"], 2);
    assert_eq!(r["rotated_records"], 16);
    // The rotation re-signs the manifest at the new key epoch (no silent epoch drift).
    let (_, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    let rotated: CollectionView = serde_json::from_value(v).expect("view");
    assert_eq!(rotated.manifest.manifest.key_epoch.0, 2);
    assert_ne!(
        rotated.manifest.manifest.manifest_digest(),
        created.manifest.manifest.manifest_digest()
    );
    sec_crypto::sign::verify_signed_manifest(&rotated.manifest).expect("re-signed manifest");
    let ids: Vec<_> = (0..16).map(|i| lid(&format!("k{i:02}"))).collect();
    let get = |decrypt| GetRecordsRequest {
        tenant_id: tenant(TENANT_A),
        ids: ids.clone(),
        revision: None,
        decrypt,
    };
    let g = h
        .ok(&coll_path(&created, "/records:get"), TOK_ADMIN, &get(false))
        .await;
    for rec in g["records"].as_array().expect("records") {
        assert_eq!(rec["sealed"]["body"]["key_epoch"], 2, "{rec}");
    }
    let d = h
        .ok(&coll_path(&created, "/records:get"), TOK_ADMIN, &get(true))
        .await;
    assert_eq!(d["records"][7]["protected"]["body"], "body 7");
    // The previous generation (epoch 1 envelopes) still opens.
    let mut old = get(true);
    old.revision = Some(2);
    let d = h
        .ok(&coll_path(&created, "/records:get"), TOK_ADMIN, &old)
        .await;
    assert_eq!(d["records"][3]["protected"]["body"], "body 3");
    // Writes planned under the pre-rotation manifest land after the rotation: every record is
    // back under epoch 1 (the same id set as the rotation's batch). A retry of the same
    // rotation request must re-seal them; before the fix the batch got the same sub-request id
    // and digest as the committed one, was answered from its stored receipt without writing,
    // and the rotation never ended (or reported success with the records still stale).
    use sec_state::StateStore as _;
    let cid = created.manifest.manifest.collection_id;
    let old_versions = store
        .get_records(&tenant(TENANT_A), &cid, &ids, Some(2))
        .await
        .expect("old versions");
    assert_eq!(old_versions.found.len(), 16);
    store
        .write_records(
            sec_state::WriteOp {
                nonce: None,
                tenant_id: tenant(TENANT_A),
                collection_id: cid,
                request_id: rid("late-old-epoch-write"),
                request_digest: sec_protocol::sha256(b"late-old-epoch-write"),
                operation: sec_protocol::profile::Operation::WriteRecords,
                expected_revision: None,
                // As if from a path that does not bind the planned manifest.
                manifest_digest: None,
                expires_at_ms: h.state.clock.now_ms() + 60_000,
                mutations: old_versions
                    .found
                    .into_iter()
                    .map(|r| sec_state::RecordMutation::Put {
                        logical_id: r.logical_id,
                        content: r.content,
                    })
                    .collect(),
                now_ms: h.state.clock.now_ms(),
            },
            &*h.state.authority,
        )
        .await
        .expect("late write");
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        h.ok(
            &coll_path(&created, "/keys:rotate"),
            TOK_ADMIN,
            &json!({"request_id": "rot1"}),
        ),
    )
    .await
    .expect("the retried rotation ends");
    assert_eq!(r["rotated_records"], 16, "{r}");
    let g = h
        .ok(&coll_path(&created, "/records:get"), TOK_ADMIN, &get(false))
        .await;
    for rec in g["records"].as_array().expect("records") {
        assert_eq!(rec["sealed"]["body"]["key_epoch"], 2, "{rec}");
    }
    // New writes use the latest epoch.
    let (_, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    let view: CollectionView = serde_json::from_value(v).expect("view");
    h.ok(
        &coll_path(&created, "/records:write"),
        TOK_ADMIN,
        &WriteRecordsRequest {
            meta: meta(&h, &view, "after", None),
            records: vec![managed_record(
                "new",
                vec![1.0, 1.0, 0.0, 0.0],
                "fresh",
                "en",
                1,
            )],
        },
    )
    .await;
    let g = h
        .ok(
            &coll_path(&created, "/records:get"),
            TOK_ADMIN,
            &GetRecordsRequest {
                tenant_id: tenant(TENANT_A),
                ids: vec![lid("new")],
                revision: None,
                decrypt: false,
            },
        )
        .await;
    assert_eq!(g["records"][0]["sealed"]["body"]["key_epoch"], 2);
    let r = h
        .ok(
            &coll_path(&created, "/keys:rotate"),
            TOK_ADMIN,
            &json!({"request_id": "rot2"}),
        )
        .await;
    assert_eq!(r["rotated_records"], 0);
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonce_floor_detects_restore_and_reincarnate_recovers() {
    let store = MemStore::new(StoreConfig::default());
    let fake = fake_backend();
    let h = Harness::start(Options {
        store: StoreChoice::Mem(store.clone()),
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    })
    .await
    .expect("harness");
    let m = managed_manifest(&h, TENANT_A, 4);
    let created = h.create(TOK_ADMIN, &m, None).await;
    h.ok(
        &coll_path(&created, "/records:write"),
        TOK_ADMIN,
        &WriteRecordsRequest {
            meta: meta(&h, &created, "f1", None),
            records: vec![
                managed_record("a", vec![1.0, 0.0, 0.0, 0.0], "alpha", "en", 1),
                managed_record("b", vec![0.0, 1.0, 0.0, 0.0], "beta", "de", 2),
            ],
        },
    )
    .await;
    let owner = Owner::new();
    let (cname, cdigest) = client_context();
    let cm = client_manifest(TENANT_A, 4, cname, cdigest, &owner);
    let client = h
        .create(TOK_ADMIN, &cm, Some(owner.sign_manifest(&cm)))
        .await;
    let (material, _) = h.stop();
    // Simulate a database restore: the floor outside the database is ahead of the store.
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(material.path("nonce.floor"))
            .expect("floor");
        writeln!(
            f,
            "{}",
            json!({"kind": "writer", "key_id": MANAGED_KEY, "key_epoch": 1, "writer_epoch": 1000})
        )
        .expect("append");
    }
    let h = Harness::start_with(
        material.clone(),
        None,
        Options {
            store: StoreChoice::Mem(store.clone()),
            ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
            ..Options::default()
        },
    )
    .await
    .expect("restart");
    let (_, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    let view: CollectionView = serde_json::from_value(v).expect("view");
    let (s, v) = h
        .post(
            &coll_path(&created, "/records:write"),
            TOK_ADMIN,
            &WriteRecordsRequest {
                meta: meta(&h, &view, "f2", None),
                records: vec![managed_record(
                    "c",
                    vec![1.0, 1.0, 0.0, 0.0],
                    "gamma",
                    "en",
                    3,
                )],
            },
        )
        .await;
    assert_eq!(code(&v), "RECOVERY_REQUIRED", "{s} {v}");
    // Reads still work.
    let d = h
        .ok(
            &coll_path(&created, "/records:get"),
            TOK_ADMIN,
            &GetRecordsRequest {
                tenant_id: tenant(TENANT_A),
                ids: vec![lid("a")],
                revision: None,
                decrypt: true,
            },
        )
        .await;
    assert_eq!(d["records"][0]["protected"]["body"], "alpha");
    // Client-keyed collections are refused with a clear message.
    let err = sec_service::admin::reincarnate(
        &h.state,
        &tenant(TENANT_A),
        &client.manifest.manifest.collection_id,
    )
    .await
    .expect_err("client-keyed");
    assert!(err.message.contains("re-import"), "{}", err.message);
    assert_eq!(h.state.readiness().await.managed_writes, Some(false));
    // `qdrant-sec admin reincarnate` runs in its own process: its own state and nonce floor
    // instance over the same floor file and database.
    let cli_opts = Options {
        store: StoreChoice::Mem(store.clone()),
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    };
    let mut cli = sec_service::ServiceBuilder::new(
        sec_service::config::Config::from_toml_str(&config_text(&material, &cli_opts))
            .expect("config"),
    )
    .with_store(Arc::new(store.reopen()) as Arc<dyn sec_state::StateStore>)
    .without_projector();
    cli = cli.with_ckks_backend(fake.clone() as Arc<dyn CkksBackend>);
    let cli = cli.build().await.expect("admin process");
    let report = sec_service::admin::reincarnate(
        &cli,
        &tenant(TENANT_A),
        &created.manifest.manifest.collection_id,
    )
    .await
    .expect("reincarnate");
    assert_eq!(report.copied_records, 2);
    // Re-running is a resume of the same reincarnation (ids recorded in the floor), not a
    // second copy.
    let again = sec_service::admin::reincarnate(
        &cli,
        &tenant(TENANT_A),
        &created.manifest.manifest.collection_id,
    )
    .await
    .expect("resume");
    assert_eq!(again.new_collection_id, report.new_collection_id);
    assert_eq!(again.new_incarnation_id, report.new_incarnation_id);
    cli.shutdown();
    let (s, v) = h
        .get(
            &format!("/sec/v1/collections/{}/manifest", report.new_collection_id),
            TOK_ADMIN,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let new_view: CollectionView = serde_json::from_value(v).expect("view");
    assert_eq!(
        new_view.manifest.manifest.incarnation_id,
        report.new_incarnation_id
    );
    h.ok(
        &coll_path(&new_view, "/records:write"),
        TOK_ADMIN,
        &WriteRecordsRequest {
            meta: meta(&h, &new_view, "f3", None),
            records: vec![managed_record(
                "c",
                vec![1.0, 1.0, 0.0, 0.0],
                "gamma",
                "en",
                3,
            )],
        },
    )
    .await;
    let d = h
        .ok(
            &coll_path(&new_view, "/records:get"),
            TOK_ADMIN,
            &GetRecordsRequest {
                tenant_id: tenant(TENANT_A),
                ids: vec![lid("a"), lid("b"), lid("c")],
                revision: None,
                decrypt: true,
            },
        )
        .await;
    assert_eq!(d["records"][1]["protected"]["body"], "beta");
    assert_eq!(d["records"][2]["protected"]["body"], "gamma");
    // The old incarnation is frozen.
    let (_, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    assert_eq!(v["status"], "frozen");
    // The running service saw the blessing without a restart (above); a restart keeps it
    // (recorded in the floor file).
    let (material, _) = h.stop();
    let h = Harness::start_with(
        material,
        None,
        Options {
            store: StoreChoice::Mem(store),
            ckks_backends: vec![fake as Arc<dyn CkksBackend>],
            ..Options::default()
        },
    )
    .await
    .expect("restart");
    let (_, v) = h.get(&coll_path(&new_view, "/manifest"), TOK_ADMIN).await;
    let nv: CollectionView = serde_json::from_value(v).expect("view");
    h.ok(
        &coll_path(&nv, "/records:write"),
        TOK_ADMIN,
        &WriteRecordsRequest {
            meta: meta(&h, &nv, "f4", None),
            records: vec![managed_record(
                "d",
                vec![1.0, 1.0, 1.0, 0.0],
                "delta",
                "en",
                4,
            )],
        },
    )
    .await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrency_limit_maps_to_unavailable() {
    let material = Arc::new(Material::new());
    let mut text = config_text(&material, &Options::default());
    text = text.replace("global_concurrency = 64", "global_concurrency = 1");
    let cfg = sec_service::Config::from_toml_str(&text).expect("config");
    let state = sec_service::ServiceBuilder::new(cfg)
        .with_store(Arc::new(MemStore::new(StoreConfig::default())))
        .build()
        .await
        .expect("build");
    // Hold the only permit.
    let permit = state
        .concurrency
        .clone()
        .try_acquire_owned()
        .expect("permit");
    let (addr, server) =
        sec_service::rest::spawn(state.clone(), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("bind");
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let r = http
        .get(format!("http://{addr}/sec/v1/capabilities"))
        .bearer_auth(TOK_ADMIN)
        .send()
        .await
        .expect("send");
    assert_eq!(r.status().as_u16(), 503);
    let v: serde_json::Value = r.json().await.expect("json");
    assert_eq!(code(&v), "UNAVAILABLE");
    // Health is exempt.
    let r = http
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("send");
    assert_eq!(r.status().as_u16(), 200);
    drop(permit);
    let r = http
        .get(format!("http://{addr}/sec/v1/capabilities"))
        .bearer_auth(TOK_ADMIN)
        .send()
        .await
        .expect("send");
    assert_eq!(r.status().as_u16(), 200);
    server.abort();
    state.shutdown();
}

/// The manifest's `max_response_bytes` is enforced on collection responses, and the admin
/// status / GC / export-abort operations work on a live collection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_limit_and_admin_operations() {
    let store = MemStore::new(StoreConfig::default());
    let h = Harness::start(Options {
        store: StoreChoice::Mem(store.clone()),
        ..Options::default()
    })
    .await
    .expect("harness");
    let mut m = managed_manifest(&h, TENANT_A, 4);
    m.limits.max_response_bytes = 1024;
    let created = h.create(TOK_ADMIN, &m, None).await;
    let big = "x".repeat(2000);
    h.ok(
        &coll_path(&created, "/records:write"),
        TOK_ADMIN,
        &WriteRecordsRequest {
            meta: meta(&h, &created, "w1", None),
            records: vec![managed_record("a", vec![1.0, 0.0, 0.0, 0.0], &big, "en", 1)],
        },
    )
    .await;
    let get = |decrypt| GetRecordsRequest {
        tenant_id: tenant(TENANT_A),
        ids: vec![lid("a")],
        revision: None,
        decrypt,
    };
    let (s, v) = h
        .post(&coll_path(&created, "/records:get"), TOK_ADMIN, &get(true))
        .await;
    assert_eq!(code(&v), "LIMIT_EXCEEDED", "{s} {v}");
    let cid = created.manifest.manifest.collection_id;
    let t = tenant(TENANT_A);
    // An export larger than max_response_bytes stops while it is built (not after the whole
    // collection was materialized) and is aborted, lifting nothing it should not.
    let (s, v) = h
        .post(
            &coll_path(&created, "/exports"),
            TOK_ADMIN,
            &sec_protocol::wire::CreateExportRequest {
                paged: false,
                tenant_id: tenant(TENANT_A),
                request_id: sec_protocol::ids::RequestId::new("big-export").expect("rid"),
                revision: None,
            },
        )
        .await;
    assert_eq!(code(&v), "LIMIT_EXCEEDED", "{s} {v}");
    // The export itself failed (Aborted), not a completed export whose response the dispatcher
    // refused afterwards.
    let exports = store.exports(&t, &cid).expect("exports");
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].status, sec_state::ExportStatus::Aborted);
    let meta_after = h
        .state
        .store
        .get_collection_meta(&t, &cid)
        .await
        .expect("meta");
    assert_eq!(meta_after.frozen_by_export, None);

    // Administrative freeze and unfreeze.
    let st = sec_service::admin::set_status(
        &h.state,
        &t,
        &cid,
        sec_protocol::wire::CollectionStatus::Frozen,
    )
    .await
    .expect("freeze");
    assert_eq!(st, sec_protocol::wire::CollectionStatus::Frozen);
    let (_, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    let view: CollectionView = serde_json::from_value(v).expect("view");
    assert_eq!(view.status, sec_protocol::wire::CollectionStatus::Frozen);
    let (s, v) = h
        .post(
            &coll_path(&created, "/records:write"),
            TOK_ADMIN,
            &WriteRecordsRequest {
                meta: meta(&h, &view, "w2", None),
                records: vec![managed_record("b", vec![0.0, 1.0, 0.0, 0.0], "b", "en", 2)],
            },
        )
        .await;
    assert_ne!(s, 200, "frozen collections take no writes: {v}");
    sec_service::admin::set_status(
        &h.state,
        &t,
        &cid,
        sec_protocol::wire::CollectionStatus::Active,
    )
    .await
    .expect("unfreeze");
    // GC runs on demand (the background task runs the same pass).
    sec_service::admin::gc(&h.state, &t, &cid)
        .await
        .expect("gc");
    // Aborting an unknown export is NOT_FOUND.
    let e = sec_service::admin::export_abort(
        &h.state,
        &t,
        &cid,
        &sec_protocol::ids::ExportId::new_random(),
    )
    .await
    .expect_err("unknown export");
    assert_eq!(e.code, sec_protocol::ErrorCode::NotFound);
    h.finish().await;
}

/// A request cut off by `limits.request_timeout_ms` drops the command future; it must still
/// leave an audit record (`OUTCOME_PENDING`, `detail = "cut_off"`). Before the fix the audit
/// event was written only after the command returned, so nothing was recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_cut_off_by_the_deadline_is_audited() {
    let fake = fake_backend();
    let hooked = Arc::new(HookedBackend {
        inner: fake.clone(),
        hook: tokio::sync::Mutex::new(None),
    });
    let h = Harness::start(Options {
        ckks_backends: vec![hooked.clone() as Arc<dyn CkksBackend>],
        limits_extra: "request_timeout_ms = 1000".into(),
        ..Options::default()
    })
    .await
    .expect("harness");
    let info = fake.info().clone();
    let created = trusted_collection(&h, info.context_digest, &info.profile_name).await;
    // Scoring stalls far past the request deadline.
    *hooked.hook.lock().await = Some(Box::pin(tokio::time::sleep(
        std::time::Duration::from_secs(30),
    )));
    let req = SearchRequest {
        tenant_id: tenant(TENANT_A),
        request_id: rid("cut-off"),
        query: SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
        filter: None,
        limit: 3,
        with_public: false,
        revision: None,
    };
    let (_, v) = h
        .post(&coll_path(&created, "/search"), TOK_READER, &req)
        .await;
    assert_eq!(code(&v), "OUTCOME_PENDING", "{v}");
    let audit_path = h.material.path("audit.log");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(&audit_path).unwrap_or_default();
        let hit = text.lines().any(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap_or_default();
            v["operation"] == "search"
                && v["subject"] == "reader-a"
                && v["result"] == "OUTCOME_PENDING"
                && v["detail"] == "cut_off"
        });
        if hit {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no audit record of the cut-off search: {text}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    h.finish().await;
}
