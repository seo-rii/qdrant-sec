//! Synthetic legacy scroll JSON (envelopes produced with the `sec_crypto::legacy` encoders):
//! scroll reading, inventory verdicts, verification and the owner-side extraction, including
//! wrong context / identity / checkpoint rejections (spec §22 "migration").

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use common::*;
use sec_migrate::descriptor::{LegacyApi, LegacyCollectionDescriptor, LegacyPrivateDescriptor};
use sec_migrate::extract::{ExtractInputs, extract};
use sec_migrate::inventory::{MigrationPath, Verdict, inventory};
use sec_migrate::owner::{LegacyCheckpointRef, PlaintextRecord, PlaintextSource, TrustBasis};
use sec_migrate::plan::{DestinationPlan, PlainFieldPolicy};
use sec_migrate::run::verify_source;
use sec_migrate::scroll::{FileScrollSource, LegacySnapshot, read_snapshot};
use sec_protocol::ErrorCode;
use sec_protocol::profile::Profile;
use serde_json::{Value, json};

const DIM: usize = 8;

async fn snapshot(files: Vec<PathBuf>) -> LegacySnapshot {
    let mut src = FileScrollSource::new("test", files).expect("source");
    read_snapshot("docs", &mut src, 1_000)
        .await
        .expect("snapshot")
}

fn plan(v: Value) -> DestinationPlan {
    let mut base = json!({
        "tenant_id": TENANT,
        "display_name": "docs-v2",
        "public_fields": [{"path": "lang", "kind": "keyword"}],
        "managed_key": {"key_id": MANAGED_KEY, "key_epoch": 1},
        "ckks_profile": "fake-ckks",
    });
    if let (Some(b), Some(o)) = (base.as_object_mut(), v.as_object()) {
        for (k, x) in o {
            b.insert(k.clone(), x.clone());
        }
    }
    serde_json::from_value(base).expect("plan")
}

fn managed_points(coll: &str, n: usize) -> Vec<Value> {
    vectors(n, DIM, 5)
        .into_iter()
        .enumerate()
        .map(|(i, v)| {
            let id = (i + 1).to_string();
            json!({
                "id": i + 1,
                "vector": v,
                "payload": {
                    "body": managed_marker(coll, &id, "body", &format!("secret body {id}"), 5),
                    "lang": if i % 2 == 0 { "en" } else { "ko" },
                    "note": format!("plain note {id}"),
                }
            })
        })
        .collect()
}

fn client_points(coll: &str, n: usize) -> Vec<Value> {
    let signer = client_signer();
    (0..n)
        .map(|i| {
            let id = (i + 1).to_string();
            json!({
                "id": i + 1,
                "payload": {
                    // AES-GCM: the legacy ciphertext is the plaintext (`client secret N`)
                    // plus the 16-byte tag.
                    "secret": client_payload_marker_for(
                        coll,
                        &id,
                        "secret",
                        &signer,
                        format!("client secret {id}").len(),
                    ),
                    "lang": "en",
                    "$qdrant_sec_vectors": {
                        "embedding": client_ckks_marker(coll, &id, "embedding", DIM as u64, &signer)
                    }
                }
            })
        })
        .collect()
}

fn trusted_points(coll: &str, n: usize) -> Vec<Value> {
    (0..n)
        .map(|i| {
            let id = (i + 1).to_string();
            json!({
                "id": i + 1,
                "payload": {
                    "lang": "ko",
                    "$qdrant_sec_vectors": {"embedding": trusted_ckks_marker(coll, &id, "embedding", DIM as u64)}
                }
            })
        })
        .collect()
}

fn plaintext_for(
    n: usize,
    with_payload: bool,
    checkpoint: Option<LegacyCheckpointRef>,
) -> PlaintextSource {
    let records = vectors(n, DIM, 5)
        .into_iter()
        .enumerate()
        .map(|(i, v)| PlaintextRecord {
            id: (i + 1).to_string(),
            vector: Some(v),
            payload: if with_payload {
                BTreeMap::from([("secret".to_owned(), format!("client secret {}", i + 1))])
            } else {
                BTreeMap::new()
            },
        })
        .collect();
    PlaintextSource::new(COLL, checkpoint, records).expect("source")
}

fn migratable(v: &Verdict) -> (Profile, MigrationPath) {
    match v {
        Verdict::Migratable { target, path, .. } => (*target, *path),
        Verdict::StaysOnLegacy { reasons } => panic!("stays on legacy: {reasons:?}"),
    }
}

fn stays(v: &Verdict) -> String {
    match v {
        Verdict::StaysOnLegacy { reasons } => reasons.join("; "),
        Verdict::Migratable { target, .. } => panic!("unexpectedly migratable to {target}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Scroll reading
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn scroll_files_are_chained_and_checked() {
    let dir = tempfile::tempdir().expect("dir");
    let points = managed_points(COLL, 7);
    let files = write_scroll(dir.path(), &points, 3);
    assert_eq!(files.len(), 3);
    let snap = snapshot(files.clone()).await;
    assert_eq!(snap.points.len(), 7);
    assert_eq!(snap.pages, 3);
    // The same data gives the same digest; a changed envelope another one.
    assert_eq!(
        snap.source_digest(),
        snapshot(files.clone()).await.source_digest()
    );

    // Pages out of order: the second file does not start at the announced offset.
    let mut src =
        FileScrollSource::new("t", vec![files[0].clone(), files[2].clone()]).expect("src");
    let e = read_snapshot("docs", &mut src, 100)
        .await
        .expect_err("order");
    assert_eq!(e.code, ErrorCode::IntegrityViolation);
    // A file left over after the chain ended.
    let one = tempfile::tempdir().expect("dir");
    let single = write_scroll(one.path(), &points, 10);
    let mut src =
        FileScrollSource::new("t", vec![single[0].clone(), files[1].clone()]).expect("src");
    assert!(read_snapshot("docs", &mut src, 100).await.is_err());
    // Duplicate point ids.
    let dup = tempfile::tempdir().expect("dir");
    let mut pts = points.clone();
    pts.push(points[0].clone());
    let f = write_scroll(dup.path(), &pts, 100);
    let mut src = FileScrollSource::new("t", f).expect("src");
    assert!(read_snapshot("docs", &mut src, 100).await.is_err());
    // max_points bound.
    let mut src = FileScrollSource::new("t", files).expect("src");
    assert_eq!(
        read_snapshot("docs", &mut src, 5)
            .await
            .expect_err("bound")
            .code,
        ErrorCode::LimitExceeded
    );
    // Not a scroll response.
    let bad = dir.path().join("bad.json");
    std::fs::write(
        &bad,
        br#"{"result": {"points": []}, "status": {"error": "x"}}"#,
    )
    .expect("w");
    let mut src = FileScrollSource::new("t", vec![bad]).expect("src");
    assert!(read_snapshot("docs", &mut src, 100).await.is_err());
}

// ---------------------------------------------------------------------------------------------
// Inventory verdicts
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn inventory_reports_providers_keys_and_verdicts() {
    let dir = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(dir.path(), &managed_points(COLL, 6), 4)).await;
    let inv = inventory(&snap, &descriptor(json!({}))).expect("inventory");
    assert_eq!(inv.point_count, 6);
    assert_eq!(inv.providers.get("payload/aes-256-gcm@v1"), Some(&6));
    assert_eq!(inv.key_uses.len(), 1);
    assert_eq!(inv.key_uses[0].rk_epoch, Some(RK_EPOCH));
    assert_eq!(inv.key_uses[0].encryption_epoch, Some((1, 5)));
    assert!(inv.fields.plain.contains("lang") && inv.fields.managed.contains("body"));
    assert_eq!(
        migratable(&inv.verdict),
        (Profile::ManagedPayload, MigrationPath::ManagedReencrypt)
    );
    assert!(inv.capabilities.iter().all(|c| c.supported));
    // The report is JSON and carries no plaintext.
    let text = serde_json::to_string(&inv).expect("json");
    assert!(!text.contains("secret body"));

    // Client CKKS -> client_ckks_storage via owner re-binding.
    let d2 = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(d2.path(), &client_points(COLL, 3), 10)).await;
    let storage = json!({"vector_name": "embedding", "used_apis": ["upsert", "retrieve"]});
    let inv = inventory(&snap, &descriptor(storage)).expect("inv");
    assert_eq!(
        migratable(&inv.verdict),
        (Profile::ClientCkksStorage, MigrationPath::ClientRebind)
    );
    // Server-side scoring of client CKKS queries has no v2 equivalent with the same trust
    // model (client_ckks_storage is storage only): searched collections stay.
    let why = stays(
        &inventory(&snap, &descriptor(json!({"vector_name": "embedding"})))
            .expect("inv")
            .verdict,
    );
    assert!(why.contains("Nearest"), "{why}");
    assert_eq!(inv.contexts.len(), 1);
    assert_eq!(
        inv.contexts[0].context_digest.as_deref(),
        Some(LEGACY_CKKS_CONTEXT)
    );
    assert_eq!(inv.signature_key_ids.get(CLIENT_SIGN_KID), Some(&3));
    // ... but CKKS recommend/discover/group stay on the legacy service.
    for api in ["recommend", "discover", "group"] {
        let inv = inventory(
            &snap,
            &descriptor(json!({"vector_name": "embedding", "used_apis": ["upsert", api]})),
        )
        .expect("inv");
        let why = stays(&inv.verdict);
        assert!(why.to_lowercase().contains(api), "{why}");
    }

    // Trusted CKKS -> trusted_ckks via plaintext ingest.
    let d3 = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(d3.path(), &trusted_points(COLL, 3), 10)).await;
    let inv = inventory(&snap, &descriptor(json!({"vector_name": "embedding"}))).expect("inv");
    assert_eq!(
        migratable(&inv.verdict),
        (
            Profile::TrustedCkks,
            MigrationPath::TrustedCkksPlaintextIngest
        )
    );
}

#[tokio::test]
async fn collections_that_stay_on_the_legacy_service() {
    let dir = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(dir.path(), &managed_points(COLL, 3), 10)).await;
    // Unsupported distance.
    let why = stays(
        &inventory(&snap, &descriptor(json!({"distance": "euclid"})))
            .expect("i")
            .verdict,
    );
    assert!(why.contains("euclid"), "{why}");
    // Quantization.
    assert!(
        stays(
            &inventory(&snap, &descriptor(json!({"quantization": true})))
                .expect("i")
                .verdict
        )
        .contains("quantization")
    );

    // Private V2 append / distributed owners.
    let (h, r) = private_manifests(COLL, DIM as u32, 3, "ids_visible");
    let empty = tempfile::tempdir().expect("dir");
    let none = snapshot(write_scroll(empty.path(), &[], 10)).await;
    let private = |p: LegacyPrivateDescriptor| -> LegacyCollectionDescriptor {
        descriptor(
            json!({"private": serde_json::to_value(p).expect("json"), "used_apis": ["private_hnsw_search"]}),
        )
    };
    let base = LegacyPrivateDescriptor {
        hnsw: Some(h.clone()),
        result: Some(r.clone()),
        ..LegacyPrivateDescriptor::default()
    };
    assert_eq!(
        migratable(&inventory(&none, &private(base.clone())).expect("i").verdict),
        (Profile::PrivateAnnIdsVisible, MigrationPath::PrivateRebuild)
    );
    let why = stays(
        &inventory(
            &none,
            &descriptor(json!({
                "private": serde_json::to_value(&base).expect("json"),
                "used_apis": ["private_hnsw_search", "private_v2_append"]
            })),
        )
        .expect("i")
        .verdict,
    );
    assert!(why.contains("append"), "{why}");
    let why = stays(
        &inventory(
            &none,
            &private(LegacyPrivateDescriptor {
                distributed_owner: true,
                ..base.clone()
            }),
        )
        .expect("i")
        .verdict,
    );
    assert!(why.contains("distributed"), "{why}");

    // Blind-index exact-match filters.
    let bi: Vec<Value> = managed_points(COLL, 2)
        .into_iter()
        .map(|mut p| {
            p["payload"]["lang__blind_eq"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            p
        })
        .collect();
    let d = tempfile::tempdir().expect("dir");
    let s = snapshot(write_scroll(d.path(), &bi, 10)).await;
    assert!(
        stays(
            &inventory(
                &s,
                &descriptor(json!({"used_apis": ["upsert", "filter_blind_index"]}))
            )
            .expect("i")
            .verdict
        )
        .contains("blind")
    );
    // Without the filter in use the tokens are only dropped (with a note).
    match inventory(&s, &descriptor(json!({}))).expect("i").verdict {
        Verdict::Migratable { notes, .. } => assert!(notes.iter().any(|n| n.contains("blind"))),
        v => panic!("{v:?}"),
    }

    // Sparse vectors.
    let sparse = vec![
        json!({"id": 1, "vector": {"s": {"indices": [1, 4], "values": [0.5, 0.2]}}, "payload": {}}),
    ];
    let d = tempfile::tempdir().expect("dir");
    let s = snapshot(write_scroll(d.path(), &sparse, 10)).await;
    assert!(stays(&inventory(&s, &descriptor(json!({}))).expect("i").verdict).contains("sparse"));

    // Trusted and client CKKS mixed.
    let mut mixed = client_points(COLL, 1);
    mixed.extend(trusted_points(COLL, 2).into_iter().skip(1));
    let d = tempfile::tempdir().expect("dir");
    let s = snapshot(write_scroll(d.path(), &mixed, 10)).await;
    assert!(
        stays(
            &inventory(&s, &descriptor(json!({"vector_name": "embedding"})))
                .expect("i")
                .verdict
        )
        .contains("mixed")
    );

    // An unknown legacy marker is an issue, never silently skipped.
    let odd =
        vec![json!({"id": 1, "vector": [0.1, 0.2], "payload": {"x": {"$qdrant_future": {}}}})];
    let d = tempfile::tempdir().expect("dir");
    let s = snapshot(write_scroll(d.path(), &odd, 10)).await;
    let inv = inventory(&s, &descriptor(json!({}))).expect("i");
    assert_eq!(inv.issues.len(), 1);
    stays(&inv.verdict);
}

// ---------------------------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn verification_needs_every_envelope_checked() {
    let dir = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(dir.path(), &managed_points(COLL, 4), 10)).await;
    let d = descriptor(json!({}));
    let worker = worker_for(COLL);
    let t = trust();
    let ok = verify_source(
        &snap,
        &d,
        &ExtractInputs {
            trust: Some(&t),
            worker: Some(&worker),
            ..ExtractInputs::default()
        },
    )
    .expect("verified");
    assert_eq!(ok.managed_opened, 4);
    assert!(ok.complete());
    // Without an authorized trusted worker the managed envelopes are not checked: refused.
    let e = verify_source(&snap, &d, &ExtractInputs::default()).expect_err("unchecked");
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    // A worker authorized for another collection.
    let other = worker_for("another-collection");
    let e = verify_source(
        &snap,
        &d,
        &ExtractInputs {
            worker: Some(&other),
            ..ExtractInputs::default()
        },
    )
    .expect_err("wrong worker");
    assert_eq!(e.code, ErrorCode::PermissionDenied);

    // An envelope moved to another point (identity binding) and a tampered one.
    let mut pts = managed_points(COLL, 3);
    pts[1]["payload"]["body"] = pts[0]["payload"]["body"].clone();
    let d2 = tempfile::tempdir().expect("dir");
    let s2 = snapshot(write_scroll(d2.path(), &pts, 10)).await;
    let inputs = ExtractInputs {
        worker: Some(&worker),
        ..ExtractInputs::default()
    };
    let e = verify_source(&s2, &d, &inputs).expect_err("moved");
    assert!(
        e.message.contains("1 legacy envelopes failed"),
        "{}",
        e.message
    );
    // Envelopes sealed for another crypto collection (wrong context).
    let d3 = tempfile::tempdir().expect("dir");
    let s3 = snapshot(write_scroll(
        d3.path(),
        &managed_points("other-coll", 2),
        10,
    ))
    .await;
    assert!(verify_source(&s3, &d, &inputs).is_err());

    // Client envelopes: trust policy required; wrong collection binding and an untrusted
    // signer are refused.
    let d4 = tempfile::tempdir().expect("dir");
    let s4 = snapshot(write_scroll(d4.path(), &client_points(COLL, 2), 10)).await;
    let cd = descriptor(json!({"vector_name": "embedding"}));
    let rep = verify_source(
        &s4,
        &cd,
        &ExtractInputs {
            trust: Some(&t),
            ..ExtractInputs::default()
        },
    )
    .expect("client verified");
    assert_eq!(
        (rep.client_payload_verified, rep.client_ckks_verified),
        (2, 2)
    );
    assert_eq!(
        verify_source(&s4, &cd, &ExtractInputs::default())
            .expect_err("no policy")
            .code,
        ErrorCode::PermissionDenied
    );
    let d5 = tempfile::tempdir().expect("dir");
    let s5 = snapshot(write_scroll(d5.path(), &client_points("other-coll", 1), 10)).await;
    assert_eq!(
        verify_source(
            &s5,
            &cd,
            &ExtractInputs {
                trust: Some(&t),
                ..ExtractInputs::default()
            }
        )
        .expect_err("collection")
        .code,
        ErrorCode::ContextMismatch
    );
    let mut forged = client_points(COLL, 1);
    let mallory = sec_crypto::sign::SigningKey::from_seed(&[99; 32]).expect("seed");
    forged[0]["payload"]["secret"] = client_payload_marker(COLL, "1", "secret", &mallory);
    let d6 = tempfile::tempdir().expect("dir");
    let s6 = snapshot(write_scroll(d6.path(), &forged, 10)).await;
    assert_eq!(
        verify_source(
            &s6,
            &cd,
            &ExtractInputs {
                trust: Some(&t),
                ..ExtractInputs::default()
            }
        )
        .expect_err("forged")
        .code,
        ErrorCode::SignatureInvalid
    );
}

// ---------------------------------------------------------------------------------------------
// Owner-side extraction
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn extraction_rebinds_only_verified_data() {
    let t = trust();
    // Managed: the worker decrypts; plain fields become public or protected.
    let dir = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(dir.path(), &managed_points(COLL, 4), 10)).await;
    let d = descriptor(json!({}));
    let inv = inventory(&snap, &d).expect("inv");
    let worker = worker_for(COLL);
    let ds = extract(
        &snap,
        &d,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            worker: Some(&worker),
            ..ExtractInputs::default()
        },
    )
    .expect("extract");
    assert_eq!(ds.records.len(), 4);
    assert_eq!(ds.dimension, DIM as u32);
    let r = &ds.records[0];
    assert_eq!(
        r.protected.len(),
        2,
        "body (managed) + note (plain, protected)"
    );
    assert_eq!(r.public.len(), 1);
    assert!(
        format!("{r:?}").find("secret").is_none(),
        "Debug must not print plaintext"
    );
    // Reject policy for plaintext fields that are not public.
    let e = extract(
        &snap,
        &d,
        &inv,
        &plan(json!({"plain_fields": "reject"})),
        ExtractInputs {
            worker: Some(&worker),
            ..ExtractInputs::default()
        },
    )
    .expect_err("reject");
    assert_eq!(e.code, ErrorCode::PolicyMismatch);
    let dropped = extract(
        &snap,
        &d,
        &inv,
        &plan(json!({"plain_fields": serde_json::to_value(PlainFieldPolicy::Drop).expect("j")})),
        ExtractInputs {
            worker: Some(&worker),
            ..ExtractInputs::default()
        },
    )
    .expect("drop");
    assert_eq!(dropped.dropped.plain_fields, 4);
    // An inventory of another source state is refused.
    let other_dir = tempfile::tempdir().expect("dir");
    let other = snapshot(write_scroll(other_dir.path(), &managed_points(COLL, 4), 10)).await;
    assert_eq!(
        extract(
            &other,
            &d,
            &inv,
            &plan(json!({})),
            ExtractInputs {
                worker: Some(&worker),
                ..ExtractInputs::default()
            }
        )
        .expect_err("stale inventory")
        .code,
        ErrorCode::StaleRevision
    );

    // Client CKKS: owner plaintext for the legacy client data, verified envelopes only.
    let d2 = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(d2.path(), &client_points(COLL, 3), 10)).await;
    let cd = descriptor(json!({"vector_name": "embedding", "used_apis": ["upsert", "retrieve"]}));
    let inv = inventory(&snap, &cd).expect("inv");
    let src = plaintext_for(3, true, None);
    let inputs = ExtractInputs {
        trust: Some(&t),
        client_payload_opener: Some(&src),
        ckks_decryptor: Some(&src),
        plaintext: Some(&src),
        ..ExtractInputs::default()
    };
    let ds = extract(&snap, &cd, &inv, &plan(json!({})), inputs).expect("client");
    assert_eq!(ds.target, Profile::ClientCkksStorage);
    assert_eq!(ds.records[0].vector.as_ref().map(Vec::len), Some(DIM));
    assert_eq!(ds.trust_basis, TrustBasis::OwnerAttestedPlaintext);
    assert_eq!(ds.plaintext_digest, Some(src.digest()));
    // Owner-attested data needs the export itself (its digest goes into the certificate).
    let e = extract(
        &snap,
        &cd,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            plaintext: None,
            ..inputs
        },
    )
    .expect_err("no export digest");
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    // A payload whose length differs from the legacy ciphertext is not the legacy plaintext.
    let mut edited = src.records.clone();
    edited[1]
        .payload
        .insert("secret".into(), "client secret 2!".into());
    let edited = PlaintextSource::new(COLL, None, edited).expect("src");
    let e = extract(
        &snap,
        &cd,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            client_payload_opener: Some(&edited),
            ckks_decryptor: Some(&edited),
            plaintext: Some(&edited),
            ..inputs
        },
    )
    .expect_err("length mismatch");
    assert_eq!(e.code, ErrorCode::IntegrityViolation, "{}", e.message);
    // Without the owner's legacy keys / plaintext: refused.
    let e = extract(
        &snap,
        &cd,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            trust: Some(&t),
            ..ExtractInputs::default()
        },
    )
    .expect_err("no owner input");
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    // A plaintext export of another legacy collection (wrong identity).
    let foreign = PlaintextSource::new("another-collection", None, Vec::new()).expect("src");
    let e = extract(
        &snap,
        &cd,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            trust: Some(&t),
            client_payload_opener: Some(&foreign),
            ckks_decryptor: Some(&foreign),
            ..ExtractInputs::default()
        },
    )
    .expect_err("foreign");
    assert_eq!(e.code, ErrorCode::ContextMismatch);

    // Trusted CKKS: the worker opens the sidecar (context checked), the vector comes from the
    // trusted re-encryption input; without it the migration is refused.
    let d3 = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(d3.path(), &trusted_points(COLL, 3), 10)).await;
    let cd = descriptor(json!({"vector_name": "embedding"}));
    let inv = inventory(&snap, &cd).expect("inv");
    let src = plaintext_for(3, false, None);
    let ds = extract(
        &snap,
        &cd,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            trust: Some(&t),
            worker: Some(&worker),
            ckks_decryptor: Some(&src),
            plaintext: Some(&src),
            ..ExtractInputs::default()
        },
    )
    .expect("trusted");
    assert_eq!(ds.target, Profile::TrustedCkks);
    let e = extract(
        &snap,
        &cd,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            trust: Some(&t),
            worker: Some(&worker),
            ..ExtractInputs::default()
        },
    )
    .expect_err("no re-encryption input");
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    let mut wrong_ctx = t.clone();
    wrong_ctx.trusted_ckks_context_digest =
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let e = extract(
        &snap,
        &cd,
        &inv,
        &plan(json!({})),
        ExtractInputs {
            trust: Some(&wrong_ctx),
            worker: Some(&worker),
            ckks_decryptor: Some(&src),
            ..ExtractInputs::default()
        },
    )
    .expect_err("context");
    assert_eq!(e.code, ErrorCode::ContextMismatch);
}

#[tokio::test]
async fn private_rebuild_is_pinned_to_the_verified_checkpoint() {
    let t = trust();
    let n = 5;
    let (h, r) = private_manifests(COLL, DIM as u32, n as u64, "private_payload_oram_required");
    let d = descriptor(json!({
        "used_apis": ["private_hnsw_search", "private_result_fetch"],
        "private": {"hnsw": h, "result": r}
    }));
    let empty = tempfile::tempdir().expect("dir");
    let snap = snapshot(write_scroll(empty.path(), &[], 10)).await;
    let inv = inventory(&snap, &d).expect("inv");
    assert_eq!(
        migratable(&inv.verdict),
        (Profile::PrivateAnnIdsHidden, MigrationPath::PrivateRebuild)
    );
    let cp = LegacyCheckpointRef {
        hnsw_index_epoch: h.index_epoch,
        hnsw_root_hash: h.root_hash.clone(),
        result_index_epoch: Some(r.index_epoch),
        result_root_hash: Some(r.root_hash.clone()),
    };
    let p = plan(json!({"public_fields": [], "private": {"state_dir": "/nonexistent/x"}}));
    let run = |src: &PlaintextSource, trust: &sec_migrate::keys::LegacyTrust| {
        extract(
            &snap,
            &d,
            &inv,
            &p,
            ExtractInputs {
                trust: Some(trust),
                plaintext: Some(src),
                ..ExtractInputs::default()
            },
        )
    };
    let good = plaintext_for(n, true, Some(cp.clone()));
    let ds = run(&good, &t).expect("rebuild input");
    assert_eq!(ds.records.len(), n);
    assert_eq!(ds.legacy_checkpoint, Some(cp.clone()));

    // Public fields would be lost by the bulk build: refused, not dropped.
    let with_public = plan(json!({
        "public_fields": [{"path": "secret", "kind": "keyword"}],
        "private": {"state_dir": "/nonexistent/x"}
    }));
    let e = extract(
        &snap,
        &d,
        &inv,
        &with_public,
        ExtractInputs {
            trust: Some(&t),
            plaintext: Some(&good),
            ..ExtractInputs::default()
        },
    )
    .expect_err("public fields");
    assert_eq!(e.code, ErrorCode::PolicyMismatch);

    // A stale export (another HNSW or result checkpoint) or no checkpoint at all.
    for bad in [
        LegacyCheckpointRef {
            hnsw_index_epoch: h.index_epoch - 1,
            ..cp.clone()
        },
        LegacyCheckpointRef {
            result_root_hash: Some(h.root_hash.clone()),
            ..cp.clone()
        },
    ] {
        assert_eq!(
            run(&plaintext_for(n, true, Some(bad)), &t)
                .expect_err("stale")
                .code,
            ErrorCode::StaleRevision
        );
    }
    assert_eq!(
        run(&plaintext_for(n, true, None), &t)
            .expect_err("none")
            .code,
        ErrorCode::StaleRevision
    );
    // Record count differs from the signed manifest.
    assert_eq!(
        run(&plaintext_for(n - 1, true, Some(cp.clone())), &t)
            .expect_err("count")
            .code,
        ErrorCode::IntegrityViolation
    );
    // The manifests must verify with trusted keys.
    let mut untrusted = t.clone();
    untrusted.private_signing_keys.clear();
    assert_eq!(
        run(&good, &untrusted).expect_err("untrusted").code,
        ErrorCode::SignatureInvalid
    );
    // A tampered checkpoint in the descriptor no longer verifies (and the export would not
    // match it either).
    let mut h2 = h.clone();
    h2.root_hash = sec_crypto::legacy::encoding::b64_encode(&[1; 32]);
    let d2 = descriptor(
        json!({"private": {"hnsw": h2, "result": r}, "used_apis": [LegacyApi::PrivateHnswSearch]}),
    );
    let inv2 = inventory(&snap, &d2).expect("inv");
    assert!(
        extract(
            &snap,
            &d2,
            &inv2,
            &p,
            ExtractInputs {
                trust: Some(&t),
                plaintext: Some(&good),
                ..ExtractInputs::default()
            }
        )
        .is_err()
    );
}
