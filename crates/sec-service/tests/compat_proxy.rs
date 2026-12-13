//! Qdrant compatibility routes (`/compat/qdrant/*`, spec §11, §16).
//!
//! MemStore without Qdrant: authentication, reserved `secp_` names, administrative and
//! unsupported routes, allowlist and permission checks, secure query / retrieve on a
//! managed_payload collection through the command layer, tenant-scoped name resolution, private
//! collections refused. With Qdrant: passthrough to a plain collection (create, upsert, query,
//! scroll, list filtering, delete) and a translated secure query over a projected managed
//! collection; everything created is removed again.

mod common;

use std::time::Duration;

use common::suite::{receipt, write_req};
use common::*;
use sec_protocol::ids::DisplayName;
use sec_protocol::wire::CollectionView;
use serde_json::{Value, json};

const C: &str = "/compat/qdrant";

async fn call(
    h: &Harness,
    method: reqwest::Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    h.call(
        method,
        &format!("{C}{path}"),
        token,
        body.map(|b| serde_json::to_vec(&b).expect("json")),
    )
    .await
}

/// Qdrant-shaped error with the stable code first.
fn compat_err(s: u16, v: &Value, code_name: &str) {
    let msg = v["status"]["error"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with(&format!("{code_name}:")),
        "expected {code_name}, got {s} {v}"
    );
    let c = sec_protocol::ErrorCode::parse(code_name).expect("code");
    assert_eq!(s, c.http_status(), "{v}");
}

async fn managed_docs(h: &Harness, name: &str) -> CollectionView {
    let mut m = managed_manifest(h, TENANT_A, 4);
    m.display_name = DisplayName::new(name).expect("name");
    let view = h.create(TOK_ADMIN, &m, None).await;
    let w = write_req(
        meta(h, &view, "cw1", None),
        vec![
            managed_record("r1", vec![1.0, 0.0, 0.0, 0.0], "secret one", "en", 2020),
            managed_record("r2", vec![0.0, 1.0, 0.0, 0.0], "secret two", "de", 2021),
            managed_record("r3", vec![0.9, 0.1, 0.0, 0.0], "secret three", "en", 2022),
        ],
    );
    let r = h
        .ok(&coll_path(&view, "/records:write"), TOK_ADMIN, &w)
        .await;
    assert_eq!(receipt(&r).receipt.data_generation, 1);
    view
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compat_routes_without_qdrant() {
    use reqwest::Method as M;
    let h = Harness::start(Options::default()).await.expect("harness");
    let docs = managed_docs(&h, "docs").await;

    // Authentication first.
    let (s, v) = call(&h, M::GET, "/collections", None, None).await;
    compat_err(s, &v, "UNAUTHENTICATED");
    // Reserved projection names, directly and in bodies.
    let (s, v) = call(
        &h,
        M::GET,
        "/collections/secp_0123456789abcdef0123456789abcdef_g1",
        Some(TOK_ADMIN),
        None,
    )
    .await;
    compat_err(s, &v, "PERMISSION_DENIED");
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/SECP_x/points/query",
        Some(TOK_ADMIN),
        Some(json!({"query": [1.0, 0.0, 0.0, 0.0]})),
    )
    .await;
    compat_err(s, &v, "PERMISSION_DENIED");
    let (s, v) = call(&h, M::GET, "/collections/secp%5Fabc", Some(TOK_ADMIN), None).await;
    compat_err(s, &v, "PERMISSION_DENIED");
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/plain/points/query",
        Some(TOK_ADMIN),
        Some(json!({"query": [1.0], "lookup_from": {"collection": "secp_abc_g1"}})),
    )
    .await;
    compat_err(s, &v, "PERMISSION_DENIED");
    // A body referencing a secure collection of the caller's tenant.
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/plain/points/query",
        Some(TOK_ADMIN),
        Some(json!({"query": [1.0], "lookup_from": {"collection": "docs"}})),
    )
    .await;
    compat_err(s, &v, "PERMISSION_DENIED");
    // Administrative and unsupported routes.
    for (m, p) in [
        (M::GET, "/cluster"),
        (M::POST, "/snapshots"),
        (M::GET, "/telemetry"),
        (M::GET, "/metrics"),
        (M::POST, "/collections/plain/snapshots"),
        (M::GET, "/collections/plain/shards"),
    ] {
        let (s, v) = call(&h, m, p, Some(TOK_ADMIN), None).await;
        compat_err(s, &v, "PERMISSION_DENIED");
    }
    for (m, p) in [
        (M::GET, "/"),
        (M::GET, "/aliases"),
        (M::POST, "/collections/aliases"),
        (M::POST, "/collections/plain/points/query/batch"),
        (M::POST, "/collections/plain/points/query/groups"),
        (M::POST, "/collections/plain/facet"),
        (M::PATCH, "/collections/plain"),
        (M::PUT, "/collections/plain/points/vectors"),
        (M::POST, "/collections/plain/points/search/matrix/pairs"),
        (M::POST, "/nonsense"),
    ] {
        let (s, v) = call(&h, m.clone(), p, Some(TOK_ADMIN), Some(json!({}))).await;
        compat_err(s, &v, "UNSUPPORTED_CAPABILITY");
    }
    // Secure collection: only query / retrieve, nothing else.
    for (m, p) in [
        (M::GET, "/collections/docs"),
        (M::DELETE, "/collections/docs"),
        (M::PUT, "/collections/docs/points"),
        (M::POST, "/collections/docs/points/scroll"),
        (M::POST, "/collections/docs/points/delete"),
    ] {
        let (s, v) = call(&h, m, p, Some(TOK_ADMIN), Some(json!({}))).await;
        compat_err(s, &v, "UNSUPPORTED_CAPABILITY");
    }
    // Permissions on passthrough routes are checked before anything is forwarded.
    let (s, v) = call(
        &h,
        M::PUT,
        "/collections/plain/points",
        Some(TOK_READER),
        Some(json!({"points": []})),
    )
    .await;
    compat_err(s, &v, "PERMISSION_DENIED");
    let (s, v) = call(&h, M::DELETE, "/collections/plain", Some(TOK_READER), None).await;
    compat_err(s, &v, "PERMISSION_DENIED");
    // No Qdrant configured: passthrough is unavailable.
    let (s, v) = call(&h, M::GET, "/collections/plain", Some(TOK_READER), None).await;
    compat_err(s, &v, "UNAVAILABLE");

    // Secure query: the normal managed search (eventual; nothing projected without Qdrant).
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/docs/points/query",
        Some(TOK_READER),
        Some(json!({"query": [1.0, 0.0, 0.0, 0.0], "limit": 2, "with_payload": true})),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "ok");
    assert_eq!(v["result"]["points"], json!([]));
    // Request validation of the translation.
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/docs/points/query",
        Some(TOK_READER),
        Some(json!({"query": [1.0, 0.0, 0.0, 0.0], "with_vector": true})),
    )
    .await;
    assert!(s >= 400, "{v}");
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/docs/points/query",
        Some(TOK_READER),
        Some(json!({"query": [1.0, 0.0]})),
    )
    .await;
    assert!(s >= 400, "{v}");
    // Secure retrieve: records with public payload only (never protected fields).
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/docs/points",
        Some(TOK_READER),
        Some(json!({"ids": ["r1", "r2", "missing"], "with_payload": true})),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let ids: Vec<&str> = v["result"]
        .as_array()
        .expect("records")
        .iter()
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids, ["r1", "r2"]);
    assert_eq!(v["result"][0]["payload"]["lang"], "en");
    assert_eq!(v["result"][0]["payload"]["year"], 2020);
    assert!(!v.to_string().contains("secret"), "{v}");
    let (s, v) = call(
        &h,
        M::GET,
        "/collections/docs/points/r2",
        Some(TOK_READER),
        None,
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["result"]["id"], "r2");
    assert_eq!(v["result"]["payload"]["lang"], "de");
    let (s, v) = call(
        &h,
        M::GET,
        "/collections/docs/points/nope",
        Some(TOK_READER),
        None,
    )
    .await;
    compat_err(s, &v, "NOT_FOUND");
    // Same permissions as the native API: a token without read_ciphertext cannot retrieve.
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/docs/points",
        Some(TOK_B),
        Some(json!({"ids": ["r1"]})),
    )
    .await;
    // Tenant B: "docs" is not a secure name there, so it is plain passthrough (no Qdrant).
    compat_err(s, &v, "UNAVAILABLE");

    // Two secure collections with one display name: ambiguous, use the native API.
    let _twin = managed_docs(&h, "docs").await;
    let (s, v) = call(
        &h,
        M::POST,
        "/collections/docs/points/query",
        Some(TOK_READER),
        Some(json!({"query": [1.0, 0.0, 0.0, 0.0]})),
    )
    .await;
    compat_err(s, &v, "INVALID_ARGUMENT");

    // A secure collection of another profile is not served by the compat layer.
    let owner = Owner::new();
    let mut pm = base_manifest(
        TENANT_A,
        sec_protocol::profile::Profile::ClientCkksStorage,
        4,
    );
    pm.display_name = DisplayName::new("client-docs").expect("name");
    pm.owner_signing_keys = vec![owner.key_ref()];
    pm.payload_protection = sec_protocol::profile::PayloadProtection::ClientAead;
    let digest = sec_protocol::Digest32([3; 32]);
    pm.context_digest = Some(digest);
    pm.ckks = Some(ckks_ref("fake", digest, false));
    let (s, created) = h
        .post(
            "/sec/v1/collections",
            TOK_ADMIN,
            &json!({"request_id": "cc", "manifest": pm, "owner_signature": owner.sign_manifest(&pm)}),
        )
        .await;
    if s == 200 {
        let (s, v) = call(
            &h,
            M::POST,
            "/collections/client-docs/points/query",
            Some(TOK_READER),
            Some(json!({"query": [1.0, 0.0, 0.0, 0.0]})),
        )
        .await;
        compat_err(s, &v, "UNSUPPORTED_CAPABILITY");
    } else {
        // Without a configured CKKS context the client profile cannot be created at all.
        assert!(created["error"]["code"].is_string(), "{created}");
    }
    let _ = docs;
    h.finish().await;
}

async fn qdrant_names(q: &QdrantEnv) -> Vec<String> {
    let http = reqwest::Client::builder().no_proxy().build().expect("http");
    let mut req = http.get(format!("{}/collections", q.url));
    if let Some(k) = &q.api_key {
        req = req.header("api-key", k);
    }
    let v: Value = req
        .send()
        .await
        .expect("qdrant")
        .json()
        .await
        .expect("json");
    v["result"]["collections"]
        .as_array()
        .expect("collections")
        .iter()
        .map(|c| c["name"].as_str().expect("name").to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compat_passthrough_and_secure_query_against_qdrant() {
    use reqwest::Method as M;
    let Some(q) = qdrant_env() else { return };
    let h = Harness::start(Options {
        qdrant: Some(q.clone()),
        ..Options::default()
    })
    .await
    .expect("harness");
    let plain = format!("compat_plain_{}", uuid::Uuid::new_v4().simple());
    let p = |s: &str| format!("/collections/{plain}{s}");

    // Plain collection lifecycle through the proxy (the adapter's credentials are used; the
    // caller only holds a service token).
    let (s, v) = call(
        &h,
        M::PUT,
        &p(""),
        Some(TOK_ADMIN),
        Some(json!({"vectors": {"size": 4, "distance": "Cosine"}})),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(
        &h,
        M::PUT,
        &format!("{}?wait=true", p("/points")),
        Some(TOK_ADMIN),
        Some(json!({"points": [
            {"id": 1, "vector": [1.0, 0.0, 0.0, 0.0], "payload": {"k": "a"}},
            {"id": 2, "vector": [0.0, 1.0, 0.0, 0.0], "payload": {"k": "b"}}
        ]})),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(
        &h,
        M::POST,
        &p("/points/query"),
        Some(TOK_READER),
        Some(json!({"query": [0.9, 0.1, 0.0, 0.0], "limit": 1, "with_payload": true})),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["result"]["points"][0]["id"], 1);
    assert_eq!(v["result"]["points"][0]["payload"]["k"], "a");
    let (s, v) = call(
        &h,
        M::POST,
        &p("/points/scroll"),
        Some(TOK_READER),
        Some(json!({"limit": 10})),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["result"]["points"].as_array().expect("points").len(), 2);
    let (s, v) = call(&h, M::GET, &p("/points/2"), Some(TOK_READER), None).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["result"]["payload"]["k"], "b");
    // The plain collection lives in tenant A's namespace in Qdrant.
    let ns_a = sec_service::compat::tenant_namespace(&tenant(TENANT_A));
    let qnames = qdrant_names(&q).await;
    assert!(qnames.contains(&format!("{ns_a}{plain}")), "{qnames:?}");
    assert!(!qnames.contains(&plain));
    // Qdrant's own errors are relayed, without the namespace prefix.
    let (s, v) = call(
        &h,
        M::GET,
        "/collections/compat_missing_collection_x",
        Some(TOK_READER),
        None,
    )
    .await;
    assert_eq!(s, 404);
    assert!(!v.to_string().contains(&ns_a), "{v}");

    // Tenant isolation: tenant B (all permissions) neither lists, reads, writes nor drops
    // tenant A's plain collection; the same name is B's own (absent) collection.
    let (s, v) = call(&h, M::GET, "/collections", Some(TOK_B), None).await;
    assert_eq!(s, 200, "{v}");
    assert!(
        !v.to_string().contains(&plain),
        "tenant B lists tenant A's collection: {v}"
    );
    for (m, path, body) in [
        (M::POST, p("/points/scroll"), Some(json!({"limit": 10}))),
        (M::GET, p("/points/1"), None),
        (
            M::PUT,
            format!("{}?wait=true", p("/points")),
            Some(json!({"points": [{"id": 1, "vector": [0.0, 0.0, 1.0, 0.0]}]})),
        ),
    ] {
        let (s, v) = call(&h, m.clone(), &path, Some(TOK_B), body).await;
        assert_eq!(s, 404, "{m} {path}: {v}");
    }
    // Qdrant answers a delete of an absent collection with `result: false`.
    let (s, v) = call(&h, M::DELETE, &p(""), Some(TOK_B), None).await;
    assert!(s == 404 || v["result"] == false, "{s} {v}");
    assert!(qdrant_names(&q).await.contains(&format!("{ns_a}{plain}")));
    // A body reference to A's name resolves in B's namespace too (init_from copies nothing).
    let (s, _) = call(
        &h,
        M::PUT,
        "/collections/compat_b_copy",
        Some(TOK_B),
        Some(json!({"vectors": {"size": 4, "distance": "Cosine"},
                    "init_from": {"collection": plain}})),
    )
    .await;
    if s == 200 {
        let (s, v) = call(
            &h,
            M::POST,
            "/collections/compat_b_copy/points/count",
            Some(TOK_B),
            Some(json!({"exact": true})),
        )
        .await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(
            v["result"]["count"], 0,
            "init_from copied tenant A's points: {v}"
        );
        let (s, v) = call(
            &h,
            M::DELETE,
            "/collections/compat_b_copy",
            Some(TOK_B),
            None,
        )
        .await;
        assert_eq!(s, 200, "{v}");
    }
    let (s, v) = call(
        &h,
        M::POST,
        &p("/points/scroll"),
        Some(TOK_READER),
        Some(json!({"limit": 10})),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["result"]["points"].as_array().expect("points").len(), 2);

    // A managed collection: projected to Qdrant under a secp_ name, queried by display name.
    let name = format!("compat-docs-{}", uuid::Uuid::new_v4().simple());
    let docs = managed_docs(&h, &name).await;
    h.state
        .wait_projected(
            &tenant(TENANT_A),
            &docs.manifest.manifest.collection_id,
            1,
            Duration::from_secs(30),
        )
        .await
        .expect("projected");
    let (s, v) = call(
        &h,
        M::POST,
        &format!("/collections/{name}/points/query"),
        Some(TOK_READER),
        Some(
            json!({"query": [1.0, 0.0, 0.0, 0.0], "limit": 2, "with_payload": true,
                    "filter": {"must": [{"key": "lang", "match": {"value": "en"}}]}}),
        ),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let pts = v["result"]["points"].as_array().expect("points");
    let ids: Vec<&str> = pts.iter().map(|p| p["id"].as_str().expect("id")).collect();
    assert_eq!(ids, ["r1", "r3"], "{v}");
    assert_eq!(pts[0]["payload"]["lang"], "en");
    assert!(pts[0]["score"].as_f64().expect("score") > 0.99);
    assert!(!v.to_string().contains("secret"));
    // The projection collection exists in Qdrant but is hidden from the listing and refused.
    let secp: Vec<String> = qdrant_names(&q)
        .await
        .into_iter()
        .filter(|n| {
            n.contains(
                &docs
                    .manifest
                    .manifest
                    .collection_id
                    .as_uuid()
                    .simple()
                    .to_string(),
            )
        })
        .collect();
    assert!(!secp.is_empty(), "projection exists");
    let (s, v) = call(&h, M::GET, "/collections", Some(TOK_READER), None).await;
    assert_eq!(s, 200, "{v}");
    let listed: Vec<&str> = v["result"]["collections"]
        .as_array()
        .expect("list")
        .iter()
        .map(|c| c["name"].as_str().expect("name"))
        .collect();
    assert!(listed.contains(&plain.as_str()), "{v}");
    assert!(
        listed
            .iter()
            .all(|n| !n.to_ascii_lowercase().starts_with("secp_"))
    );
    for n in &secp {
        let (s, v) = call(
            &h,
            M::POST,
            &format!("/collections/{n}/points/query"),
            Some(TOK_ADMIN),
            Some(json!({"query": [1.0, 0.0, 0.0, 0.0]})),
        )
        .await;
        compat_err(s, &v, "PERMISSION_DENIED");
    }
    // Tenant B does not resolve tenant A's display name: it is a plain (absent) Qdrant name.
    let (s, _) = call(
        &h,
        M::POST,
        &format!("/collections/{name}/points/query"),
        Some(TOK_B),
        Some(json!({"query": [1.0, 0.0, 0.0, 0.0]})),
    )
    .await;
    assert_eq!(s, 404);

    // Cleanup: the plain collection through the proxy, the managed one (and its projection)
    // through the service.
    let (s, v) = call(&h, M::DELETE, &p(""), Some(TOK_ADMIN), None).await;
    assert_eq!(s, 200, "{v}");
    // The audit entry names the operation class and a pseudonymous target (SHA-256 prefix of
    // the namespaced Qdrant name), never the name itself.
    let target = sec_service::audit::target_digest(&format!("{ns_a}{plain}"));
    let audit_path = h.material.path("audit.log");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(&audit_path).unwrap_or_default();
        let hit = text.lines().any(|l| {
            let v: Value = serde_json::from_str(l).unwrap_or(Value::Null);
            v["operation"] == "compat.passthrough.delete_collection"
                && v["subject"] == "admin-a"
                && v["result"] == "OK"
                && v["target"] == target.as_str()
        });
        if hit {
            assert!(!text.contains(&plain), "the audit log names no collection");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "audit entry: {text}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (s, v) = h.delete(&coll_path(&docs, ""), TOK_ADMIN).await;
    assert_eq!(s, 200, "{v}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let names = qdrant_names(&q).await;
        let ns_b = sec_service::compat::tenant_namespace(&tenant(TENANT_B));
        if names.iter().all(|n| {
            *n != format!("{ns_a}{plain}")
                && *n != format!("{ns_b}compat_b_copy")
                && !secp.contains(n)
        }) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "qdrant cleanup");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    h.finish().await;
}
