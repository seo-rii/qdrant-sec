//! REST / gRPC parity: one scripted sequence (successes and the error classes) is sent through
//! both transports against the same service state. Successful answers must be byte-identical
//! JSON, errors must carry the same stable code (HTTP status vs `x-sec-error-code` + the fixed
//! tonic code) and the same public message.
//!
//! Steps that change state are sent first over one transport and then replayed over the other:
//! the replay must hit the idempotency record and return the identical bytes.

mod common;
mod private_support;

use std::collections::HashMap;
use std::sync::Arc;

use common::suite::{view as fetch_view, write_req};
use common::*;
use sec_crypto::SecretKey32;
use sec_crypto::sign::{SigningKey, sign_manifest};
use sec_private_index::OwnerSecrets;
use sec_private_index::client::{BulkRecord, ClientConfig, PrivateIndexClient};
use sec_protocol::ErrorCode;
use sec_protocol::ids::KeyId;
use sec_protocol::manifest::{
    AuthorityRef, HnswParams, Limits, OramParams, PrivateIndexParams, SearchBudget,
};
use sec_protocol::profile::{PayloadProtection, Profile, ResultPrivacy};
use sec_protocol::wire::{CollectionView, GetRecordsRequest, SearchQuery, SessionKind};
use sec_service::proto::JsonRequest;
use sec_service::proto::sec_service_client::SecServiceClient;
use serde_json::{Value, json};
use tonic::transport::Channel;

#[derive(Debug, Clone, PartialEq)]
enum Outcome {
    Ok(Vec<u8>),
    Err { code: String, message: String },
}

impl Outcome {
    fn json(&self) -> Value {
        match self {
            Outcome::Ok(b) => serde_json::from_slice(b).expect("json"),
            Outcome::Err { code, message } => json!({"code": code, "message": message}),
        }
    }
    fn code(&self) -> &str {
        match self {
            Outcome::Ok(_) => "OK",
            Outcome::Err { code, .. } => code,
        }
    }
}

struct Dual {
    h: Harness,
    grpc: SecServiceClient<Channel>,
    server: tokio::task::JoinHandle<()>,
    rest_http: reqwest::Client,
    checked: Vec<String>,
}

/// REST method and path of an RPC (path params substituted; the rest become query params).
fn rest_target(rpc: &str, p: &HashMap<String, String>) -> (reqwest::Method, String) {
    use reqwest::Method as M;
    let c = || p.get("collection_id").cloned().unwrap_or_default();
    let coll = |s: &str| format!("/sec/v1/collections/{}{s}", c());
    let sess = |s: &str| coll(&format!("/private/sessions/{}{s}", p["session_id"]));
    let q = |path: String| match p.get("collection_id") {
        Some(c) => format!("{path}?collection_id={c}"),
        None => path,
    };
    match rpc {
        "get_capabilities" => (M::GET, "/sec/v1/capabilities".into()),
        "create_collection" => (M::POST, "/sec/v1/collections".into()),
        "get_manifest" => (M::GET, coll("/manifest")),
        "delete_collection" => (M::DELETE, coll("")),
        "write_records" => (M::POST, coll("/records:write")),
        "delete_records" => (M::POST, coll("/records:delete")),
        "get_records" => (M::POST, coll("/records:get")),
        "search" => (M::POST, coll("/search")),
        "search_batch" => (M::POST, coll("/search:batch")),
        "get_export_page" => (M::POST, format!("/sec/v1/exports/{}/page", p["export_id"])),
        "finish_export" => (
            M::POST,
            format!("/sec/v1/exports/{}/finish", p["export_id"]),
        ),
        "open_private_session" => (M::POST, coll("/private/sessions")),
        "read_private_window" => (M::POST, sess("/read")),
        "stage_private_buckets" => (M::POST, sess("/stage")),
        "commit_private_session" => (M::POST, sess("/commit")),
        "abort_private_session" => (M::POST, sess("/abort")),
        "abandon_private_operations" => (M::POST, coll("/private/abandon")),
        "advanced_query" => (M::POST, coll(&format!("/query/{}", p["operation"]))),
        "get_operation" => (M::GET, q(format!("/sec/v1/operations/{}", p["request_id"]))),
        "ack_operation" => (
            M::POST,
            format!("/sec/v1/operations/{}/ack", p["request_id"]),
        ),
        "create_export" => (M::POST, coll("/exports")),
        "import" => (M::POST, "/sec/v1/imports".into()),
        "get_export" => (M::GET, q(format!("/sec/v1/exports/{}", p["export_id"]))),
        "rotate_key" => (M::POST, coll("/keys:rotate")),
        "get_ckks_public" => (
            M::GET,
            format!("/sec/v1/ckks/{}/public", p["context_digest"]),
        ),
        other => panic!("unknown rpc {other}"),
    }
}

impl Dual {
    async fn start() -> Dual {
        let h = Harness::start(Options {
            max_request_bytes: 1 << 20,
            ..Options::default()
        })
        .await
        .expect("harness");
        let (addr, server) =
            sec_service::grpc::spawn(h.state.clone(), "127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("grpc bind");
        let grpc = SecServiceClient::connect(format!("http://{addr}"))
            .await
            .expect("grpc connect")
            .max_decoding_message_size(64 << 20);
        Dual {
            h,
            grpc,
            server,
            rest_http: reqwest::Client::builder().no_proxy().build().expect("http"),
            checked: Vec::new(),
        }
    }

    async fn rest(
        &self,
        rpc: &str,
        p: &HashMap<String, String>,
        body: &[u8],
        token: Option<&str>,
    ) -> Outcome {
        let (method, path) = rest_target(rpc, p);
        let mut req = self
            .rest_http
            .request(method.clone(), format!("{}{}", self.h.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if method != reqwest::Method::GET && method != reqwest::Method::DELETE {
            req = req
                .header("content-type", "application/json")
                .body(body.to_vec());
        }
        let resp = req.send().await.expect("rest");
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.expect("body").to_vec();
        if status == 200 {
            return Outcome::Ok(bytes);
        }
        let v: Value = serde_json::from_slice(&bytes).expect("error json");
        let code = v["error"]["code"].as_str().expect("code").to_owned();
        let parsed = ErrorCode::parse(&code).expect("known code");
        assert_eq!(
            status,
            parsed.http_status(),
            "{rpc}: http status for {code}"
        );
        Outcome::Err {
            code,
            message: v["error"]["message"].as_str().expect("message").to_owned(),
        }
    }

    async fn grpc(
        &self,
        rpc: &str,
        p: &HashMap<String, String>,
        body: &[u8],
        token: Option<&str>,
    ) -> Outcome {
        let mut req = tonic::Request::new(JsonRequest {
            path: p.clone(),
            body: body.to_vec(),
        });
        if let Some(t) = token {
            req.metadata_mut().insert(
                "authorization",
                format!("Bearer {t}").parse().expect("metadata"),
            );
        }
        let mut c = self.grpc.clone();
        let r = match rpc {
            "get_capabilities" => c.get_capabilities(req).await,
            "create_collection" => c.create_collection(req).await,
            "get_manifest" => c.get_manifest(req).await,
            "delete_collection" => c.delete_collection(req).await,
            "write_records" => c.write_records(req).await,
            "delete_records" => c.delete_records(req).await,
            "get_records" => c.get_records(req).await,
            "search" => c.search(req).await,
            "search_batch" => c.search_batch(req).await,
            "get_export_page" => c.get_export_page(req).await,
            "finish_export" => c.finish_export(req).await,
            "open_private_session" => c.open_private_session(req).await,
            "read_private_window" => c.read_private_window(req).await,
            "stage_private_buckets" => c.stage_private_buckets(req).await,
            "commit_private_session" => c.commit_private_session(req).await,
            "abort_private_session" => c.abort_private_session(req).await,
            "abandon_private_operations" => c.abandon_private_operations(req).await,
            "advanced_query" => c.advanced_query(req).await,
            "get_operation" => c.get_operation(req).await,
            "ack_operation" => c.ack_operation(req).await,
            "create_export" => c.create_export(req).await,
            "import" => c.import(req).await,
            "get_export" => c.get_export(req).await,
            "rotate_key" => c.rotate_key(req).await,
            "get_ckks_public" => c.get_ckks_public(req).await,
            other => panic!("unknown rpc {other}"),
        };
        match r {
            Ok(resp) => Outcome::Ok(resp.into_inner().body),
            Err(status) => {
                let code = status
                    .metadata()
                    .get(sec_service::error::ERROR_CODE_METADATA)
                    .and_then(|v| v.to_str().ok())
                    .expect("x-sec-error-code")
                    .to_owned();
                let parsed = ErrorCode::parse(&code).expect("known code");
                assert_eq!(
                    status.code(),
                    sec_service::error::grpc_code(parsed),
                    "{rpc}: grpc code for {code}"
                );
                assert_eq!(sec_service::error::code_from_grpc(&status), Some(parsed));
                Outcome::Err {
                    code,
                    message: status.message().to_owned(),
                }
            }
        }
    }

    /// Same request over both transports (REST first); the outcomes must be identical.
    async fn both(
        &mut self,
        rpc: &str,
        p: &[(&str, String)],
        body: &Value,
        token: Option<&str>,
    ) -> Outcome {
        let p: HashMap<String, String> = p
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(body).expect("encode")
        };
        let r = self.rest(rpc, &p, &bytes, token).await;
        let g = self.grpc(rpc, &p, &bytes, token).await;
        assert_eq!(
            r,
            g,
            "{rpc}: REST and gRPC differ:\n{}\n{}",
            r.json(),
            g.json()
        );
        self.checked.push(format!("{rpc}:{}", r.code()));
        r
    }

    /// gRPC first, then REST (for steps whose first execution must be over gRPC).
    async fn both_grpc_first(&mut self, rpc: &str, p: &[(&str, String)], body: &Value) -> Outcome {
        let p: HashMap<String, String> = p
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        let bytes = serde_json::to_vec(body).expect("encode");
        let g = self.grpc(rpc, &p, &bytes, Some(TOK_ADMIN)).await;
        let r = self.rest(rpc, &p, &bytes, Some(TOK_ADMIN)).await;
        assert_eq!(
            r,
            g,
            "{rpc}: gRPC and REST differ:\n{}\n{}",
            g.json(),
            r.json()
        );
        self.checked.push(format!("{rpc}:{}", r.code()));
        r
    }

    /// Execute over gRPC only (non-idempotent steps whose answer feeds later steps).
    async fn grpc_only(&mut self, rpc: &str, p: &[(&str, String)], body: &Value) -> Value {
        let p: HashMap<String, String> = p
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(body).expect("encode")
        };
        match self.grpc(rpc, &p, &bytes, Some(TOK_ADMIN)).await {
            Outcome::Ok(b) => serde_json::from_slice(&b).expect("json"),
            e => panic!("{rpc} failed over gRPC: {}", e.json()),
        }
    }
}

/// Owner-signed open request (JSON) at the collection's current head.
fn signed_open(
    owner: &sec_crypto::sign::SigningKey,
    kid: &sec_protocol::ids::KeyId,
    v: &CollectionView,
    request: &str,
    kind: SessionKind,
) -> Value {
    let m = &v.manifest.manifest;
    let request_id = sec_protocol::ids::RequestId::new(request).expect("rid");
    let baseline_revision = v.head.head.access_revision;
    // Owner authorization valid for five minutes (the service clock is wall time plus at most
    // a few minutes of test offset).
    let expires_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
        + 300_000;
    let owner_signature = sec_crypto::sign::sign_private_open(
        owner,
        kid,
        &m.tenant_id,
        &m.collection_id,
        &m.incarnation_id,
        &request_id,
        &kind,
        60_000,
        baseline_revision,
        expires_at_unix_ms,
    );
    serde_json::to_value(sec_protocol::wire::OpenSessionRequest {
        tenant_id: m.tenant_id.clone(),
        request_id,
        kind,
        ttl_ms: 60_000,
        owner_key_id: kid.clone(),
        baseline_revision,
        expires_at_unix_ms,
        owner_signature,
    })
    .expect("json")
}

fn expect_err(o: &Outcome, code: &str) {
    assert_eq!(o.code(), code, "{}", o.json());
}

fn cid(v: &CollectionView) -> (&'static str, String) {
    (
        "collection_id",
        v.manifest.manifest.collection_id.to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_and_grpc_are_equivalent() {
    let mut d = Dual::start().await;
    let none = Value::Null;

    // Capabilities and authentication.
    let o = d
        .both("get_capabilities", &[], &none, Some(TOK_ADMIN))
        .await;
    assert!(matches!(o, Outcome::Ok(_)));
    expect_err(
        &d.both("get_capabilities", &[], &none, None).await,
        "UNAUTHENTICATED",
    );
    expect_err(
        &d.both("get_capabilities", &[], &none, Some("wrong")).await,
        "UNAUTHENTICATED",
    );

    // Managed collection: create (idempotent replay), manifest, write (replay), reads, search.
    let m = managed_manifest(&d.h, TENANT_A, 4);
    let create = json!({"request_id": "p-create", "manifest": m, "owner_signature": null});
    let o = d
        .both("create_collection", &[], &create, Some(TOK_ADMIN))
        .await;
    let view: CollectionView = serde_json::from_value(o.json()).expect("view");
    // Same collection id, another manifest.
    let mut renamed = m.clone();
    renamed.display_name = sec_protocol::ids::DisplayName::new("other").expect("name");
    expect_err(
        &d.both(
            "create_collection",
            &[],
            &json!({"request_id": "p-create-2", "manifest": renamed, "owner_signature": null}),
            Some(TOK_ADMIN),
        )
        .await,
        "ALREADY_EXISTS",
    );
    let mut bad = managed_manifest(&d.h, TENANT_A, 4);
    bad.key_epoch = sec_protocol::ids::KeyEpoch(9);
    expect_err(
        &d.both(
            "create_collection",
            &[],
            &json!({"request_id": "p-bad", "manifest": bad, "owner_signature": null}),
            Some(TOK_ADMIN),
        )
        .await,
        "POLICY_MISMATCH",
    );
    d.both("get_manifest", &[cid(&view)], &none, Some(TOK_READER))
        .await;
    let w = write_req(
        meta(&d.h, &view, "p-w1", None),
        vec![
            managed_record("r1", vec![1.0, 0.0, 0.0, 0.0], "one", "en", 2020),
            managed_record("r2", vec![0.0, 1.0, 0.0, 0.0], "two", "de", 2021),
        ],
    );
    let wv = serde_json::to_value(&w).expect("json");
    let o = d
        .both("write_records", &[cid(&view)], &wv, Some(TOK_ADMIN))
        .await;
    assert!(matches!(o, Outcome::Ok(_)), "{}", o.json());
    let mut conflict = w.clone();
    conflict.records.truncate(1);
    expect_err(
        &d.both(
            "write_records",
            &[cid(&view)],
            &serde_json::to_value(&conflict).expect("json"),
            Some(TOK_ADMIN),
        )
        .await,
        "REPLAY_CONFLICT",
    );
    let stale = write_req(
        meta(&d.h, &view, "p-stale", Some(0)),
        vec![managed_record("r9", vec![1.0, 1.0, 0.0, 0.0], "x", "en", 1)],
    );
    expect_err(
        &d.both(
            "write_records",
            &[cid(&view)],
            &serde_json::to_value(&stale).expect("json"),
            Some(TOK_ADMIN),
        )
        .await,
        "STALE_REVISION",
    );
    expect_err(
        &d.both("write_records", &[cid(&view)], &wv, Some(TOK_READER))
            .await,
        "PERMISSION_DENIED",
    );
    let mut unknown = wv.clone();
    unknown["surprise"] = json!(1);
    expect_err(
        &d.both("write_records", &[cid(&view)], &unknown, Some(TOK_ADMIN))
            .await,
        "INVALID_ARGUMENT",
    );
    // Body over the small-route limit (64 KiB) before any decoding.
    let big = json!({"pad": "x".repeat(70_000)});
    expect_err(
        &d.both("get_records", &[cid(&view)], &big, Some(TOK_ADMIN))
            .await,
        "LIMIT_EXCEEDED",
    );
    let get = GetRecordsRequest {
        tenant_id: tenant(TENANT_A),
        ids: vec![lid("r1"), lid("r2"), lid("nope")],
        revision: None,
        decrypt: true,
    };
    let o = d
        .both(
            "get_records",
            &[cid(&view)],
            &serde_json::to_value(&get).expect("json"),
            Some(TOK_ADMIN),
        )
        .await;
    assert_eq!(o.json()["records"][0]["protected"]["body"], "one");
    let s = common::suite::search(
        TENANT_A,
        "p-s1",
        SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
        2,
    );
    d.both(
        "search",
        &[cid(&view)],
        &serde_json::to_value(&s).expect("json"),
        Some(TOK_READER),
    )
    .await;
    let mut pinned = s.clone();
    pinned.revision = Some(1);
    expect_err(
        &d.both(
            "search",
            &[cid(&view)],
            &serde_json::to_value(&pinned).expect("json"),
            Some(TOK_READER),
        )
        .await,
        "UNSUPPORTED_CAPABILITY",
    );
    // Delete one record (REST first, the gRPC replay returns the stored receipt).
    let (st, v1) = d.h.get(&coll_path(&view, "/manifest"), TOK_ADMIN).await;
    assert_eq!(st, 200);
    let v1: CollectionView = serde_json::from_value(v1).expect("view");
    let del = sec_protocol::wire::DeleteRecordsRequest {
        meta: meta(&d.h, &v1, "p-d1", Some(v1.head.head.access_revision)),
        ids: vec![lid("r2")],
    };
    let o = d
        .both(
            "delete_records",
            &[cid(&view)],
            &serde_json::to_value(&del).expect("json"),
            Some(TOK_ADMIN),
        )
        .await;
    assert!(matches!(o, Outcome::Ok(_)), "{}", o.json());
    // Other tenant: not found.
    expect_err(
        &d.both("get_manifest", &[cid(&view)], &none, Some(TOK_B))
            .await,
        "NOT_FOUND",
    );
    expect_err(
        &d.both(
            "get_manifest",
            &[("collection_id", "not-a-uuid".into())],
            &none,
            Some(TOK_ADMIN),
        )
        .await,
        "INVALID_ARGUMENT",
    );
    // Operations and ack.
    let rid = [("request_id", "p-w1".to_owned()), cid(&view)];
    let o = d.both("get_operation", &rid, &none, Some(TOK_ADMIN)).await;
    let digest = o.json()["request_digest"].clone();
    let ack = json!({
        "tenant_id": TENANT_A,
        "collection_id": view.manifest.manifest.collection_id,
        "request_digest": digest,
    });
    d.both(
        "ack_operation",
        &[("request_id", "p-w1".to_owned())],
        &ack,
        Some(TOK_ADMIN),
    )
    .await;
    // Batch search: refused for this profile on both transports (trusted_ckks answers it in
    // `batch_export_replay.rs`).
    expect_err(
        &d.both(
            "search_batch",
            &[cid(&view)],
            &json!({"tenant_id": TENANT_A, "searches": []}),
            Some(TOK_ADMIN),
        )
        .await,
        "UNSUPPORTED_CAPABILITY",
    );
    // Export: the retry over the other transport is answered with the same export.
    let exp = d
        .both(
            "create_export",
            &[cid(&view)],
            &json!({"tenant_id": TENANT_A, "request_id": "p-exp"}),
            Some(TOK_ADMIN),
        )
        .await
        .json();
    let export_id = exp["manifest"]["manifest"]["export_id"]
        .as_str()
        .expect("export id")
        .to_owned();
    // The same in pages.
    let paged = d
        .both(
            "create_export",
            &[cid(&view)],
            &json!({"tenant_id": TENANT_A, "request_id": "p-exp-paged", "paged": true}),
            Some(TOK_ADMIN),
        )
        .await
        .json();
    let paged_id = [(
        "export_id",
        paged["manifest"]["manifest"]["export_id"]
            .as_str()
            .expect("export id")
            .to_owned(),
    )];
    let coll_id = view.manifest.manifest.collection_id;
    let page = d
        .both(
            "get_export_page",
            &paged_id,
            &json!({"tenant_id": TENANT_A, "collection_id": coll_id, "cursor": paged["next"]}),
            Some(TOK_ADMIN),
        )
        .await
        .json();
    assert_eq!(page["items"], exp["items"]);
    let ended = d
        .both(
            "finish_export",
            &paged_id,
            &json!({"tenant_id": TENANT_A, "collection_id": coll_id, "outcome": "completed"}),
            Some(TOK_ADMIN),
        )
        .await
        .json();
    assert_eq!(ended["status"], "completed");
    d.both(
        "get_export",
        &[("export_id", export_id), cid(&view)],
        &none,
        Some(TOK_ADMIN),
    )
    .await;
    // Managed key rotation (to the newest configured epoch; only epoch 1 exists here).
    let o = d
        .both(
            "rotate_key",
            &[cid(&view)],
            &json!({"request_id": "p-rot"}),
            Some(TOK_ADMIN),
        )
        .await;
    println!("rotate_key -> {}", o.code());

    // Private collection: create (signature checks), open over gRPC, read retries over both.
    let owner = SigningKey::generate().expect("owner");
    let kid = KeyId::new("owner/sign-1").expect("kid");
    let mut pm = base_manifest(TENANT_A, Profile::PrivateAnnIdsHidden, 8);
    pm.key_id = KeyId::new("owner/private-index").expect("kid");
    pm.owner_signing_keys = vec![owner.key_ref(kid.clone())];
    pm.authority = AuthorityRef::Owner;
    pm.public_fields = Vec::new();
    pm.payload_protection = PayloadProtection::ClientAead;
    pm.result_privacy = ResultPrivacy::IdsHidden;
    pm.limits = Limits {
        max_stash_blocks: 48,
        private_window_paths: 64,
        private_rounds: 4096,
        max_top_k: 100,
        ..Limits::default()
    };
    let oram = |block| OramParams {
        tree_height: 4,
        bucket_size: 4,
        block_size_bytes: block,
    };
    pm.private_index = Some(PrivateIndexParams {
        hnsw: HnswParams {
            m: 4,
            ef_construction: 16,
            ef_search: 16,
            max_layers: 3,
            fixed_neighbor_slots: 8,
        },
        hnsw_oram: oram(128),
        result_oram: oram(96),
        capacity: 16,
        budget: SearchBudget {
            upper_rounds: 1,
            base_rounds: 2,
            paths_per_round: 2,
            result_rounds: 1,
            result_paths_per_round: 2,
            fixed_result_k: 2,
        },
    });
    let mut forged = sign_manifest(&owner, &kid, &pm);
    forged.bytes[0] ^= 1;
    expect_err(
        &d.both(
            "create_collection",
            &[],
            &json!({"request_id": "p-priv-bad", "manifest": pm, "owner_signature": forged}),
            Some(TOK_ADMIN),
        )
        .await,
        "SIGNATURE_INVALID",
    );
    let o = d
        .both(
            "create_collection",
            &[],
            &json!({"request_id": "p-priv", "manifest": pm, "owner_signature": sign_manifest(&owner, &kid, &pm)}),
            Some(TOK_ADMIN),
        )
        .await;
    let pview: CollectionView = serde_json::from_value(o.json()).expect("view");
    let open = signed_open(
        &owner,
        &kid,
        &fetch_view(&d.h, &pview).await,
        "p-open",
        SessionKind::Genesis,
    );
    let grant = d
        .grpc_only("open_private_session", &[cid(&pview)], &open)
        .await;
    let sid = grant["grant"]["session_id"]
        .as_str()
        .expect("sid")
        .to_owned();
    let fence = grant["grant"]["fence"].clone();
    sec_crypto::sign::verify_session_grant(
        &d.h.authority_ref(),
        &serde_json::from_value(grant.clone()).expect("grant"),
    )
    .expect("grant signature");
    // Only one session at a time (the same request id would get the same grant again).
    let other = signed_open(
        &owner,
        &kid,
        &fetch_view(&d.h, &pview).await,
        "p-open-other",
        SessionKind::Genesis,
    );
    expect_err(
        &d.both(
            "open_private_session",
            &[cid(&pview)],
            &other,
            Some(TOK_ADMIN),
        )
        .await,
        "LEASE_FENCED",
    );
    let sp = [cid(&pview), ("session_id", sid.clone())];
    // A genesis session reads nothing.
    let genesis_read = json!({
        "tenant_id": TENANT_A,
        "session_id": sid,
        "fence": fence,
        "seq": 0,
        "index": "hnsw",
        "leaves": [0, 5],
    });
    expect_err(
        &d.both("read_private_window", &sp, &genesis_read, Some(TOK_ADMIN))
            .await,
        "BUDGET_EXCEEDED",
    );
    // Abort before any read (gRPC), then the second abort is refused identically.
    let abort = json!({"tenant_id": TENANT_A, "fence": fence});
    let a = d.grpc_only("abort_private_session", &sp, &abort).await;
    assert_eq!(a["aborted"], true);
    let o = d
        .both("abort_private_session", &sp, &abort, Some(TOK_ADMIN))
        .await;
    assert!(matches!(o, Outcome::Err { .. }), "{}", o.json());
    // Genesis bulk load by the owner's client (over REST).
    let transport = Arc::new(private_support::HttpTransport::new(
        &d.h.base,
        TOK_ADMIN,
        tenant(TENANT_A),
        pm.collection_id,
        owner.clone(),
        kid.clone(),
    ));
    let state_dir = tempfile::tempdir().expect("state dir");
    let mut client = PrivateIndexClient::open(
        ClientConfig {
            tenant_id: tenant(TENANT_A),
            manifest: pview.manifest.clone(),
            service_key: d.h.authority_ref(),
            state_dir: state_dir.path().to_path_buf(),
            session_ttl_ms: 60_000,
            stage_chunk_buckets: 4096,
            stage_chunk_bytes: 16 << 20,
        },
        OwnerSecrets::new(SecretKey32::from_bytes([9; 32]), owner.clone(), kid.clone()),
        transport.clone(),
    )
    .expect("client");
    let records = (0..16)
        .map(|i| BulkRecord {
            logical_id: lid(&format!("pp-{i}")),
            vector: (0..8).map(|j| ((i * 8 + j) % 7) as f32 + 0.5).collect(),
            payload: None,
        })
        .collect();
    client
        .bulk_load(records, Some([1; 32]))
        .await
        .expect("bulk load");
    // A search whose commit is held back: the tampered variant is refused identically by both
    // transports (server-side root recomputation), then the genuine commit lands and the
    // client finishes the operation through recovery (receipt via get_operation, then ack).
    transport.hold_next_commit();
    assert!(client.search(&[0.5; 8], 2).await.is_err());
    let held = transport.last_commit().expect("held commit");
    let hp = [
        cid(&pview),
        ("session_id", held.binding.session_id.to_string()),
    ];
    for t in [
        private_support::CommitTamper::WrongRoot,
        private_support::CommitTamper::ForgedSignature,
    ] {
        let bad = serde_json::to_value(transport.tampered(t, &held)).expect("json");
        let o = d
            .both("commit_private_session", &hp, &bad, Some(TOK_ADMIN))
            .await;
        assert!(matches!(o, Outcome::Err { .. }), "{}", o.json());
    }
    // The genuine commit over gRPC; the REST replay returns the identical stored receipt.
    let o = d
        .both_grpc_first(
            "commit_private_session",
            &hp,
            &serde_json::to_value(&held).expect("json"),
        )
        .await;
    assert!(matches!(o, Outcome::Ok(_)), "{}", o.json());
    assert!(matches!(
        client.recover().await.expect("recover"),
        sec_private_index::RecoveryOutcome::Completed { .. }
    ));
    let open = signed_open(
        &owner,
        &kid,
        &fetch_view(&d.h, &pview).await,
        "p-open-search",
        SessionKind::Search,
    );
    let grant = d
        .grpc_only("open_private_session", &[cid(&pview)], &open)
        .await;
    let sid = grant["grant"]["session_id"]
        .as_str()
        .expect("sid")
        .to_owned();
    let fence = grant["grant"]["fence"].clone();
    let sp = [cid(&pview), ("session_id", sid.clone())];
    let read = json!({
        "tenant_id": TENANT_A,
        "session_id": sid,
        "fence": fence,
        "seq": 0,
        "index": "hnsw",
        "leaves": [0, 5],
    });
    // The same window over gRPC and then REST: identical recorded answer.
    let o = d.both_grpc_first("read_private_window", &sp, &read).await;
    assert!(matches!(o, Outcome::Ok(_)), "{}", o.json());
    let mut other = read.clone();
    other["leaves"] = json!([1, 5]);
    expect_err(
        &d.both("read_private_window", &sp, &other, Some(TOK_ADMIN))
            .await,
        "REPLAY_CONFLICT",
    );
    let mut stale_fence = read.clone();
    stale_fence["fence"] = json!(fence.as_u64().expect("fence") + 7);
    stale_fence["seq"] = json!(1);
    expect_err(
        &d.both("read_private_window", &sp, &stale_fence, Some(TOK_ADMIN))
            .await,
        "LEASE_FENCED",
    );
    // Abort after a read is refused; once the lease runs out the collection needs recovery.
    let abort = json!({"tenant_id": TENANT_A, "fence": fence});
    expect_err(
        &d.both("abort_private_session", &sp, &abort, Some(TOK_ADMIN))
            .await,
        "RECOVERY_REQUIRED",
    );
    d.h.state.clock.advance(120_000);
    // The sweeper's step (also done lazily by the next open) marks the collection first, so
    // both transports see the same state.
    let expired =
        d.h.state
            .store
            .expire_sessions(d.h.state.clock.now_ms())
            .await
            .expect("expire");
    assert_eq!(expired, 1);
    let reopen = signed_open(
        &owner,
        &kid,
        &fetch_view(&d.h, &pview).await,
        "p-open-2",
        SessionKind::Search,
    );
    expect_err(
        &d.both(
            "open_private_session",
            &[cid(&pview)],
            &reopen,
            Some(TOK_ADMIN),
        )
        .await,
        "RECOVERY_REQUIRED",
    );
    // Abandon: a forged owner signature and a stale baseline are refused identically.
    let head = fetch_view(&d.h, &pview).await.head.head.access_revision;
    let clock = d.h.state.clock.clone();
    let abandon = |key: &SigningKey, baseline: u64| {
        let m = &pview.manifest.manifest;
        let request_id = sec_protocol::ids::RequestId::new("p-abandon").expect("rid");
        let expires_at_unix_ms = clock.now_ms() + 300_000;
        let owner_signature = sec_crypto::sign::sign_private_abandon(
            key,
            &kid,
            &m.tenant_id,
            &m.collection_id,
            &m.incarnation_id,
            &request_id,
            baseline,
            expires_at_unix_ms,
        );
        serde_json::to_value(sec_protocol::wire::AbandonSessionRequest {
            tenant_id: m.tenant_id.clone(),
            request_id,
            baseline_revision: baseline,
            expires_at_unix_ms,
            owner_signature,
        })
        .expect("json")
    };
    let stranger = SigningKey::generate().expect("stranger");
    expect_err(
        &d.both(
            "abandon_private_operations",
            &[cid(&pview)],
            &abandon(&stranger, head),
            Some(TOK_ADMIN),
        )
        .await,
        "SIGNATURE_INVALID",
    );
    expect_err(
        &d.both(
            "abandon_private_operations",
            &[cid(&pview)],
            &abandon(&owner, head + 1),
            Some(TOK_ADMIN),
        )
        .await,
        "STALE_REVISION",
    );
    // Advanced operations have a route and a stable refusal on both transports.
    for op in ["recommend", "discover", "facet"] {
        expect_err(
            &d.both(
                "advanced_query",
                &[cid(&pview), ("operation", op.to_owned())],
                &json!({}),
                Some(TOK_ADMIN),
            )
            .await,
            "UNSUPPORTED_CAPABILITY",
        );
    }
    expect_err(
        &d.both(
            "advanced_query",
            &[cid(&pview), ("operation", "search".to_owned())],
            &json!({}),
            Some(TOK_ADMIN),
        )
        .await,
        "INVALID_ARGUMENT",
    );
    // Commit with a garbage binding: refused identically (decoding).
    expect_err(
        &d.both(
            "commit_private_session",
            &sp,
            &json!({"binding": 1}),
            Some(TOK_ADMIN),
        )
        .await,
        "INVALID_ARGUMENT",
    );
    expect_err(
        &d.both(
            "stage_private_buckets",
            &sp,
            &json!({"tenant_id": TENANT_A, "session_id": sid, "fence": fence, "index": "hnsw", "chunk_seq": 0, "buckets": []}),
            Some(TOK_ADMIN),
        )
        .await,
        "INVALID_ARGUMENT",
    );
    // Delete (gRPC first; the REST replay finds the collection gone).
    let o = d
        .grpc_only("delete_collection", &[cid(&view)], &Value::Null)
        .await;
    assert_eq!(o["status"], "deleted", "{o}");
    expect_err(
        &d.both("get_manifest", &[cid(&view)], &none, Some(TOK_ADMIN))
            .await,
        "NOT_FOUND",
    );
    expect_err(
        &d.both("delete_collection", &[cid(&view)], &none, Some(TOK_ADMIN))
            .await,
        "NOT_FOUND",
    );
    // A private export is refused while an operation is unresolved.
    let o = d
        .both(
            "create_export",
            &[cid(&pview)],
            &json!({"tenant_id": TENANT_A, "request_id": "p-exp-2"}),
            Some(TOK_ADMIN),
        )
        .await;
    assert!(matches!(o, Outcome::Err { .. }), "{}", o.json());
    expect_err(
        &d.both("import", &[], &json!({}), Some(TOK_ADMIN)).await,
        "INVALID_ARGUMENT",
    );
    let o = d
        .both(
            "get_ckks_public",
            &[("context_digest", sec_protocol::Digest32([7; 32]).to_b64())],
            &none,
            Some(TOK_READER),
        )
        .await;
    assert!(matches!(o, Outcome::Err { .. }), "{}", o.json());

    // Concurrency limit: UNAVAILABLE on both transports.
    let permits =
        d.h.state
            .concurrency
            .clone()
            .acquire_many_owned(64)
            .await
            .expect("permits");
    expect_err(
        &d.both("get_capabilities", &[], &none, Some(TOK_ADMIN))
            .await,
        "UNAVAILABLE",
    );
    drop(permits);

    // Every RPC of the proto was exercised over both transports.
    for (rpc, _) in sec_service::grpc::RPC_ROUTES {
        let hit = d.checked.iter().any(|c| c.starts_with(&format!("{rpc}:")));
        assert!(hit, "rpc {rpc} not covered");
    }
    let mut codes: Vec<&str> = d
        .checked
        .iter()
        .filter_map(|c| c.split(':').nth(1))
        .collect();
    codes.sort();
    codes.dedup();
    println!("parity checked {} steps, codes {codes:?}", d.checked.len());
    // Every stable error class except the two no request can provoke deliberately.
    for c in ErrorCode::ALL {
        if matches!(c, ErrorCode::OutcomePending | ErrorCode::Internal) {
            continue;
        }
        assert!(
            codes.contains(&c.as_str()),
            "error class {c:?} not exercised"
        );
    }
    d.server.abort();
    let Dual { h, .. } = d;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_respects_concurrency_and_message_limits() {
    let h = Harness::start(Options {
        max_request_bytes: 1 << 20,
        ..Options::default()
    })
    .await
    .expect("harness");
    let (addr, server) =
        sec_service::grpc::spawn(h.state.clone(), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("grpc bind");
    let mut c = SecServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("connect")
        .max_encoding_message_size(64 << 20);
    // A frame far beyond max_request_bytes is refused by tonic before decoding.
    let mut req = tonic::Request::new(JsonRequest {
        path: HashMap::new(),
        body: vec![b' '; 4 << 20],
    });
    req.metadata_mut().insert(
        "authorization",
        format!("Bearer {TOK_ADMIN}").parse().expect("md"),
    );
    let e = c.create_collection(req).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::OutOfRange, "{e:?}");
    assert_eq!(
        sec_service::error::code_from_grpc(&e),
        Some(ErrorCode::LimitExceeded),
        "an oversized frame carries the stable code like REST's 413: {e:?}"
    );
    // With every permit taken, a call is refused as UNAVAILABLE.
    let permits = h
        .state
        .concurrency
        .clone()
        .acquire_many_owned(64)
        .await
        .expect("permits");
    let mut req = tonic::Request::new(JsonRequest {
        path: HashMap::new(),
        body: Vec::new(),
    });
    req.metadata_mut().insert(
        "authorization",
        format!("Bearer {TOK_ADMIN}").parse().expect("md"),
    );
    let e = c.get_capabilities(req).await.unwrap_err();
    assert_eq!(
        sec_service::error::code_from_grpc(&e),
        Some(ErrorCode::Unavailable)
    );
    drop(permits);
    server.abort();
    let _ = Arc::clone(&h.state);
    h.finish().await;
}
