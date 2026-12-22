//! Transport robustness: admission before the body is read (gRPC and REST), body and request
//! deadlines, per-tenant concurrency, cached readiness, replay-cache admission, reserved field
//! names, audit failure policy, graceful shutdown on SIGTERM, and PostgreSQL session limits.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http;
use common::*;
use sec_protocol::manifest::PublicField;
use sec_protocol::profile::PublicFieldKind;
use sec_protocol::wire::WriteRecordsRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WRITE_RPC: &str = "/qdrant_sec.v1.SecService/WriteRecords";

/// Open an HTTP/2 connection to the gRPC listener and start a unary call whose 5-byte gRPC
/// prefix announces `announced` bytes, of which only `sent` are sent (the stream stays open).
async fn partial_grpc_call(
    addr: std::net::SocketAddr,
    token: Option<&str>,
    announced: u32,
    sent: usize,
) -> (
    h2::client::ResponseFuture,
    h2::SendStream<Bytes>,
    tokio::task::JoinHandle<()>,
) {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (client, conn) = h2::client::handshake(tcp).await.expect("h2 handshake");
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut client = client.ready().await.expect("ready");
    let mut req = http::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}{WRITE_RPC}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let (resp, mut stream) = client
        .send_request(req.body(()).expect("request"), false)
        .expect("send headers");
    let mut first = Vec::with_capacity(sent);
    first.push(0u8);
    first.extend_from_slice(&announced.to_be_bytes());
    first.resize(sent, b' ');
    stream.reserve_capacity(sent);
    // The server may already have answered (and closed the stream) from the headers alone;
    // that is the behaviour under test, so a refused data frame is not an error here.
    let _ = stream.send_data(Bytes::from(first), false);
    (resp, stream, driver)
}

fn grpc_status_of(r: &http::Response<h2::RecvStream>) -> (Option<String>, Option<String>) {
    let h = r.headers();
    (
        h.get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        h.get("x-sec-error-code")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    )
}

/// An unauthenticated client announcing a 60 MB frame is refused as soon as its headers
/// arrive: the server answers while only 60 KB of the frame were sent (before the fix tonic
/// buffered the whole frame first and the call never answered here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_unauthenticated_frame_is_refused_before_its_body() {
    let h = Harness::start(Options::default()).await.expect("harness");
    let (addr, server) = sec_service::grpc::spawn(h.state.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .expect("grpc bind");
    let started = Instant::now();
    let (resp, _stream, driver) = partial_grpc_call(addr, None, 60_000_000, 60_000).await;
    let r = tokio::time::timeout(Duration::from_secs(5), resp)
        .await
        .expect("answered without the rest of the frame")
        .expect("response");
    let (status, code) = grpc_status_of(&r);
    assert_eq!(status.as_deref(), Some("16"), "UNAUTHENTICATED");
    assert_eq!(code.as_deref(), Some("UNAUTHENTICATED"));
    assert!(started.elapsed() < Duration::from_secs(5));
    // No permit is held by the refused call.
    assert_eq!(h.state.concurrency.available_permits(), 64);
    driver.abort();
    server.abort();
    h.finish().await;
}

/// An authenticated client that announces more than the route limit is refused with
/// `LIMIT_EXCEEDED` after at most the limit was read; one that stalls is refused when the body
/// deadline passes, and its permits are released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_oversized_or_stalled_bodies_are_refused_and_free_permits() {
    let h = Harness::start(Options {
        max_request_bytes: 1 << 20,
        limits_extra: "body_read_timeout_ms = 400".into(),
        ..Options::default()
    })
    .await
    .expect("harness");
    let (addr, server) = sec_service::grpc::spawn(h.state.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .expect("grpc bind");

    // Stalled: 1 KB of a 100 KB message, then nothing.
    let started = Instant::now();
    let (resp, _stream, driver) = partial_grpc_call(addr, Some(TOK_ADMIN), 100_000, 1_000).await;
    let r = tokio::time::timeout(Duration::from_secs(5), resp)
        .await
        .expect("answered after the body deadline")
        .expect("response");
    assert!(started.elapsed() >= Duration::from_millis(350));
    let (status, code) = grpc_status_of(&r);
    assert_eq!(status.as_deref(), Some("14"), "UNAVAILABLE");
    assert_eq!(code.as_deref(), Some("UNAVAILABLE"));
    driver.abort();
    assert_eq!(h.state.concurrency.available_permits(), 64);

    // Oversized: the announced frame is far beyond 1 MiB; 1.2 MB are offered but the call is
    // answered with LIMIT_EXCEEDED.
    let (resp, mut stream, driver) =
        partial_grpc_call(addr, Some(TOK_ADMIN), 50_000_000, 60_000).await;
    let sender = tokio::spawn(async move {
        for _ in 0..20 {
            stream.reserve_capacity(60_000);
            if stream
                .send_data(Bytes::from(vec![b' '; 60_000]), false)
                .is_err()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let r = tokio::time::timeout(Duration::from_secs(5), resp)
        .await
        .expect("answered")
        .expect("response");
    let (_, code) = grpc_status_of(&r);
    assert_eq!(code.as_deref(), Some("LIMIT_EXCEEDED"));
    sender.abort();
    driver.abort();
    server.abort();
    h.finish().await;
}

/// Send request headers and `sent` body bytes of a declared `declared`-byte body on a raw
/// HTTP/1.1 connection, then stall.
async fn stalled_upload(base: &str, token: &str, declared: usize, sent: usize) -> TcpStream {
    let addr = base.trim_start_matches("http://");
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let head = format!(
        "POST /sec/v1/collections HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {token}\r\n\
         content-type: application/json\r\ncontent-length: {declared}\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.expect("head");
    s.write_all(&vec![b' '; sent]).await.expect("partial body");
    s
}

async fn read_status(s: &mut TcpStream) -> u16 {
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("an answer")
        .expect("read");
    let text = String::from_utf8_lossy(&buf[..n]);
    text.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .expect("status line")
}

/// One tenant's stalled uploads cannot take every global permit: the tenant is capped at
/// `limits.tenant_concurrency`, another tenant is still served, and the stalled uploads are
/// refused at the body deadline, freeing their permits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_tenant_cap_and_body_deadline() {
    let h = Harness::start(Options {
        limits_extra: "tenant_concurrency = 2\nbody_read_timeout_ms = 1500".into(),
        ..Options::default()
    })
    .await
    .expect("harness");
    // global_concurrency = 64 in the harness; tenant B holds its two permits with stalls.
    let mut stalls = Vec::new();
    for _ in 0..2 {
        stalls.push(stalled_upload(&h.base, TOK_B, 1000, 1).await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (s, v) = h.get("/sec/v1/capabilities", TOK_B).await;
    assert_eq!(s, 503, "{v}");
    assert_eq!(code(&v), "UNAVAILABLE");
    let (s, _) = h.get("/sec/v1/capabilities", TOK_ADMIN).await;
    assert_eq!(s, 200, "other tenants are still served");
    // The stalls are cut off at the body deadline.
    for s in &mut stalls {
        assert_eq!(read_status(s).await, 503);
    }
    let (s, _) = h.get("/sec/v1/capabilities", TOK_B).await;
    assert_eq!(s, 200, "permits were released");
    assert_eq!(h.state.concurrency.available_permits(), 64);
    h.finish().await;
}

/// The metrics listener serves `/metrics` alone: results as audited, refusals at the
/// concurrency limits, and the readiness of the components.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_count_results_and_refusals() {
    let h = Harness::start(Options {
        limits_extra: "tenant_concurrency = 1\nbody_read_timeout_ms = 1500".into(),
        ..Options::default()
    })
    .await
    .expect("harness");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(sec_service::metrics::serve(
        h.state.clone(),
        addr,
        async move {
            let _ = stopped.await;
        },
    ));
    let get = |path: &'static str| {
        let http = h.http.clone();
        async move {
            for _ in 0..50 {
                if let Ok(r) = http.get(format!("http://{addr}{path}")).send().await {
                    let status = r.status().as_u16();
                    let kind = r
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    return (status, kind, r.text().await.expect("text"));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("the metrics listener does not answer");
        }
    };

    let mut stall = stalled_upload(&h.base, TOK_B, 1000, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (s, _) = h.get("/sec/v1/capabilities", TOK_B).await;
    assert_eq!(s, 503);
    let (_, _, busy) = get("/metrics").await;
    assert!(
        busy.contains("\nqdrant_sec_requests_in_flight 1\n"),
        "{busy}"
    );
    assert_eq!(read_status(&mut stall).await, 503);
    for _ in 0..2 {
        let (s, _) = h.get("/sec/v1/capabilities", TOK_ADMIN).await;
        assert_eq!(s, 200);
    }
    let (s, _) = h.get("/sec/v1/capabilities", "no-such-token").await;
    assert_eq!(s, 401);

    let (status, kind, text) = get("/metrics").await;
    assert_eq!(status, 200);
    assert!(kind.starts_with("text/plain; version=0.0.4"), "{kind}");
    for line in [
        "qdrant_sec_ready 1",
        "qdrant_sec_component_up{component=\"database\"} 1",
        "qdrant_sec_requests_limit 64",
        "qdrant_sec_requests_in_flight 0",
        "qdrant_sec_audit_events_lost_total 0",
        "qdrant_sec_admission_refusals_total{limit=\"tenant\"} 1",
        "qdrant_sec_admission_refusals_total{limit=\"global\"} 0",
        "qdrant_sec_requests_total{operation=\"capabilities\",result=\"OK\"} 2",
        "qdrant_sec_requests_total{operation=\"authenticate\",result=\"UNAUTHENTICATED\"} 1",
        "qdrant_sec_request_duration_seconds_count{operation=\"capabilities\"} 2",
    ] {
        assert!(text.lines().any(|l| l == line), "missing {line}\n{text}");
    }
    // Nothing else is served there, and the API listener has no metrics.
    assert_eq!(get("/sec/v1/capabilities").await.0, 404);
    let api = h.http.get(format!("{}/metrics", h.base)).send().await;
    assert_eq!(api.expect("api").status().as_u16(), 404);
    let _ = stop.send(());
    server.await.expect("join").expect("serve");
    h.finish().await;
}

/// `[quotas]` reaches the state store: a tenant cannot create more collections or run more
/// exports at once than configured, and another tenant is not affected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_quotas_are_enforced() {
    let h = Harness::start(Options {
        store: StoreChoice::Configured,
        limits_extra: "\n[quotas]\nmax_collections_per_tenant = 2\n\
                       max_concurrent_exports_per_tenant = 1"
            .into(),
        ..Options::default()
    })
    .await
    .expect("harness");
    let first = h
        .create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, 4), None)
        .await;
    h.create(TOK_ADMIN, &managed_manifest(&h, TENANT_A, 4), None)
        .await;
    let third = serde_json::json!({
        "request_id": "third",
        "manifest": managed_manifest(&h, TENANT_A, 4),
        "owner_signature": null,
    });
    let (s, v) = h.post("/sec/v1/collections", TOK_ADMIN, &third).await;
    assert_eq!(code(&v), "BUDGET_EXCEEDED", "{s} {v}");
    h.create(TOK_B, &managed_manifest(&h, TENANT_B, 4), None)
        .await;

    let export =
        |id: &str| serde_json::json!({"request_id": id, "tenant_id": TENANT_A, "paged": true});
    let path = coll_path(&first, "/exports");
    let open = h.ok(&path, TOK_ADMIN, &export("e1")).await;
    let (s, v) = h.post(&path, TOK_ADMIN, &export("e2")).await;
    assert_eq!(code(&v), "BUDGET_EXCEEDED", "{s} {v}");
    let again = h.ok(&path, TOK_ADMIN, &export("e1")).await;
    assert_eq!(
        again["manifest"], open["manifest"],
        "a retry is no new export"
    );
    let finish = sec_protocol::routes::path(
        sec_protocol::routes::EXPORT_FINISH,
        &[(
            "export_id",
            open["manifest"]["manifest"]["export_id"]
                .as_str()
                .expect("export id"),
        )],
    );
    h.ok(
        &finish,
        TOK_ADMIN,
        &serde_json::json!({
            "tenant_id": TENANT_A,
            "collection_id": first.manifest.manifest.collection_id,
            "outcome": "aborted",
        }),
    )
    .await;
    h.ok(&path, TOK_ADMIN, &export("e2")).await;
    h.finish().await;
}

/// `/readyz` answers from a short cache: a burst of unauthenticated probes runs the backend
/// checks once, not once per call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readyz_burst_probes_backends_once() {
    let h = Harness::start(Options::default()).await.expect("harness");
    let before = h.state.readiness_probes();
    let mut calls = Vec::new();
    for _ in 0..50 {
        let http = h.http.clone();
        let url = format!("{}/readyz", h.base);
        calls.push(tokio::spawn(async move {
            http.get(url)
                .send()
                .await
                .expect("readyz")
                .status()
                .as_u16()
        }));
    }
    for c in calls {
        assert_eq!(c.await.expect("join"), 200);
    }
    let probes = h.state.readiness_probes() - before;
    assert!(probes <= 2, "{probes} backend probes for 50 calls");
    h.finish().await;
}

/// A write that fails validation (here: to a collection that does not exist) never takes a
/// replay-cache slot, so a principal cannot fill the cache with refused requests; and one
/// tenant's share is bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_writes_do_not_fill_the_replay_cache() {
    let h = Harness::start(Options {
        limits_extra: "max_replay_entries = 20".into(),
        ..Options::default()
    })
    .await
    .expect("harness");
    let m = managed_manifest(&h, TENANT_A, 4);
    let view = h.create(TOK_ADMIN, &m, None).await;
    // Tenant B writes to a collection id that does not exist (in its tenant): always 404.
    let mut ghost = view.clone();
    ghost.manifest.manifest.collection_id = sec_protocol::ids::CollectionId::new_random();
    ghost.manifest.manifest.tenant_id = tenant(TENANT_B);
    for i in 0..30 {
        let req = WriteRecordsRequest {
            meta: meta(&h, &ghost, &format!("ghost-{i}"), None),
            records: vec![managed_record("x", vec![1.0, 0.0, 0.0, 0.0], "s", "en", 1)],
        };
        let path = format!(
            "/sec/v1/collections/{}/records:write",
            ghost.manifest.manifest.collection_id
        );
        let (s, v) = h.post(&path, TOK_B, &req).await;
        assert_eq!(s, 404, "{v}");
    }
    // Tenant A's legitimate write still gets a slot.
    let req = WriteRecordsRequest {
        meta: meta(&h, &view, "real-1", None),
        records: vec![managed_record("a", vec![1.0, 0.0, 0.0, 0.0], "s", "en", 1)],
    };
    h.ok(
        &format!(
            "/sec/v1/collections/{}/records:write",
            view.manifest.manifest.collection_id
        ),
        TOK_ADMIN,
        &req,
    )
    .await;
    h.finish().await;
}

/// Public field names in the reserved `_sec_` namespace are refused at create.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserved_public_field_names_are_refused_at_create() {
    let h = Harness::start(Options::default()).await.expect("harness");
    let mut m = managed_manifest(&h, TENANT_A, 4);
    m.public_fields.push(PublicField {
        path: path("_sec_lid"),
        kind: PublicFieldKind::Keyword,
    });
    let body = serde_json::json!({"request_id": "create-reserved", "manifest": m});
    let (s, v) = h.post("/sec/v1/collections", TOK_ADMIN, &body).await;
    assert_eq!(s, 400, "{v}");
    assert_eq!(code(&v), "INVALID_ARGUMENT");
    h.finish().await;
}

/// `audit.on_failure = "fail_closed"`: once an audit record cannot be written, every later
/// request is refused and readiness is false.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_failure_fails_closed() {
    let material = Arc::new(Material::new());
    let text = config_text(&material, &Options::default());
    let audit_line = text
        .lines()
        .find(|l| l.starts_with("path = ") && l.contains("audit.log"))
        .expect("audit path")
        .to_owned();
    let text = text.replace(
        &audit_line,
        "path = \"/dev/full\"\non_failure = \"fail_closed\"",
    );
    let cfg = sec_service::Config::from_toml_str(&text).expect("config");
    let state = sec_service::ServiceBuilder::new(cfg)
        .with_store(Arc::new(sec_state::MemStore::new(
            sec_state::StoreConfig::default(),
        )))
        .build()
        .await
        .expect("build");
    let (addr, server) = sec_service::rest::spawn(state.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/sec/v1/capabilities");
    let r = http.get(&url).bearer_auth(TOK_ADMIN).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "the first request is served");
    // The writer thread fails on /dev/full shortly after.
    let mut refused = false;
    for _ in 0..50 {
        let r = http.get(&url).bearer_auth(TOK_ADMIN).send().await.unwrap();
        if r.status().as_u16() == 503 {
            let v: serde_json::Value = r.json().await.unwrap();
            assert_eq!(code(&v), "UNAVAILABLE");
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(refused, "requests are refused after the audit failure");
    let r = state.readiness().await;
    assert!(!r.ready && r.audit == Some(false), "{r:?}");
    server.abort();
    state.shutdown();
}

/// The end of `serve` after the drain deadline (`AppState::stop_background`, then the runtime
/// is dropped): a request still running is dropped with the runtime and its `OUTCOME_PENDING`
/// record reaches the audit file. `shutdown()` used to close the audit log first, so such
/// records went to `tracing` only.
#[test]
fn requests_abandoned_at_shutdown_reach_the_audit_file() {
    let material = Material::new();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let state = rt.block_on(async {
        let text = config_text(&material, &Options::default());
        let cfg = sec_service::Config::from_toml_str(&text).expect("config");
        sec_service::ServiceBuilder::new(cfg)
            .with_store(Arc::new(sec_state::MemStore::new(
                sec_state::StoreConfig::default(),
            )))
            .build()
            .await
            .expect("build")
    });
    let (running_tx, running_rx) = tokio::sync::oneshot::channel();
    let s = state.clone();
    rt.spawn(async move {
        let _audit = sec_service::audit::PendingAudit::new(
            &s.audit,
            1,
            "write_records",
            "abandoned",
            "tenant-a",
            Instant::now(),
        );
        let _ = running_tx.send(());
        std::future::pending::<()>().await;
    });
    rt.block_on(running_rx).expect("request running");
    state.stop_background();
    drop(state);
    drop(rt);
    let text = std::fs::read_to_string(material.path("audit.log")).expect("audit file");
    let line = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("json line"))
        .find(|v| v["subject"] == "abandoned")
        .unwrap_or_else(|| panic!("abandoned request not in the audit file: {text}"));
    assert_eq!(line["result"], "OUTCOME_PENDING");
    assert_eq!(line["detail"], sec_service::audit::DETAIL_CUT_OFF);
}

/// `serve` drains and exits cleanly on SIGTERM (before the fix the default disposition
/// killed the process at once).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_exits_cleanly_on_sigterm() {
    let material = Material::new();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let text = config_text(&material, &Options::default())
        .replace(
            "rest = \"127.0.0.1:0\"",
            &format!("rest = \"127.0.0.1:{port}\""),
        )
        .replace("allow_fake = true", "allow_fake = false");
    let cfg_path = material.path("serve.toml");
    std::fs::write(&cfg_path, text).unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_qdrant-sec"))
        .arg("serve")
        .arg("--config")
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn serve");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut up = false;
    for _ in 0..200 {
        if http
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .await
            .is_ok()
        {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "service did not start");
    let pid = child.id().expect("pid");
    let status = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .expect("kill");
    assert!(status.success());
    let out = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("exits after SIGTERM")
        .expect("wait");
    assert!(
        out.success(),
        "clean exit, not killed by the signal: {out:?}"
    );
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut stderr)
        .await
        .unwrap();
    assert!(stderr.contains("SIGTERM"), "{stderr}");
    assert!(stderr.contains("stopped"), "{stderr}");
}

/// PostgreSQL session deadlines and the pool acquire timeout come from `[database]`; a
/// checkout that cannot get a connection fails `UNAVAILABLE` instead of waiting forever, and
/// a statement over `statement_timeout` maps to `UNAVAILABLE`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_deadlines_are_applied() {
    let Some(admin) = sec_state::conformance::pg_env::admin_config().await else {
        return;
    };
    let backend = sec_state::conformance::pg_env::PgBackend::create(admin)
        .await
        .expect("test database");
    let base = std::env::var("SEC_TEST_DATABASE_URL").expect("url");
    let url = match base.rfind('/') {
        Some(i) => format!("{}/{}", &base[..i], backend.database_name()),
        None => panic!("database url without a path"),
    };
    let material = Material::new();
    let text = config_text(&material, &Options::default())
        .replace(
            "backend = \"mem\"",
            &format!(
                "backend = \"postgres\"\nurl = {url:?}\npool_size = 1\npool_wait_timeout_ms = 300\n\
                 statement_timeout_ms = 500\nlock_timeout_ms = 250\nidle_in_transaction_timeout_ms = 5000"
            ),
        );
    let cfg = sec_service::Config::from_toml_str(&text).expect("config");
    let pg = cfg.database_config().expect("pg config");
    let opts = cfg.database_connect_options(&pg).expect("options");
    assert!(opts.tls.is_none(), "loopback defaults to no TLS");
    let store =
        sec_state::PgStore::connect_with_options(pg, sec_state::StoreConfig::default(), opts)
            .await
            .expect("connect");
    {
        let c = store.pool().get().await.expect("conn");
        let show = |name: &'static str| {
            let c = &c;
            async move {
                let row = c
                    .query_one(&format!("SHOW {name}"), &[])
                    .await
                    .expect("show");
                row.get::<_, String>(0)
            }
        };
        assert_eq!(show("statement_timeout").await, "500ms");
        assert_eq!(show("lock_timeout").await, "250ms");
        assert_eq!(show("idle_in_transaction_session_timeout").await, "5s");
        let e = c.query_one("SELECT pg_sleep(2)", &[]).await.unwrap_err();
        assert_eq!(
            e.code(),
            Some(&tokio_postgres::error::SqlState::QUERY_CANCELED)
        );
        // The only connection is checked out: the store's next call gives up quickly.
        let started = Instant::now();
        let t = tenant(TENANT_A);
        let e = sec_state::StateStore::get_collection_meta(
            &store,
            &t,
            &sec_protocol::ids::CollectionId::new_random(),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, sec_protocol::ErrorCode::Unavailable, "{e:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }
    drop(store);
    sec_state::conformance::Backend::cleanup(&backend)
        .await
        .expect("drop test database");
}

/// `database.tls = "verify_full"` really negotiates TLS: against a server without TLS the
/// connection is refused instead of silently falling back to plaintext.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_verify_full_never_falls_back_to_plaintext() {
    let Some(_admin) = sec_state::conformance::pg_env::admin_config().await else {
        return;
    };
    let base = std::env::var("SEC_TEST_DATABASE_URL").expect("url");
    let material = Material::new();
    let text = config_text(&material, &Options::default()).replace(
        "backend = \"mem\"",
        &format!(
            "backend = \"postgres\"\nurl = {base:?}\ntls = \"verify_full\"\nconnect_timeout_ms = 2000"
        ),
    );
    let cfg = sec_service::Config::from_toml_str(&text).expect("config");
    let pg = cfg.database_config().expect("pg config");
    let opts = cfg.database_connect_options(&pg).expect("options");
    assert!(opts.tls.is_some());
    let r =
        sec_state::PgStore::connect_with_options(pg, sec_state::StoreConfig::default(), opts).await;
    assert!(
        r.is_err(),
        "the dev server has no TLS: the connection must fail"
    );
}
