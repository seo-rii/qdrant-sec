//! Leakage scan (spec §17): sentinel plaintext goes into managed protected fields and trusted
//! CKKS plaintext ingest, searches run, and the sentinel must not appear in the database (every
//! row as JSON, plus `pg_dump` when available, plus the cluster's WAL with a positive control),
//! Qdrant snapshots and the storage directory (`SEC_TEST_QDRANT_STORAGE_DIR`), the service logs
//! (captured at trace level), the audit file, or the OpenFHE worker's stderr (keygen output and
//! every pool worker, through the test-only tap of sec-ckks).
//! Uses PostgreSQL, Qdrant and OpenFHE when configured; otherwise MemStore / no projection / the
//! fake backend, so the log and audit scans always run.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::suite::{fake_backend, receipt, search, view, write_req};
use common::*;
use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use sec_ckks::CkksBackend;
use sec_protocol::Digest32;
use sec_protocol::wire::{GetRecordsRequest, SearchQuery};

const TRUSTED_VECTOR: [f32; 4] = [3.271_828_4, 2.914_159_3, 1.618_272_2, 0.377_215_7];

/// Byte patterns that would reveal a text sentinel.
fn text_patterns(s: &str) -> Vec<(String, Vec<u8>)> {
    let b = s.as_bytes();
    vec![
        ("raw".into(), b.to_vec()),
        ("hex".into(), HEXLOWER.encode(b).into_bytes()),
        (
            "base64".into(),
            BASE64.encode(b).trim_end_matches('=').as_bytes().to_vec(),
        ),
        ("base64url".into(), BASE64URL_NOPAD.encode(b).into_bytes()),
    ]
}

/// Byte patterns that would reveal the trusted plaintext vector (as given and as normalized).
fn vector_patterns() -> Vec<(String, Vec<u8>)> {
    let mut p = Vec::new();
    let norm = normalize(&TRUSTED_VECTOR);
    for (i, x) in TRUSTED_VECTOR.iter().enumerate().take(3) {
        p.push((format!("f32 text {i}"), format!("{x}").into_bytes()));
        p.push((format!("f32 le {i}"), x.to_le_bytes().to_vec()));
        p.push((
            format!("f32 le hex {i}"),
            HEXLOWER.encode(&x.to_le_bytes()).into_bytes(),
        ));
        p.push((format!("f64 le {i}"), norm[i].to_le_bytes().to_vec()));
        let t = format!("{:.7}", norm[i]);
        p.push((format!("normalized text {i}"), t.into_bytes()));
    }
    p
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

fn assert_clean(what: &str, hay: &[u8], patterns: &[(String, Vec<u8>)]) {
    for (name, needle) in patterns {
        assert!(!find(hay, needle), "{what} contains the sentinel ({name})");
    }
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            files_under(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// `pg_dump --data-only` of the test database. With `SEC_REQUIRE_PG` set, a missing or failing
/// `pg_dump` fails the test instead of skipping the check.
fn pg_dump(db: &str) -> Option<Vec<u8>> {
    sec_testkit::pg::pg_dump(db)
}

/// Most recently modified WAL segments read (16 MiB each by default). The test's own writes
/// are seconds old, so they are in the newest segments; the positive control checks that.
const WAL_SEGMENTS: i64 = 32;

/// Bytes of the most recently modified WAL segments of the cluster (recycled ones included).
///
/// Read over SQL first (`pg_ls_waldir()` + `pg_read_binary_file('pg_wal/..')`: a superuser, or
/// a role with `pg_monitor` and `pg_read_server_files`), which also works when the server runs
/// in another container, like the CI service container. Otherwise the files are read from
/// `$SEC_TEST_PG_DATA_DIR/pg_wal`, or from `SHOW data_directory` when the server is local.
/// No CHECKPOINT is forced, so the segments holding this test's writes are not recycled first;
/// committed WAL is already written (read through the page cache). `Err` says why the WAL is
/// not readable.
async fn pg_wal(client: &tokio_postgres::Client) -> Result<Vec<u8>, String> {
    // Full-page images are compressed with wal_compression; plaintext in them would not be
    // found, so the scan would be blind.
    let compression: String = client
        .query_one("SHOW wal_compression", &[])
        .await
        .map_err(|e| format!("SHOW wal_compression: {e}"))?
        .get(0);
    if compression != "off" {
        return Err(format!(
            "wal_compression = {compression} (full-page images would hide plaintext)"
        ));
    }
    let names = client
        .query(
            "SELECT name FROM pg_ls_waldir() WHERE name ~ '^[0-9A-F]{24}$' \
             ORDER BY modification DESC, name DESC LIMIT $1",
            &[&WAL_SEGMENTS],
        )
        .await;
    let sql_err = match names {
        Ok(rows) => {
            let mut out = Vec::new();
            let mut failed = None;
            for r in rows {
                let name: String = r.get(0);
                match client
                    .query_one(
                        "SELECT pg_read_binary_file('pg_wal/' || $1::text)",
                        &[&name],
                    )
                    .await
                {
                    Ok(row) => out.extend_from_slice(row.get::<_, &[u8]>(0)),
                    // Removed by a concurrent checkpoint between the listing and the read.
                    Err(e)
                        if e.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_FILE) => {}
                    Err(e) => {
                        failed = Some(format!("pg_read_binary_file: {e}"));
                        break;
                    }
                }
            }
            match failed {
                None if !out.is_empty() => return Ok(out),
                None => "pg_ls_waldir() listed no segment".to_owned(),
                Some(e) => e,
            }
        }
        Err(e) => format!("pg_ls_waldir(): {e}"),
    };
    let dir = match std::env::var_os("SEC_TEST_PG_DATA_DIR") {
        Some(d) => PathBuf::from(d),
        None => {
            let row = client
                .query_one("SHOW data_directory", &[])
                .await
                .map_err(|e| format!("{sql_err}; SHOW data_directory: {e}"))?;
            PathBuf::from(row.get::<_, String>(0))
        }
    };
    let mut files = Vec::new();
    files_under(&dir.join("pg_wal"), &mut files);
    files.retain(|f| {
        f.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.len() == 24 && n.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    files.sort_by_key(|f| std::cmp::Reverse(f.metadata().and_then(|m| m.modified()).ok()));
    let mut out = Vec::new();
    for f in files.iter().take(WAL_SEGMENTS as usize) {
        if let Ok(b) = std::fs::read(f) {
            out.extend_from_slice(&b);
        }
    }
    if out.is_empty() {
        return Err(format!(
            "{sql_err}; no readable WAL segment under {}",
            dir.join("pg_wal").display()
        ));
    }
    Ok(out)
}

/// Snapshot every Qdrant collection whose name contains `needle`, download the snapshot
/// archives and delete the snapshots again.
async fn qdrant_snapshots(q: &QdrantEnv, needle: &str) -> Vec<(String, Vec<u8>)> {
    let http = reqwest::Client::builder().no_proxy().build().expect("http");
    let req = |m: reqwest::Method, path: &str| {
        let r = http.request(m, format!("{}{path}", q.url.trim_end_matches('/')));
        match &q.api_key {
            Some(k) => r.header("api-key", k),
            None => r,
        }
    };
    let list: serde_json::Value = req(reqwest::Method::GET, "/collections")
        .send()
        .await
        .expect("list")
        .json()
        .await
        .expect("json");
    let names: Vec<String> = list["result"]["collections"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| c["name"].as_str())
                .filter(|n| n.contains(needle))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut out = Vec::new();
    for n in names {
        let created: serde_json::Value = req(
            reqwest::Method::POST,
            &format!("/collections/{n}/snapshots?wait=true"),
        )
        .send()
        .await
        .expect("snapshot")
        .json()
        .await
        .expect("json");
        let snap = created["result"]["name"]
            .as_str()
            .expect("snapshot name")
            .to_owned();
        let bytes = req(
            reqwest::Method::GET,
            &format!("/collections/{n}/snapshots/{snap}"),
        )
        .send()
        .await
        .expect("download")
        .bytes()
        .await
        .expect("bytes")
        .to_vec();
        let _ = req(
            reqwest::Method::DELETE,
            &format!("/collections/{n}/snapshots/{snap}?wait=true"),
        )
        .send()
        .await;
        out.push((n, bytes));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sentinels_never_leave_the_sealed_paths() {
    let logs = tempfile::tempdir().expect("log dir");
    let log_path = logs.path().join("service.log");
    assert!(
        sec_service::telemetry::init_file(&log_path),
        "telemetry already initialized"
    );
    sec_service::telemetry::install_panic_hook();

    let sentinel = format!("LEAKSENTINEL{}", uuid::Uuid::new_v4().simple());
    // Public (allowed to be stored in clear): the positive control of the WAL scan.
    let public_marker = format!("PUBLICMARKER{}", uuid::Uuid::new_v4().simple());
    let mut patterns = text_patterns(&sentinel);
    patterns.extend(vector_patterns());
    let use_pg = sec_state::conformance::pg_env::admin_config()
        .await
        .is_some();
    let qdrant = qdrant_env();
    let worker = openfhe_worker();
    let key_dir = tempfile::tempdir().expect("key dir");
    let mut opts = Options {
        store: if use_pg {
            StoreChoice::Pg
        } else {
            Options::default().store
        },
        qdrant: qdrant.clone(),
        ..Options::default()
    };
    let fake = fake_backend();
    if let Some(w) = &worker {
        let out = std::process::Command::new(w)
            .args(["keygen", "--profile", "ckks-v2-n8192-d2-s50", "--key-dir"])
            .arg(key_dir.path())
            .output()
            .expect("keygen");
        assert!(out.status.success());
        assert_clean("worker keygen stderr", &out.stderr, &patterns);
        // Every byte the service's workers write to stderr is copied (test-only tap) and
        // scanned at the end.
        sec_ckks::pool::stderr_tap::start();
        let sha = sec_protocol::sha256(&std::fs::read(w).expect("worker"));
        opts.allow_fake = false;
        opts.openfhe = Some((
            w.clone(),
            HEXLOWER.encode(&sha.0),
            key_dir.path().to_path_buf(),
        ));
    } else {
        opts.ckks_backends = vec![fake.clone() as Arc<dyn CkksBackend>];
    }
    let h = Harness::start(opts).await.expect("harness");

    // managed_payload: sentinel in a protected field; write, project, search, decrypt.
    let mm = managed_manifest(&h, TENANT_A, 4);
    let managed = h.create(TOK_ADMIN, &mm, None).await;
    let recs = vec![
        managed_record(
            "leak-a",
            vec![1.0, 0.0, 0.0, 0.0],
            &sentinel,
            &public_marker,
            2020,
        ),
        managed_record(
            "leak-b",
            vec![0.0, 1.0, 0.0, 0.0],
            &format!("x{sentinel}y"),
            "de",
            2021,
        ),
    ];
    let w = h
        .ok(
            &coll_path(&managed, "/records:write"),
            TOK_ADMIN,
            &write_req(meta(&h, &managed, "lw1", None), recs),
        )
        .await;
    let rev = receipt(&w).receipt.data_generation;
    if qdrant.is_some() {
        h.state
            .wait_projected(
                &tenant(TENANT_A),
                &mm.collection_id,
                rev,
                Duration::from_secs(30),
            )
            .await
            .expect("projected");
    }
    let sr = h
        .ok(
            &coll_path(&managed, "/search"),
            TOK_READER,
            &search(
                TENANT_A,
                "ls1",
                SearchQuery::Vector(vec![1.0, 0.1, 0.0, 0.0]),
                2,
            ),
        )
        .await;
    assert_clean(
        "managed search response",
        sr.to_string().as_bytes(),
        &patterns,
    );
    let g = h
        .ok(
            &coll_path(&managed, "/records:get"),
            TOK_ADMIN,
            &GetRecordsRequest {
                tenant_id: tenant(TENANT_A),
                ids: vec![lid("leak-a")],
                revision: None,
                decrypt: true,
            },
        )
        .await;
    assert_eq!(
        g["records"][0]["protected"]["body"],
        sentinel.as_str(),
        "decrypt returns the plaintext"
    );
    // Rejected requests must not echo request data either.
    let bad = format!("{{\"tenant_id\":\"{sentinel}\"");
    let (_, v) = h
        .raw(
            &coll_path(&managed, "/records:get"),
            TOK_ADMIN,
            None,
            bad.as_bytes(),
        )
        .await;
    assert_clean("error response", v.to_string().as_bytes(), &patterns);
    let mut unknown = serde_json::to_value(search(
        TENANT_A,
        "ls2",
        SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
        1,
    ))
    .expect("json");
    unknown[sentinel.as_str()] = serde_json::json!(sentinel);
    let (_, v) = h
        .post(&coll_path(&managed, "/search"), TOK_READER, &unknown)
        .await;
    assert_clean("error response", v.to_string().as_bytes(), &patterns);

    // trusted_ckks: the sentinel vector is ingested as trusted plaintext and searched.
    let (_, caps) = h.get("/sec/v1/capabilities", TOK_ADMIN).await;
    let prof = caps["ckks_profiles"][0].clone();
    let digest: Digest32 = serde_json::from_value(prof["context_digest"].clone()).expect("digest");
    let owner = Owner::new();
    let tm = trusted_manifest(
        &h,
        TENANT_A,
        4,
        prof["profile_name"].as_str().expect("name"),
        digest,
        &owner,
    );
    let trusted = h.create(TOK_ADMIN, &tm, None).await;
    let recs = vec![
        plain_ckks_record("leak-t", TRUSTED_VECTOR.to_vec(), "en", 2020),
        plain_ckks_record("leak-u", vec![0.0, 0.0, 1.0, 1.0], "en", 2021),
    ];
    h.ok(
        &coll_path(&trusted, "/records:write"),
        TOK_ADMIN,
        &write_req(meta(&h, &trusted, "lt1", None), recs),
    )
    .await;
    let r = h
        .ok(
            &coll_path(&trusted, "/search"),
            TOK_READER,
            &search(
                TENANT_A,
                "lt2",
                SearchQuery::Vector(TRUSTED_VECTOR.to_vec()),
                1,
            ),
        )
        .await;
    assert_eq!(r["hits"][0]["logical_id"], "leak-t");
    let _ = view(&h, &trusted).await;
    // Export (signed manifest with ciphertext + sealed envelopes only).
    let exp = h
        .ok(
            &coll_path(&managed, "/exports"),
            TOK_ADMIN,
            &serde_json::json!({"request_id": "lexp", "tenant_id": TENANT_A}),
        )
        .await;
    assert_clean("export", exp.to_string().as_bytes(), &patterns);
    // The same with an export read in pages, and with several searches in one scan.
    let mut page = h
        .ok(
            &coll_path(&managed, "/exports"),
            TOK_ADMIN,
            &serde_json::json!({"request_id": "lexp-p", "tenant_id": TENANT_A, "paged": true}),
        )
        .await;
    assert_clean("export page", page.to_string().as_bytes(), &patterns);
    let eid = page["manifest"]["manifest"]["export_id"].clone();
    let eid = eid.as_str().expect("export id");
    assert!(!page["next"].is_null(), "the export has records");
    while !page["next"].is_null() {
        page = h
            .ok(
                &sec_protocol::routes::path(
                    sec_protocol::routes::EXPORT_PAGE,
                    &[("export_id", eid)],
                ),
                TOK_ADMIN,
                &serde_json::json!({
                    "tenant_id": TENANT_A,
                    "collection_id": mm.collection_id,
                    "cursor": page["next"],
                }),
            )
            .await;
        assert_clean("export page", page.to_string().as_bytes(), &patterns);
    }
    let batch = h
        .ok(
            &coll_path(&trusted, "/search:batch"),
            TOK_READER,
            &serde_json::json!({"tenant_id": TENANT_A, "searches": [
                search(TENANT_A, "lb1", SearchQuery::Vector(TRUSTED_VECTOR.to_vec()), 1),
                search(TENANT_A, "lb2", SearchQuery::Vector(vec![0.0, 0.0, 1.0, 1.0]), 1),
            ]}),
        )
        .await;
    assert_eq!(batch["results"][0]["hits"][0]["logical_id"], "leak-t");
    assert_clean("batch search", batch.to_string().as_bytes(), &patterns);
    // The metrics name operations and results: no tenant, collection, record or subject.
    let metrics = sec_service::metrics::render(&h.state).await;
    assert!(metrics.contains("operation=\"search_batch\",result=\"OK\""));
    assert_clean("metrics", metrics.as_bytes(), &patterns);
    for name in [
        TENANT_A,
        "leak-",
        public_marker.as_str(),
        &mm.collection_id.to_string(),
        &tm.collection_id.to_string(),
        "admin-a",
    ] {
        assert!(!metrics.contains(name), "metrics name {name}");
    }

    // Database: every row of every table as JSON, plus pg_dump.
    if let Some(pg) = &h.pg {
        let client = pg.client().await.expect("pg client");
        let tables = client
            .query(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
                &[],
            )
            .await
            .expect("tables");
        assert!(tables.len() >= 5);
        let mut dump = Vec::new();
        for t in tables {
            let name: String = t.get(0);
            for row in client
                .query(
                    &format!("SELECT row_to_json(t)::text FROM \"{name}\" t"),
                    &[],
                )
                .await
                .expect("rows")
            {
                let s: String = row.get(0);
                dump.extend_from_slice(s.as_bytes());
                dump.push(b'\n');
            }
        }
        assert!(find(&dump, b"leak-a"), "the dump covers the record rows");
        assert_clean("database rows", &dump, &patterns);
        if let Some(d) = pg_dump(pg.database_name()) {
            assert!(find(&d, b"leak-a"));
            assert_clean("pg_dump", &d, &patterns);
        }
        // The WAL of the whole cluster (protected text only: other test databases share it).
        // Positive control: the public marker, written in the same transaction as the
        // sentinel, must be found, or the scan does not read the WAL of this test's writes.
        match pg_wal(&client).await {
            Ok(wal) => {
                assert!(
                    find(&wal, public_marker.as_bytes()),
                    "positive control: the WAL scan did not find the public marker"
                );
                assert_clean("pg_wal", &wal, &text_patterns(&sentinel));
            }
            Err(why) => {
                assert!(
                    std::env::var("SEC_REQUIRE_PG").is_err(),
                    "SEC_REQUIRE_PG is set but the WAL is not readable: {why}"
                );
                println!("skipped: pg_wal scan: {why}");
            }
        }
    }
    // Qdrant: snapshot archives of the projections, and the storage directory (projection
    // vectors are allowed; protected text is not).
    if let Some(q) = &qdrant {
        let snaps = qdrant_snapshots(q, &mm.collection_id.as_uuid().simple().to_string()).await;
        assert!(!snaps.is_empty(), "the managed collection has a projection");
        for (n, bytes) in snaps {
            assert!(!bytes.is_empty());
            assert_clean(
                &format!("qdrant snapshot of {n}"),
                &bytes,
                &text_patterns(&sentinel),
            );
        }
    }
    let storage = std::env::var_os("SEC_TEST_QDRANT_STORAGE_DIR");
    assert!(
        storage.is_some() || qdrant.is_none() || std::env::var("SEC_REQUIRE_QDRANT").is_err(),
        "SEC_REQUIRE_QDRANT needs SEC_TEST_QDRANT_STORAGE_DIR for the storage scan"
    );
    if let Some(dir) = storage {
        let mut files = Vec::new();
        files_under(Path::new(&dir), &mut files);
        assert!(!files.is_empty(), "the Qdrant storage directory is empty");
        let text = text_patterns(&sentinel);
        for f in files {
            if let Ok(bytes) = std::fs::read(&f) {
                assert_clean(
                    &format!("qdrant storage file {}", f.display()),
                    &bytes,
                    &text,
                );
            }
        }
    }
    let audit = h.material.path("audit.log");
    let (s, _) = h.delete(&coll_path(&managed, ""), TOK_ADMIN).await;
    assert_eq!(s, 200);
    let (s, _) = h.delete(&coll_path(&trusted, ""), TOK_ADMIN).await;
    assert_eq!(s, 200);
    let material = h.material.clone();
    h.finish().await;
    // OpenFHE worker stderr (stray library output is redirected there by the worker).
    if worker.is_some() {
        // The drain tasks read until the shut-down workers close their pipes.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (stderr, beyond_cap) =
            sec_ckks::pool::stderr_tap::take().expect("the stderr tap was started");
        assert_eq!(beyond_cap, 0, "worker stderr exceeded the tap");
        assert_clean("ckks worker stderr", &stderr, &patterns);
    }
    // Logs (trace level, every crate) and the audit file.
    let log = std::fs::read(&log_path).expect("log");
    assert!(
        find(&log, b"records_write") || find(&log, b"write_records"),
        "logs captured service events"
    );
    assert_clean("service log", &log, &patterns);
    let audit_bytes = std::fs::read(&audit).expect("audit");
    assert!(find(&audit_bytes, b"\"result\""), "audit file has events");
    assert_clean("audit log", &audit_bytes, &patterns);
    // Point ids never appear in the service's own events or the audit trail.
    for line in log.split(|b| *b == b'\n') {
        if find(line, b"\"target\":\"sec_") {
            assert!(
                !find(line, b"leak-a") && !find(line, b"leak-t"),
                "service event names a point id"
            );
        }
    }
    assert!(!find(&audit_bytes, b"leak-a") && !find(&audit_bytes, b"leak-t"));
    drop(material);
}
