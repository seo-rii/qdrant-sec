//! Shared harness of the sec-client integration tests: an in-process sec-service on
//! 127.0.0.1:0 (MemStore, or PgStore / Qdrant / OpenFHE when configured) driven only through
//! the SDK, plus a fault-injecting HTTP/1.1 proxy.
//!
//! Optional dependencies: `SEC_TEST_DATABASE_URL`, `SEC_TEST_QDRANT_URL` (+ `_API_KEY`),
//! `SEC_OPENFHE_WORKER`. Missing ones print `skipped: ...`; with the matching
//! `SEC_REQUIRE_PG` / `SEC_REQUIRE_QDRANT` / `SEC_REQUIRE_OPENFHE` set to `1` they fail.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sec_ckks::CkksBackend;
use sec_client::{RetryPolicy, SecClient};
use sec_crypto::sign::SigningKey;
use sec_protocol::Digest32;
use sec_protocol::ids::{CollectionId, FieldPath, LogicalId, RequestId, TenantId};
use sec_protocol::manifest::SigningKeyRef;
use sec_protocol::profile::Permission;
use sec_protocol::wire::{PublicFields, PublicValue};
use sec_service::clock::Clock;
use sec_service::{AppState, Config, ServiceBuilder};
use sec_state::conformance::pg_env::PgBackend;
use sec_state::{MemStore, StateStore, StoreConfig};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub mod private;

pub const TENANT: &str = "tenant-a";
pub const TOKEN: &str = "sdk-admin-token";
pub const TOKEN_READER: &str = "sdk-reader-token";
pub const MANAGED_KEY: &str = "managed-1";

pub fn tenant() -> TenantId {
    TenantId::new(TENANT).expect("tenant")
}
pub fn lid(s: &str) -> LogicalId {
    LogicalId::new(s).expect("logical id")
}
pub fn rid(s: &str) -> RequestId {
    RequestId::new(s).expect("request id")
}
pub fn path(s: &str) -> FieldPath {
    FieldPath::new(s).expect("path")
}
pub fn public(lang: &str, year: i64) -> PublicFields {
    let mut p = BTreeMap::new();
    p.insert(path("lang"), PublicValue::Keyword(lang.to_owned()));
    p.insert(path("year"), PublicValue::Integer(year));
    p
}

// ---------------------------------------------------------------------------------------------
// Optional infrastructure
// ---------------------------------------------------------------------------------------------

fn required(var: &str) -> bool {
    std::env::var(var).is_ok_and(|v| v == "1")
}

/// `None` (printing why) when an optional dependency is not configured; panics if the
/// matching `SEC_REQUIRE_*` is set.
pub fn optional<T>(require_var: &str, value: Option<T>, reason: &str) -> Option<T> {
    match value {
        Some(v) => Some(v),
        None => {
            assert!(!required(require_var), "{require_var}=1 but {reason}");
            println!("skipped: {reason}");
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct QdrantEnv {
    pub url: String,
    pub api_key: Option<String>,
}

pub fn qdrant_env() -> Option<QdrantEnv> {
    let url = std::env::var("SEC_TEST_QDRANT_URL")
        .ok()
        .filter(|u| !u.is_empty());
    optional(
        "SEC_REQUIRE_QDRANT",
        url.map(|url| QdrantEnv {
            url,
            api_key: std::env::var("SEC_TEST_QDRANT_API_KEY").ok(),
        }),
        "SEC_TEST_QDRANT_URL is not set",
    )
}

impl QdrantEnv {
    /// Names of all Qdrant collections.
    pub async fn collections(&self) -> Vec<String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let mut req = http.get(format!("{}/collections", self.url.trim_end_matches('/')));
        if let Some(k) = &self.api_key {
            req = req.header("api-key", k);
        }
        let v: Value = req.send().await.expect("list").json().await.expect("json");
        v["result"]["collections"]
            .as_array()
            .expect("collections")
            .iter()
            .filter_map(|c| c["name"].as_str().map(str::to_owned))
            .collect()
    }

    /// Qdrant collections whose name mentions `collection_id` (projection generations).
    pub async fn projections_of(&self, id: &CollectionId) -> Vec<String> {
        let needle = id.to_string().replace('-', "");
        let plain = id.to_string();
        self.collections()
            .await
            .into_iter()
            .filter(|n| n.contains(&plain) || n.replace('-', "").contains(&needle))
            .collect()
    }

    /// Wait until no projection of `id` is left.
    pub async fn wait_dropped(&self, id: &CollectionId) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let left = self.projections_of(id).await;
            if left.is_empty() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "projections were not dropped: {left:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

pub struct OpenFhe {
    pub program: PathBuf,
    pub sha: Digest32,
    pub key_dir: tempfile::TempDir,
}

pub const OPENFHE_PROFILE: &str = "ckks-v2-n8192-d2-s50";

pub fn openfhe_worker() -> Option<PathBuf> {
    let p = std::env::var("SEC_OPENFHE_WORKER")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file());
    optional(
        "SEC_REQUIRE_OPENFHE",
        p,
        "SEC_OPENFHE_WORKER is not set to an executable",
    )
}

/// Generate a fresh OpenFHE key directory with the worker.
pub fn openfhe_keygen() -> Option<OpenFhe> {
    let program = openfhe_worker()?;
    let key_dir = tempfile::tempdir().expect("key dir");
    let out = std::process::Command::new(&program)
        .args(["keygen", "--profile", OPENFHE_PROFILE, "--key-dir"])
        .arg(key_dir.path())
        .output()
        .expect("run worker keygen");
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sha = sec_client::ckks::sha256_file(&program).expect("hash worker");
    Some(OpenFhe {
        program,
        sha,
        key_dir,
    })
}

// ---------------------------------------------------------------------------------------------
// Service harness
// ---------------------------------------------------------------------------------------------

pub fn write_secret(path: &Path, content: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("create secret");
    f.write_all(content).expect("write secret");
}

/// Persistent service material (authority key, managed keys, audit log).
pub struct Material {
    pub dir: tempfile::TempDir,
    pub authority_seed: [u8; 32],
}

impl Material {
    pub fn new() -> Material {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut seed = [0u8; 32];
        sec_crypto::random_bytes(&mut seed).expect("rand");
        write_secret(
            &dir.path().join("authority.key"),
            hex::encode(seed).as_bytes(),
        );
        let mut k = [0u8; 32];
        sec_crypto::random_bytes(&mut k).expect("rand");
        write_secret(&dir.path().join("managed-1.key"), hex::encode(k).as_bytes());
        Material {
            dir,
            authority_seed: seed,
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn authority_key_ref(&self) -> SigningKeyRef {
        SigningKey::from_seed(&self.authority_seed)
            .expect("seed")
            .key_ref(sec_protocol::ids::KeyId::new("authority-1").expect("kid"))
    }
}

#[derive(Clone)]
pub enum StoreChoice {
    Mem(MemStore),
    Pg,
}

pub struct Options {
    pub store: StoreChoice,
    pub qdrant: Option<QdrantEnv>,
    pub ckks_backends: Vec<Arc<dyn CkksBackend>>,
    /// `(worker, sha256, key dir)` of a real OpenFHE context.
    pub openfhe: Option<(PathBuf, Digest32, PathBuf)>,
    pub clock: Clock,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            store: StoreChoice::Mem(MemStore::new(StoreConfig::default())),
            qdrant: None,
            ckks_backends: Vec::new(),
            openfhe: None,
            clock: Clock::new(),
        }
    }
}

fn toml_str(p: &Path) -> String {
    format!("{:?}", p.display().to_string())
}

fn config_text(m: &Material, o: &Options) -> String {
    let all = Permission::ALL
        .iter()
        .map(|p| format!("{:?}", p.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut t = format!(
        r#"dev_mode = true
nonce_floor_path = {floor}

[listen]
rest = "127.0.0.1:0"

[database]
backend = "mem"

[authority]
key_id = "authority-1"
signing_key_file = {auth}

[audit]
path = {audit}

[limits]
max_request_bytes = 16777216
small_request_bytes = 65536
global_concurrency = 64

[projector]
poll_interval_ms = 50

[[auth.tokens]]
token_sha256 = "{a}"
tenant_id = "{TENANT}"
subject = "sdk-admin"
permissions = [{all}]

[[auth.tokens]]
token_sha256 = "{r}"
tenant_id = "{TENANT}"
subject = "sdk-reader"
permissions = ["search", "read_ciphertext"]

[[managed_keys]]
key_id = "{MANAGED_KEY}"
key_epoch = 1
file = {mk}
"#,
        floor = toml_str(&m.path("nonce.floor")),
        auth = toml_str(&m.path("authority.key")),
        audit = toml_str(&m.path("audit.log")),
        a = sec_service::auth::token_hash_hex(TOKEN),
        r = sec_service::auth::token_hash_hex(TOKEN_READER),
        mk = toml_str(&m.path("managed-1.key")),
    );
    if let Some(q) = &o.qdrant {
        t.push_str(&format!("\n[qdrant]\nurl = {:?}\n", q.url));
        if let Some(k) = &q.api_key {
            let p = m.path("qdrant.key");
            write_secret(&p, k.as_bytes());
            t.push_str(&format!("api_key_file = {}\n", toml_str(&p)));
        }
    }
    t.push_str(&format!(
        "\n[ckks]\nallow_fake = {}\nworkers = 2\n",
        !o.ckks_backends.is_empty()
    ));
    if let Some((worker, sha, keydir)) = &o.openfhe {
        t.push_str(&format!(
            "worker_path = {}\nworker_sha256 = \"{}\"\n\n[[ckks.contexts]]\nkey_dir = {}\n",
            toml_str(worker),
            hex::encode(sha.as_bytes()),
            toml_str(keydir)
        ));
    }
    t
}

pub struct Harness {
    pub state: Arc<AppState>,
    pub base: String,
    pub material: Arc<Material>,
    pub pg: Option<Arc<PgBackend>>,
    pub clock: Clock,
    server: tokio::task::JoinHandle<()>,
}

impl Harness {
    /// `None` when PostgreSQL was requested but is not configured (skipped).
    pub async fn start(o: Options) -> Option<Harness> {
        Self::start_with(Arc::new(Material::new()), None, o).await
    }

    pub async fn start_with(
        material: Arc<Material>,
        pg: Option<Arc<PgBackend>>,
        o: Options,
    ) -> Option<Harness> {
        let text = config_text(&material, &o);
        let config = Config::from_toml_str(&text).expect("test config");
        let mut b = ServiceBuilder::new(config).with_clock(o.clock.clone());
        let mut pg_out = None;
        match &o.store {
            StoreChoice::Mem(m) => {
                b = b.with_store(Arc::new(m.reopen()) as Arc<dyn StateStore>);
            }
            StoreChoice::Pg => {
                let backend = match pg {
                    Some(p) => p,
                    None => {
                        let admin = sec_state::conformance::pg_env::admin_config().await?;
                        Arc::new(
                            PgBackend::create(admin)
                                .await
                                .expect("create test database"),
                        )
                    }
                };
                let store = backend
                    .open_pg(StoreConfig::default())
                    .await
                    .expect("open pg store");
                b = b.with_pg_store(store);
                pg_out = Some(backend);
            }
        }
        for be in &o.ckks_backends {
            b = b.with_ckks_backend(be.clone());
        }
        let state = b.build().await.expect("build service");
        let (addr, server) =
            sec_service::rest::spawn(state.clone(), "127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("bind");
        Some(Harness {
            state,
            base: format!("http://{addr}"),
            material,
            pg: pg_out,
            clock: o.clock,
            server,
        })
    }

    pub fn authority(&self) -> SigningKeyRef {
        self.material.authority_key_ref()
    }

    /// SDK client pinned to the service authority key.
    pub fn client(&self) -> SecClient {
        self.client_at(&self.base, RetryPolicy::default())
    }

    /// Pinned SDK client for another base URL (e.g. a fault proxy), one connection per
    /// request and fast retries.
    pub fn client_at(&self, base: &str, retry: RetryPolicy) -> SecClient {
        SecClient::builder(base)
            .bearer_token(TOKEN)
            .authority_key(self.authority())
            .no_proxy()
            .reuse_connections(false)
            .retry_policy(retry)
            .timeout(Duration::from_secs(60))
            .build()
            .expect("client")
    }

    /// Stop the server and background tasks (keeps material and database).
    pub fn stop(self) -> (Arc<Material>, Option<Arc<PgBackend>>) {
        self.server.abort();
        self.state.shutdown();
        (self.material, self.pg)
    }

    /// Stop and drop the test database.
    pub async fn finish(self) {
        let (_m, pg) = self.stop();
        if let Some(pg) = pg {
            sec_state::conformance::Backend::cleanup(&*pg)
                .await
                .expect("drop test database");
        }
    }
}

pub fn fast_retry(attempts: u32) -> RetryPolicy {
    RetryPolicy {
        max_attempts: attempts,
        initial_backoff: Duration::from_millis(5),
        max_backoff: Duration::from_millis(20),
    }
}

// ---------------------------------------------------------------------------------------------
// Fault-injecting HTTP/1.1 proxy
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Close the client connection without forwarding the request.
    Refuse,
    /// Forward the request, read the complete response, then close the client connection
    /// without answering ("server applied, response lost").
    DropResponse,
}

#[derive(Debug, Clone)]
pub struct Rule {
    /// Matches requests whose path ends with this suffix.
    pub path_suffix: String,
    pub fault: Fault,
    /// Matching requests passed through before the fault applies.
    pub skip: usize,
    /// Number of matching requests faulted after `skip` (`usize::MAX`: all).
    pub times: usize,
}

impl Rule {
    pub fn new(path_suffix: &str, fault: Fault) -> Rule {
        Rule {
            path_suffix: path_suffix.to_owned(),
            fault,
            skip: 0,
            times: usize::MAX,
        }
    }
    pub fn skip(mut self, n: usize) -> Rule {
        self.skip = n;
        self
    }
    pub fn times(mut self, n: usize) -> Rule {
        self.times = n;
        self
    }
}

#[derive(Debug, Clone)]
pub struct Exchange {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    /// The request reached the service.
    pub forwarded: bool,
    pub fault: Option<Fault>,
    /// HTTP status of the service's answer (if forwarded).
    pub status: Option<u16>,
}

#[derive(Default)]
struct ProxyState {
    rules: Vec<Rule>,
    log: Vec<Exchange>,
}

pub struct FaultProxy {
    pub base: String,
    state: Arc<Mutex<ProxyState>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FaultProxy {
    pub async fn start(upstream: &str) -> FaultProxy {
        let upstream = upstream.trim_start_matches("http://").to_owned();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy");
        let addr = listener.local_addr().expect("addr");
        let state = Arc::new(Mutex::new(ProxyState::default()));
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let st = st.clone();
                let up = upstream.clone();
                tokio::spawn(async move {
                    let _ = handle(sock, &up, &st).await;
                });
            }
        });
        FaultProxy {
            base: format!("http://{addr}"),
            state,
            task,
        }
    }

    pub fn add_rule(&self, r: Rule) {
        self.state.lock().expect("lock").rules.push(r);
    }

    pub fn clear_rules(&self) {
        self.state.lock().expect("lock").rules.clear();
    }

    pub fn log(&self) -> Vec<Exchange> {
        self.state.lock().expect("lock").log.clone()
    }

    pub fn clear_log(&self) {
        self.state.lock().expect("lock").log.clear();
    }

    /// Logged exchanges whose path ends with `suffix`.
    pub fn matching(&self, suffix: &str) -> Vec<Exchange> {
        self.log()
            .into_iter()
            .filter(|e| e.path.ends_with(suffix))
            .collect()
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn handle(
    mut sock: tokio::net::TcpStream,
    upstream: &str,
    st: &Arc<Mutex<ProxyState>>,
) -> std::io::Result<()> {
    // Read the request head and body (Content-Length only; the SDK never sends chunked).
    let mut buf = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 8192];
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let full_path = parts.next().unwrap_or_default().to_owned();
    let path_only = full_path.split('?').next().unwrap_or_default().to_owned();
    let mut content_length = 0usize;
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let lower = l.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
        if lower.starts_with("connection:") {
            continue;
        }
        headers.push(l.to_owned());
    }
    while buf.len() < head_end + content_length {
        let mut chunk = [0u8; 65536];
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[head_end..head_end + content_length].to_vec();

    let fault = {
        let mut g = st.lock().expect("lock");
        let mut fault = None;
        for r in g.rules.iter_mut() {
            if path_only.ends_with(&r.path_suffix) {
                if r.skip > 0 {
                    r.skip -= 1;
                } else if r.times > 0 {
                    if r.times != usize::MAX {
                        r.times -= 1;
                    }
                    fault = Some(r.fault);
                }
                break;
            }
        }
        fault
    };
    let mut entry = Exchange {
        method,
        path: path_only,
        body: body.clone(),
        forwarded: false,
        fault,
        status: None,
    };
    if fault == Some(Fault::Refuse) {
        st.lock().expect("lock").log.push(entry);
        drop(sock);
        return Ok(());
    }
    let mut up = tokio::net::TcpStream::connect(upstream).await?;
    let mut req = format!("{request_line}\r\n");
    for h in &headers {
        req.push_str(h);
        req.push_str("\r\n");
    }
    req.push_str("connection: close\r\n\r\n");
    up.write_all(req.as_bytes()).await?;
    up.write_all(&body).await?;
    let mut resp = Vec::new();
    up.read_to_end(&mut resp).await?;
    entry.forwarded = true;
    entry.status = String::from_utf8_lossy(&resp[..resp.len().min(32)])
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok());
    st.lock().expect("lock").log.push(entry);
    if fault == Some(Fault::DropResponse) {
        drop(sock);
        return Ok(());
    }
    sock.write_all(&resp).await?;
    sock.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------------------------

/// Deterministic pseudo-random vectors.
pub fn vectors(n: usize, dim: usize, seed: u64) -> Vec<Vec<f32>> {
    let mut s = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (0..n)
        .map(|_| {
            (0..dim)
                .map(|_| {
                    s = s
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    ((s >> 33) as f64 / (1u64 << 31) as f64 * 2.0 - 1.0) as f32
                })
                .collect()
        })
        .collect()
}

pub fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let dot: f64 = a
        .iter()
        .zip(b)
        .map(|(x, y)| f64::from(*x) * f64::from(*y))
        .sum();
    let na: f64 = a.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
    let nb: f64 = b.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
    dot / (na * nb)
}

/// Brute-force cosine top-k ids.
pub fn brute_top_k(data: &[(String, Vec<f32>)], q: &[f32], k: usize) -> Vec<String> {
    let mut s: Vec<(f64, &String)> = data.iter().map(|(id, v)| (cosine(v, q), id)).collect();
    s.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(b.1)));
    s.into_iter().take(k).map(|(_, id)| id.clone()).collect()
}
