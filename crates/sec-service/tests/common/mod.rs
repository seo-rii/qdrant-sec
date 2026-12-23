//! Shared harness of the sec-service integration tests: an in-process service on
//! 127.0.0.1:0 driven over HTTP with reqwest.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use sec_ckks::CkksBackend;
use sec_crypto::sign::{RecordScope, SigningKey, sign_manifest, sign_record};
use sec_protocol::Digest32;
use sec_protocol::ids::{
    CollectionId, DisplayName, FieldPath, IncarnationId, KeyEpoch, KeyId, LogicalId, RequestId,
    RequestNonce, TenantId,
};
use sec_protocol::manifest::{
    AuthorityRef, CkksPacking, CkksProfileRef, Limits, PublicField, SecurityManifest, Signature,
    SigningKeyRef,
};
use sec_protocol::profile::{
    Distance, PayloadProtection, Permission, Profile, PublicFieldKind, ResultPrivacy,
};
use sec_protocol::request::RequestMeta;
use sec_protocol::wire::{
    CkksCiphertextWire, CollectionView, PublicFields, PublicValue, RecordWrite,
};
use sec_service::clock::Clock;
use sec_service::{AppState, Config, ServiceBuilder};
use sec_state::conformance::pg_env::PgBackend;
use sec_state::{MemStore, StateStore, StoreConfig};
use serde_json::{Value, json};

pub mod suite;

pub const TENANT_A: &str = "tenant-a";
pub const TENANT_B: &str = "tenant-b";
pub const TOK_ADMIN: &str = "tok-admin-a";
pub const TOK_READER: &str = "tok-reader-a";
pub const TOK_B: &str = "tok-admin-b";
pub const MANAGED_KEY: &str = "managed-1";

pub fn tenant(s: &str) -> TenantId {
    TenantId::new(s).expect("tenant")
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
pub fn kw(s: &str) -> PublicValue {
    PublicValue::Keyword(s.to_owned())
}

// Environment gating, secret files and TOML quoting are shared with the sec-client and
// sec-migrate harnesses (crates/sec-testkit).
#[allow(unused_imports)]
pub use sec_testkit::env::{QdrantEnv, openfhe_worker, optional, qdrant_env};
#[allow(unused_imports)]
pub use sec_testkit::fs::{toml_str, write_secret};

pub fn sha256_hex(s: &str) -> String {
    sec_service::auth::token_hash_hex(s)
}

/// Persistent material shared by restarts of one test service.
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
        Material {
            dir,
            authority_seed: seed,
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Managed key file of `epoch` (created on first use).
    pub fn managed_key(&self, epoch: u64) -> PathBuf {
        let p = self.path(&format!("managed-{epoch}.key"));
        if !p.exists() {
            let mut k = [0u8; 32];
            sec_crypto::random_bytes(&mut k).expect("rand");
            write_secret(&p, hex::encode(k).as_bytes());
        }
        p
    }

    pub fn authority_key(&self) -> SigningKey {
        SigningKey::from_seed(&self.authority_seed).expect("seed")
    }
}

#[derive(Clone)]
pub enum StoreChoice {
    Mem(MemStore),
    Pg,
    /// The in-memory store that the service itself builds from its configuration.
    Configured,
}

pub struct Options {
    pub store: StoreChoice,
    pub qdrant: Option<QdrantEnv>,
    pub ckks_backends: Vec<Arc<dyn CkksBackend>>,
    /// Tenants allowed to use every backend of `ckks_backends` (`None` = shared).
    pub ckks_tenants: Option<Vec<&'static str>>,
    pub allow_fake: bool,
    /// `(worker path, sha256 hex, key dir)` configured as a real CKKS context.
    pub openfhe: Option<(PathBuf, String, PathBuf)>,
    pub managed_epochs: Vec<u64>,
    pub clock: Clock,
    pub max_request_bytes: usize,
    pub floor: bool,
    pub projector_poll_ms: u64,
    /// Spawn the background projector and sweeper (`false`: tests drive
    /// `sec_service::projector::run_once` themselves).
    pub background_tasks: bool,
    /// `[compat] passthrough` (off by default in the service configuration).
    pub compat_passthrough: bool,
    /// Extra lines inside `[limits]` and `[audit]` (TOML).
    pub limits_extra: String,
    pub audit_extra: String,
    /// Extra lines inside `[ckks]` (TOML).
    pub ckks_extra: String,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            store: StoreChoice::Mem(MemStore::new(StoreConfig::default())),
            qdrant: None,
            ckks_backends: Vec::new(),
            ckks_tenants: None,
            allow_fake: true,
            openfhe: None,
            managed_epochs: vec![1],
            clock: Clock::new(),
            max_request_bytes: 8 << 20,
            floor: true,
            projector_poll_ms: 100,
            background_tasks: true,
            compat_passthrough: true,
            limits_extra: String::new(),
            audit_extra: String::new(),
            ckks_extra: String::new(),
        }
    }
}

pub struct Harness {
    pub state: Arc<AppState>,
    pub base: String,
    pub http: reqwest::Client,
    pub material: Arc<Material>,
    pub pg: Option<Arc<PgBackend>>,
    server: tokio::task::JoinHandle<()>,
}

pub fn config_text(m: &Material, o: &Options) -> String {
    let all = Permission::ALL
        .iter()
        .map(|p| format!("{:?}", p.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut t = format!(
        r#"dev_mode = true
{floor}

[listen]
rest = "127.0.0.1:0"

[database]
backend = "mem"

[authority]
key_id = "authority-1"
signing_key_file = {auth}

[audit]
path = {audit}
{audit_extra}

[limits]
max_request_bytes = {max}
small_request_bytes = 65536
global_concurrency = 64
{limits_extra}

[projector]
poll_interval_ms = {poll}

[[auth.tokens]]
token_sha256 = "{a}"
tenant_id = "{ta}"
subject = "admin-a"
permissions = [{all}]

[[auth.tokens]]
token_sha256 = "{r}"
tenant_id = "{ta}"
subject = "reader-a"
permissions = ["search", "read_ciphertext"]

[[auth.tokens]]
token_sha256 = "{b}"
tenant_id = "{tb}"
subject = "admin-b"
permissions = [{all}]
"#,
        floor = if o.floor {
            format!("nonce_floor_path = {}", toml_str(&m.path("nonce.floor")))
        } else {
            String::new()
        },
        auth = toml_str(&m.path("authority.key")),
        audit = toml_str(&m.path("audit.log")),
        audit_extra = o.audit_extra,
        limits_extra = o.limits_extra,
        max = o.max_request_bytes,
        poll = o.projector_poll_ms,
        a = sha256_hex(TOK_ADMIN),
        r = sha256_hex(TOK_READER),
        b = sha256_hex(TOK_B),
        ta = TENANT_A,
        tb = TENANT_B,
    );
    for e in &o.managed_epochs {
        t.push_str(&format!(
            "\n[[managed_keys]]\nkey_id = \"{MANAGED_KEY}\"\nkey_epoch = {e}\nfile = {}\n",
            toml_str(&m.managed_key(*e))
        ));
    }
    if let Some(q) = &o.qdrant {
        t.push_str(&format!("\n[qdrant]\nurl = {:?}\n", q.url));
        if let Some(k) = &q.api_key {
            let p = m.path("qdrant.key");
            write_secret(&p, k.as_bytes());
            t.push_str(&format!("api_key_file = {}\n", toml_str(&p)));
        }
    }
    if o.compat_passthrough {
        t.push_str("\n[compat]\npassthrough = true\n");
    }
    t.push_str(&format!(
        "\n[ckks]\nallow_fake = {}\nworkers = 2\n{}\n",
        o.allow_fake, o.ckks_extra
    ));
    if let Some((worker, sha, keydir)) = &o.openfhe {
        t.push_str(&format!(
            "worker_path = {}\nworker_sha256 = \"{sha}\"\n\n[[ckks.contexts]]\nkey_dir = {}\n",
            toml_str(worker),
            toml_str(keydir)
        ));
    }
    t
}

impl Harness {
    pub async fn start(o: Options) -> Option<Harness> {
        Self::start_with(Arc::new(Material::new()), None, o).await
    }

    /// Start (or restart) over existing material and, for PostgreSQL, an existing database.
    pub async fn start_with(
        material: Arc<Material>,
        pg: Option<Arc<PgBackend>>,
        o: Options,
    ) -> Option<Harness> {
        let text = config_text(&material, &o);
        let config = Config::from_toml_str(&text).expect("test config");
        let mut b = ServiceBuilder::new(config).with_clock(o.clock.clone());
        if !o.background_tasks {
            b = b.without_projector();
        }
        let mut pg_out = None;
        match &o.store {
            StoreChoice::Configured => {}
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
            b = match &o.ckks_tenants {
                Some(t) => b.with_ckks_backend_for_tenants(
                    be.clone(),
                    t.iter().map(|x| tenant(x)).collect(),
                ),
                None => b.with_ckks_backend(be.clone()),
            };
        }
        let state = b.build().await.expect("build service");
        let (addr, server) =
            sec_service::rest::spawn(state.clone(), "127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("bind");
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("http client");
        Some(Harness {
            state,
            base: format!("http://{addr}"),
            http,
            material,
            pg: pg_out,
            server,
        })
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

    pub async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> (u16, Value) {
        let mut req = self.http.request(method, format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.header("content-type", "application/json").body(b);
        }
        let resp = req.send().await.expect("http request");
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.expect("body");
        let v = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, v)
    }

    /// Raw HTTP/1.1 request over TCP. With `declared_len` the request announces that
    /// Content-Length but sends no body bytes at all, so a 413 proves the limit is enforced before
    /// the body is read. Without it, `chunked` is sent with chunked transfer encoding (no length).
    pub async fn raw(
        &self,
        path: &str,
        token: &str,
        declared_len: Option<usize>,
        chunked: &[u8],
    ) -> (u16, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = self.base.trim_start_matches("http://");
        let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {token}\r\ncontent-type: application/json\r\nconnection: close\r\n"
        );
        match declared_len {
            Some(n) => req.push_str(&format!("content-length: {n}\r\n\r\n")),
            None => req.push_str("transfer-encoding: chunked\r\n\r\n"),
        }
        tcp.write_all(req.as_bytes()).await.expect("write head");
        if declared_len.is_none() {
            for c in chunked.chunks(8192) {
                let mut frame = format!("{:x}\r\n", c.len()).into_bytes();
                frame.extend_from_slice(c);
                frame.extend_from_slice(b"\r\n");
                // The server may answer and close before the whole body is sent.
                if tcp.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = tcp.write_all(b"0\r\n\r\n").await;
        }
        let mut buf = Vec::new();
        let _ = tcp.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("status line");
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        // The JSON error body is small; it may be sent chunked.
        let json = body
            .find('{')
            .and_then(|i| body.rfind('}').map(|j| &body[i..=j]))
            .unwrap_or("null");
        (status, serde_json::from_str(json).unwrap_or(Value::Null))
    }

    pub async fn post<T: serde::Serialize>(
        &self,
        path: &str,
        token: &str,
        body: &T,
    ) -> (u16, Value) {
        self.call(
            reqwest::Method::POST,
            path,
            Some(token),
            Some(serde_json::to_vec(body).expect("encode")),
        )
        .await
    }

    pub async fn get(&self, path: &str, token: &str) -> (u16, Value) {
        self.call(reqwest::Method::GET, path, Some(token), None)
            .await
    }

    pub async fn delete(&self, path: &str, token: &str) -> (u16, Value) {
        self.call(reqwest::Method::DELETE, path, Some(token), None)
            .await
    }

    /// POST that must succeed; returns the body.
    pub async fn ok<T: serde::Serialize>(&self, path: &str, token: &str, body: &T) -> Value {
        let (s, v) = self.post(path, token, body).await;
        assert_eq!(s, 200, "POST {path} failed: {v}");
        v
    }

    pub async fn create(
        &self,
        token: &str,
        manifest: &SecurityManifest,
        owner_sig: Option<Signature>,
    ) -> CollectionView {
        let body = json!({
            "request_id": format!("create-{}", uuid::Uuid::new_v4().simple()),
            "manifest": manifest,
            "owner_signature": owner_sig,
        });
        let v = self.ok("/sec/v1/collections", token, &body).await;
        serde_json::from_value(v).expect("collection view")
    }

    pub fn authority_ref(&self) -> SigningKeyRef {
        self.state.authority.key_ref().clone()
    }
}

/// Error code of an error response.
pub fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("<none>")
}

pub fn base_manifest(tenant_id: &str, profile: Profile, dimension: u32) -> SecurityManifest {
    SecurityManifest {
        schema_version: sec_protocol::SCHEMA_VERSION,
        tenant_id: tenant(tenant_id),
        collection_id: CollectionId::new_random(),
        incarnation_id: IncarnationId::new_random(),
        display_name: DisplayName::new("test").expect("name"),
        profile,
        dimension,
        distance: Distance::Cosine,
        context_digest: None,
        key_id: KeyId::new(MANAGED_KEY).expect("key id"),
        key_epoch: KeyEpoch(1),
        owner_signing_keys: Vec::new(),
        authority: AuthorityRef::Owner,
        limits: Limits {
            max_batch_records: 16,
            ..Limits::default()
        },
        result_privacy: ResultPrivacy::IdsVisible,
        payload_protection: PayloadProtection::None,
        public_fields: vec![
            PublicField {
                path: path("lang"),
                kind: PublicFieldKind::Keyword,
            },
            PublicField {
                path: path("year"),
                kind: PublicFieldKind::Integer,
            },
        ],
        ckks: None,
        private_index: None,
    }
}

pub fn managed_manifest(h: &Harness, tenant_id: &str, dimension: u32) -> SecurityManifest {
    let mut m = base_manifest(tenant_id, Profile::ManagedPayload, dimension);
    m.authority = AuthorityRef::Service {
        key: h.authority_ref(),
    };
    m.payload_protection = PayloadProtection::ManagedAead;
    m
}

pub struct Owner {
    pub key: SigningKey,
    pub key_id: KeyId,
}

impl Owner {
    pub fn new() -> Owner {
        Owner {
            key: SigningKey::generate().expect("owner key"),
            key_id: KeyId::new(format!("owner-{}", uuid::Uuid::new_v4().simple())).expect("kid"),
        }
    }
    pub fn key_ref(&self) -> SigningKeyRef {
        self.key.key_ref(self.key_id.clone())
    }
    pub fn sign_manifest(&self, m: &SecurityManifest) -> Signature {
        sign_manifest(&self.key, &self.key_id, m)
    }
    pub fn sign_record(&self, m: &SecurityManifest, r: &RecordWrite) -> Signature {
        sign_record(
            &self.key,
            &self.key_id,
            RecordScope {
                tenant: &m.tenant_id,
                collection: &m.collection_id,
                incarnation: &m.incarnation_id,
            },
            r,
        )
    }
}

pub fn ckks_ref(profile_name: &str, digest: Digest32, plaintext: bool) -> CkksProfileRef {
    CkksProfileRef {
        profile_name: profile_name.to_owned(),
        context_digest: digest,
        packing: CkksPacking::OneVectorPerCiphertext,
        result_mask: true,
        trusted_plaintext_ingest: plaintext,
    }
}

pub fn trusted_manifest(
    h: &Harness,
    tenant_id: &str,
    dimension: u32,
    profile_name: &str,
    digest: Digest32,
    owner: &Owner,
) -> SecurityManifest {
    let mut m = base_manifest(tenant_id, Profile::TrustedCkks, dimension);
    m.authority = AuthorityRef::Service {
        key: h.authority_ref(),
    };
    m.owner_signing_keys = vec![owner.key_ref()];
    m.context_digest = Some(digest);
    m.ckks = Some(ckks_ref(profile_name, digest, true));
    m
}

pub fn client_manifest(
    tenant_id: &str,
    dimension: u32,
    profile_name: &str,
    digest: Digest32,
    owner: &Owner,
) -> SecurityManifest {
    let mut m = base_manifest(tenant_id, Profile::ClientCkksStorage, dimension);
    m.owner_signing_keys = vec![owner.key_ref()];
    m.payload_protection = PayloadProtection::ClientAead;
    m.context_digest = Some(digest);
    m.ckks = Some(ckks_ref(profile_name, digest, false));
    m
}

pub fn meta(
    h: &Harness,
    view: &CollectionView,
    request_id: &str,
    expected_revision: Option<u64>,
) -> RequestMeta {
    let mut nonce = [0u8; 16];
    sec_crypto::random_bytes(&mut nonce).expect("rand");
    RequestMeta {
        tenant_id: view.manifest.manifest.tenant_id.clone(),
        collection_id: view.manifest.manifest.collection_id,
        request_id: rid(request_id),
        request_nonce: RequestNonce(nonce),
        expected_revision,
        policy_digest: view.policy_digest,
        expires_at_unix_ms: h.state.clock.now_ms() + 120_000,
    }
}

pub fn public(lang: &str, year: i64) -> PublicFields {
    let mut p = BTreeMap::new();
    p.insert(path("lang"), kw(lang));
    p.insert(path("year"), PublicValue::Integer(year));
    p
}

pub fn managed_record(
    id: &str,
    vector: Vec<f32>,
    secret: &str,
    lang: &str,
    year: i64,
) -> RecordWrite {
    let mut protected = BTreeMap::new();
    protected.insert(path("body"), secret.to_owned());
    RecordWrite {
        logical_id: lid(id),
        vector: Some(vector),
        protected: Some(protected),
        public: public(lang, year),
        ckks: None,
        client_payload: None,
        signature: None,
        owner_version: None,
    }
}

pub fn plain_ckks_record(id: &str, vector: Vec<f32>, lang: &str, year: i64) -> RecordWrite {
    RecordWrite {
        logical_id: lid(id),
        vector: Some(vector),
        protected: None,
        public: public(lang, year),
        ckks: None,
        client_payload: None,
        signature: None,
        owner_version: None,
    }
}

/// A client-owned CKKS context (client_ckks_storage): a known profile and a digest the
/// service has no worker (and no secret key) for.
pub fn client_context() -> (&'static str, Digest32) {
    ("ckks-v2-n8192-d2-s50", Digest32([0xC7; 32]))
}

/// Increasing owner record versions for client_ckks_storage records.
pub fn next_owner_version() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// An owner-signed client CKKS record: client_ckks_storage records carry the next owner
/// record version, trusted_ckks client ciphertexts none.
pub fn signed_ckks_record(
    m: &SecurityManifest,
    owner: &Owner,
    id: &str,
    ciphertext: Vec<u8>,
    lang: &str,
    year: i64,
) -> RecordWrite {
    let version = (m.profile == Profile::ClientCkksStorage).then(next_owner_version);
    signed_ckks_record_at(m, owner, id, ciphertext, lang, year, version)
}

/// [`signed_ckks_record`] with an explicit owner record version.
pub fn signed_ckks_record_at(
    m: &SecurityManifest,
    owner: &Owner,
    id: &str,
    ciphertext: Vec<u8>,
    lang: &str,
    year: i64,
    owner_version: Option<u64>,
) -> RecordWrite {
    let mut r = RecordWrite {
        logical_id: lid(id),
        vector: None,
        protected: None,
        public: public(lang, year),
        ckks: Some(CkksCiphertextWire {
            context_digest: m.context_digest.expect("context digest"),
            ciphertext,
        }),
        client_payload: None,
        signature: None,
        owner_version,
    };
    r.signature = Some(owner.sign_record(m, &r));
    r
}

pub fn coll_path(view: &CollectionView, suffix: &str) -> String {
    format!(
        "/sec/v1/collections/{}{}",
        view.manifest.manifest.collection_id, suffix
    )
}

/// Normalize for cosine.
pub fn normalize(v: &[f32]) -> Vec<f64> {
    let n: f64 = v
        .iter()
        .map(|x| f64::from(*x) * f64::from(*x))
        .sum::<f64>()
        .sqrt();
    v.iter().map(|x| f64::from(*x) / n).collect()
}
