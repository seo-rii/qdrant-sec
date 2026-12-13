//! Service configuration (TOML).
//!
//! Secrets are only ever referenced by file path (authority signing key, managed data keys,
//! Qdrant API key, database password); inline secret values are refused. Every secret file must
//! be a regular file readable by its owner only (mode 0600 or 0400). Bearer tokens appear only
//! as SHA-256 hashes.
//!
//! ```toml
//! dev_mode = false
//! nonce_floor_path = "/var/lib/qdrant-sec/nonce-floor.jsonl"
//!
//! [listen]
//! rest = "127.0.0.1:8080"
//! grpc = "127.0.0.1:8081"
//!
//! [database]
//! backend = "postgres"               # "mem" only with dev_mode = true
//! url = "postgres://qdrant_sec@127.0.0.1:5432/qdrant_sec"   # no inline password
//! password_file = "/etc/qdrant-sec/db-password"
//! pool_size = 16
//!
//! [qdrant]
//! url = "http://127.0.0.1:6333"
//! api_key_file = "/etc/qdrant-sec/qdrant-api-key"
//!
//! [authority]
//! key_id = "svc-authority-1"
//! signing_key_file = "/etc/qdrant-sec/authority.key"   # `qdrant-sec admin gen-authority-key`
//!
//! [[managed_keys]]
//! key_id = "svc/data"
//! key_epoch = 1
//! file = "/etc/qdrant-sec/data-1.key"
//!
//! [ckks]
//! worker_path = "/opt/qdrant-sec/openfhe-ckks-worker"
//! worker_sha256 = "1138eadf..."
//! workers = 2
//! queue_capacity = 64
//! [[ckks.contexts]]
//! key_dir = "/var/lib/qdrant-sec/ckks/n8192"
//! tenants = ["tenant-a"]   # dedicate the context (one worker key) to these tenants
//!
//! [[auth.tokens]]
//! token_sha256 = "<hex sha256 of the bearer token>"
//! tenant_id = "tenant-a"
//! subject = "app-a"
//! permissions = ["create", "write_data", "search", "read_ciphertext"]
//!
//! [limits]
//! max_request_bytes = 67108864
//! small_request_bytes = 65536
//! global_concurrency = 256
//!
//! [audit]
//! path = "/var/log/qdrant-sec/audit.jsonl"
//!
//! [sessions]
//! sweep_interval_ms = 5000
//!
//! [compat]
//! enabled = true
//! passthrough = false                # default; true forwards plain, tenant-namespaced collections
//! ```

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use sec_protocol::ids::{KeyId, TenantId};
use sec_protocol::manifest::SigningKeyRef;
use sec_protocol::profile::Permission;
use serde::Deserialize;
use zeroize::Zeroizing;

/// Startup/configuration error. Messages name settings and paths, never secret contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

pub type ConfigResult<T> = Result<T, ConfigError>;

pub(crate) fn cfg_err(msg: impl Into<String>) -> ConfigError {
    ConfigError(msg.into())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Development mode: allows the in-memory store and an absent nonce floor file.
    #[serde(default)]
    pub dev_mode: bool,
    pub listen: ListenConfig,
    pub database: DatabaseConfig,
    #[serde(default)]
    pub qdrant: Option<QdrantSection>,
    pub authority: AuthorityConfig,
    #[serde(default)]
    pub managed_keys: Vec<ManagedKeyConfig>,
    /// Append-only nonce floor file outside the database (design §14).
    #[serde(default)]
    pub nonce_floor_path: Option<PathBuf>,
    #[serde(default)]
    pub ckks: Option<CkksConfig>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub policy: PolicySection,
    #[serde(default)]
    pub projector: ProjectorConfig,
    #[serde(default)]
    pub sessions: SessionsConfig,
    #[serde(default)]
    pub compat: CompatConfig,
}

/// Private session housekeeping (spec §15).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionsConfig {
    /// Background sweeper that expires private sessions past their lease (sessions with
    /// revealed reads leave their collection `recovery_required`). Every session operation
    /// also expires due sessions lazily, so the sweeper only bounds how long a dead lease
    /// stays visible.
    #[serde(default = "yes")]
    pub sweeper_enabled: bool,
    #[serde(default = "default_sweep")]
    pub sweep_interval_ms: u64,
    /// Background GC (spec §20): superseded record and bucket versions of every collection,
    /// keeping what live leases, open or unresolved sessions and unacknowledged checkpoints
    /// still need, and the history past its retention (`history_retention_ms`).
    #[serde(default = "yes")]
    pub gc_enabled: bool,
    #[serde(default = "default_gc_interval")]
    pub gc_interval_ms: u64,
    /// Retention of finished history (RECOVERY.md §11.2): operations and their receipts,
    /// finished private sessions with their read windows, finished exports and dropped
    /// projection generations are deleted this long after creation / session expiry.
    /// Committed private receipts (acknowledged or not), prepared operations and sessions a
    /// recovery may still name are kept regardless; consumed owner replay keys are kept this
    /// long past their acceptance window. Must be at least the request lifetime plus twice the clock skew plus the
    /// session lifetime (`policy.max_request_ttl_ms`, `policy.max_clock_skew_ms`,
    /// `policy.max_session_ttl_ms`): an exact retry of a request that could still execute
    /// must find its receipt.
    #[serde(default = "default_history_retention")]
    pub history_retention_ms: u64,
    /// Completed projection outbox rows are deleted this long after completion.
    #[serde(default = "default_outbox_retention")]
    pub outbox_retention_ms: u64,
}

fn default_history_retention() -> u64 {
    7 * 24 * 3_600_000
}

fn default_outbox_retention() -> u64 {
    3_600_000
}

fn default_sweep() -> u64 {
    5_000
}

fn default_gc_interval() -> u64 {
    10 * 60_000
}

impl Default for SessionsConfig {
    fn default() -> Self {
        SessionsConfig {
            sweeper_enabled: true,
            sweep_interval_ms: default_sweep(),
            gc_enabled: true,
            gc_interval_ms: default_gc_interval(),
            history_retention_ms: default_history_retention(),
            outbox_retention_ms: default_outbox_retention(),
        }
    }
}

/// Qdrant compatibility routes under `/compat/qdrant` (spec §11, §16).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Forward allowlisted routes on plain (non-secure) Qdrant collections to Qdrant with the
    /// adapter's credentials. Needs `[qdrant]`. Off by default: plain collections are
    /// namespaced per tenant (`t<tag>_<name>` in Qdrant, see [`crate::compat`]), but they are
    /// not protected by the service in any other way.
    #[serde(default)]
    pub passthrough: bool,
}

impl Default for CompatConfig {
    fn default() -> Self {
        CompatConfig {
            enabled: true,
            passthrough: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    pub rest: SocketAddr,
    #[serde(default)]
    pub grpc: Option<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseBackend {
    Postgres,
    /// In-process store; development and tests only (`dev_mode = true`).
    Mem,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    pub backend: DatabaseBackend,
    /// PostgreSQL URL without a password.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    #[serde(default = "default_pool")]
    pub pool_size: usize,
}

fn default_pool() -> usize {
    16
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QdrantSection {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub url: String,
    #[serde(default)]
    pub api_key_file: Option<PathBuf>,
    #[serde(default = "default_qdrant_timeout")]
    pub request_timeout_ms: u64,
}

fn yes() -> bool {
    true
}

fn default_qdrant_timeout() -> u64 {
    30_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityConfig {
    pub key_id: KeyId,
    pub signing_key_file: PathBuf,
    /// Earlier authority public keys still accepted on stored manifests.
    #[serde(default)]
    pub retired: Vec<SigningKeyRef>,
    /// Other deployments' authorities whose signed exports may be imported.
    #[serde(default)]
    pub trusted_export_authorities: Vec<SigningKeyRef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedKeyConfig {
    pub key_id: KeyId,
    pub key_epoch: u64,
    pub file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CkksConfig {
    /// Absolute path of the OpenFHE worker executable.
    #[serde(default)]
    pub worker_path: Option<PathBuf>,
    /// Pinned SHA-256 (hex) of the worker executable.
    #[serde(default)]
    pub worker_sha256: Option<String>,
    #[serde(default = "default_workers")]
    pub workers: usize,
    /// Requests that may wait for a worker before `BUDGET_EXCEEDED`.
    #[serde(default = "default_queue")]
    pub queue_capacity: usize,
    #[serde(default = "default_ckks_timeout")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_ckks_timeout")]
    pub startup_timeout_ms: u64,
    #[serde(default)]
    pub max_frame_bytes: Option<u32>,
    #[serde(default)]
    pub address_space_bytes: Option<u64>,
    #[serde(default)]
    pub cpu_seconds: Option<u64>,
    #[serde(default)]
    pub open_files: Option<u64>,
    /// Accept the plaintext fake backend. Tests only; refused unless `dev_mode = true`.
    #[serde(default)]
    pub allow_fake: bool,
    /// TTL of the read lease that pins a full scan; renewed per page.
    #[serde(default = "default_scan_lease")]
    pub scan_lease_ttl_ms: u64,
    #[serde(default)]
    pub contexts: Vec<CkksContextConfig>,
}

fn default_workers() -> usize {
    2
}
fn default_queue() -> usize {
    64
}
fn default_ckks_timeout() -> u64 {
    120_000
}
fn default_scan_lease() -> u64 {
    60_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CkksContextConfig {
    /// Worker key directory (`openfhe-ckks-worker keygen --key-dir`).
    pub key_dir: PathBuf,
    /// Tenants allowed to use this context (create, ingest, search, public key). Absent =
    /// shared by every tenant. Tenants sharing a context share its worker key: a principal of
    /// any of them with create, write_data and search can recover the vector of any ciphertext
    /// made under it (SECURITY_MODEL §2.6). Give each tenant its own context.
    #[serde(default)]
    pub tenants: Option<Vec<String>>,
}

impl CkksContextConfig {
    /// The parsed tenant allowlist (`None` = shared). An empty list is refused: it would make
    /// the context unusable.
    pub fn tenant_scope(&self) -> ConfigResult<Option<BTreeSet<TenantId>>> {
        let Some(list) = &self.tenants else {
            return Ok(None);
        };
        if list.is_empty() {
            return Err(cfg_err("ckks.contexts.tenants must not be empty"));
        }
        list.iter()
            .map(|t| {
                TenantId::new(t.clone())
                    .map_err(|_| cfg_err(format!("ckks.contexts.tenants: invalid tenant id {t:?}")))
            })
            .collect::<ConfigResult<BTreeSet<_>>>()
            .map(Some)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub tokens: Vec<TokenConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    /// Hex SHA-256 of the bearer token.
    pub token_sha256: String,
    pub tenant_id: TenantId,
    /// Audit-safe label of the caller.
    pub subject: String,
    pub permissions: Vec<Permission>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Largest accepted request body (checked before any decoding).
    #[serde(default = "default_max_request")]
    pub max_request_bytes: usize,
    /// Body limit of routes that carry no bulk data (manifest reads, acks, operations).
    #[serde(default = "default_small_request")]
    pub small_request_bytes: usize,
    /// Requests served concurrently; beyond this `UNAVAILABLE`.
    #[serde(default = "default_concurrency")]
    pub global_concurrency: usize,
    /// Managed nonces reserved from the database per reservation.
    #[serde(default = "default_nonce_lease")]
    pub nonce_lease_size: u64,
    /// TTL of an export's pin.
    #[serde(default = "default_export_ttl")]
    pub export_ttl_ms: u64,
    /// Single-use keys (request nonces, signed CKKS queries) held in memory; beyond this new
    /// keys are refused with `UNAVAILABLE` until older ones expire.
    #[serde(default = "default_max_replay_entries")]
    pub max_replay_entries: usize,
}

pub(crate) fn default_max_replay_entries() -> usize {
    1 << 20
}

fn default_max_request() -> usize {
    64 << 20
}
fn default_small_request() -> usize {
    64 << 10
}
fn default_concurrency() -> usize {
    256
}
fn default_nonce_lease() -> u64 {
    4096
}
fn default_export_ttl() -> u64 {
    10 * 60_000
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            max_request_bytes: default_max_request(),
            small_request_bytes: default_small_request(),
            global_concurrency: default_concurrency(),
            nonce_lease_size: default_nonce_lease(),
            export_ttl_ms: default_export_ttl(),
            max_replay_entries: default_max_replay_entries(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Append-only JSON-lines audit log. Without it audit events go to the log only.
    #[serde(default)]
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    #[serde(default = "default_skew")]
    pub max_clock_skew_ms: u64,
    #[serde(default = "default_request_ttl")]
    pub max_request_ttl_ms: u64,
    #[serde(default = "default_min_session")]
    pub min_session_ttl_ms: u64,
    #[serde(default = "default_max_session")]
    pub max_session_ttl_ms: u64,
}

fn default_skew() -> u64 {
    30_000
}
fn default_request_ttl() -> u64 {
    15 * 60_000
}
fn default_min_session() -> u64 {
    1_000
}
fn default_max_session() -> u64 {
    10 * 60_000
}

impl Default for PolicySection {
    fn default() -> Self {
        PolicySection {
            max_clock_skew_ms: default_skew(),
            max_request_ttl_ms: default_request_ttl(),
            min_session_ttl_ms: default_min_session(),
            max_session_ttl_ms: default_max_session(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectorConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_poll")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_claim_ttl")]
    pub claim_ttl_ms: u64,
    #[serde(default = "default_claim_batch")]
    pub claim_batch: u32,
}

fn default_poll() -> u64 {
    500
}
fn default_claim_ttl() -> u64 {
    120_000
}
fn default_claim_batch() -> u32 {
    32
}

impl Default for ProjectorConfig {
    fn default() -> Self {
        ProjectorConfig {
            enabled: true,
            poll_interval_ms: default_poll(),
            claim_ttl_ms: default_claim_ttl(),
            claim_batch: default_claim_batch(),
        }
    }
}

impl Config {
    pub fn from_toml_str(text: &str) -> ConfigResult<Config> {
        // The TOML error text may quote the offending line; it is shown only to the operator.
        let cfg: Config =
            toml::from_str(text).map_err(|e| cfg_err(format!("invalid configuration: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> ConfigResult<Config> {
        let text = fs_err::read_to_string(path)
            .map_err(|_| cfg_err(format!("cannot read configuration {}", path.display())))?;
        Self::from_toml_str(&text)
    }

    /// Static checks that need no file access.
    pub fn validate(&self) -> ConfigResult<()> {
        match self.database.backend {
            DatabaseBackend::Mem => {
                if !self.dev_mode {
                    return Err(cfg_err(
                        "database.backend = \"mem\" is only allowed with dev_mode = true",
                    ));
                }
            }
            DatabaseBackend::Postgres => {
                let Some(url) = &self.database.url else {
                    return Err(cfg_err("database.url is required for postgres"));
                };
                let parsed: deadpool_postgres::tokio_postgres::Config = url
                    .parse()
                    .map_err(|_| cfg_err("database.url is not a valid PostgreSQL URL"))?;
                if parsed.get_password().is_some() {
                    return Err(cfg_err(
                        "database.url must not contain a password; use database.password_file",
                    ));
                }
            }
        }
        if self.database.pool_size == 0 || self.database.pool_size > 1024 {
            return Err(cfg_err("database.pool_size must be in 1..=1024"));
        }
        if let Some(q) = &self.qdrant
            && q.url.contains('@')
        {
            return Err(cfg_err(
                "qdrant.url must not contain credentials; use qdrant.api_key_file",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for k in &self.managed_keys {
            if k.key_epoch == 0 {
                return Err(cfg_err("managed key epochs start at 1"));
            }
            if !seen.insert((k.key_id.clone(), k.key_epoch)) {
                return Err(cfg_err("duplicate managed key entry"));
            }
        }
        if !self.managed_keys.is_empty() && self.nonce_floor_path.is_none() && !self.dev_mode {
            return Err(cfg_err(
                "nonce_floor_path is required when managed keys are configured",
            ));
        }
        if let Some(c) = &self.ckks {
            if c.allow_fake && !self.dev_mode {
                return Err(cfg_err("ckks.allow_fake requires dev_mode = true"));
            }
            if !c.contexts.is_empty() {
                if c.worker_path.is_none() || c.worker_sha256.is_none() {
                    return Err(cfg_err(
                        "ckks.worker_path and ckks.worker_sha256 are required with contexts",
                    ));
                }
                if let Some(h) = &c.worker_sha256
                    && parse_hex32(h).is_none()
                {
                    return Err(cfg_err("ckks.worker_sha256 must be 64 hex characters"));
                }
            }
            if c.scan_lease_ttl_ms == 0 {
                return Err(cfg_err("ckks.scan_lease_ttl_ms must be positive"));
            }
            for ctx in &c.contexts {
                ctx.tenant_scope()?;
            }
        }
        if self.sessions.sweep_interval_ms == 0 {
            return Err(cfg_err("sessions.sweep_interval_ms must be positive"));
        }
        let p = &self.policy;
        // Private clients sign open and abandon authorizations that expire this far ahead; a
        // shorter request lifetime refuses every one of them.
        if p.max_request_ttl_ms < sec_protocol::wire::OWNER_AUTHORIZATION_TTL_MS {
            return Err(cfg_err(format!(
                "policy.max_request_ttl_ms must be at least {} (the owner authorization \
                 lifetime of private clients)",
                sec_protocol::wire::OWNER_AUTHORIZATION_TTL_MS
            )));
        }
        let min_retention = p
            .max_request_ttl_ms
            .saturating_add(p.max_clock_skew_ms.saturating_mul(2))
            .saturating_add(p.max_session_ttl_ms);
        if self.sessions.history_retention_ms < min_retention {
            return Err(cfg_err(
                "sessions.history_retention_ms must be at least policy.max_request_ttl_ms + 2 * \
                 policy.max_clock_skew_ms + policy.max_session_ttl_ms",
            ));
        }
        for t in &self.auth.tokens {
            if parse_hex32(&t.token_sha256).is_none() {
                return Err(cfg_err("auth token hashes must be 64 hex characters"));
            }
            if t.subject.is_empty()
                || t.subject.len() > 128
                || !t
                    .subject
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:@/-".contains(&b))
            {
                return Err(cfg_err(
                    "auth token subjects must be short audit-safe labels",
                ));
            }
        }
        let l = &self.limits;
        if l.max_request_bytes < 1024
            || l.small_request_bytes < 1024
            || l.small_request_bytes > l.max_request_bytes
        {
            return Err(cfg_err("invalid request byte limits"));
        }
        if l.global_concurrency == 0 || l.nonce_lease_size == 0 || l.export_ttl_ms == 0 {
            return Err(cfg_err("limits must be positive"));
        }
        if self.projector.poll_interval_ms == 0
            || self.projector.claim_ttl_ms == 0
            || self.projector.claim_batch == 0
        {
            return Err(cfg_err("projector settings must be positive"));
        }
        Ok(())
    }

    /// The database URL with the password from `password_file` applied.
    pub fn database_config(&self) -> ConfigResult<deadpool_postgres::tokio_postgres::Config> {
        let url = self
            .database
            .url
            .as_deref()
            .ok_or_else(|| cfg_err("database.url is required for postgres"))?;
        let mut pg: deadpool_postgres::tokio_postgres::Config = url
            .parse()
            .map_err(|_| cfg_err("database.url is not a valid PostgreSQL URL"))?;
        if let Some(p) = &self.database.password_file {
            let secret = read_secret_file(p)?;
            let text = std::str::from_utf8(&secret)
                .map_err(|_| cfg_err("database password file is not UTF-8"))?;
            pg.password(text.trim_end_matches(['\n', '\r']));
        }
        Ok(pg)
    }
}

pub(crate) fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let t = text.trim();
    if t.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(t, &mut out).ok()?;
    Some(out)
}

/// Read a secret file after checking it is a regular file with owner-only permissions
/// (0600 or 0400). The content is returned zeroizing; it is never logged.
pub fn read_secret_file(path: &Path) -> ConfigResult<Zeroizing<Vec<u8>>> {
    check_secret_permissions(path)?;
    let bytes = fs_err::read(path)
        .map_err(|_| cfg_err(format!("cannot read secret file {}", path.display())))?;
    Ok(Zeroizing::new(bytes))
}

#[cfg(unix)]
fn check_secret_permissions(path: &Path) -> ConfigResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| cfg_err(format!("cannot stat secret file {}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(cfg_err(format!(
            "secret file {} is not a regular file",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 && mode != 0o400 {
        return Err(cfg_err(format!(
            "secret file {} must have mode 0600 or 0400 (found {mode:o})",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_secret_permissions(_path: &Path) -> ConfigResult<()> {
    Err(cfg_err(
        "secret file permission checks need a Unix platform",
    ))
}

/// Parse a 32-byte key file: 64 hex characters (optionally followed by a newline) or 32 raw
/// bytes.
pub fn parse_key32(bytes: &[u8]) -> ConfigResult<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if bytes.len() == 32 {
        out.copy_from_slice(bytes);
        return Ok(out);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| cfg_err("key file has an invalid format"))?;
    let t = text.trim_end_matches(['\n', '\r']);
    if t.len() != 64 {
        return Err(cfg_err("key file has an invalid format"));
    }
    hex::decode_to_slice(t, out.as_mut_slice())
        .map_err(|_| cfg_err("key file has an invalid format"))?;
    Ok(out)
}

/// Load a 32-byte key from a secret file.
pub fn load_key32(path: &Path) -> ConfigResult<Zeroizing<[u8; 32]>> {
    let bytes = read_secret_file(path)?;
    parse_key32(&bytes).map_err(|_| {
        cfg_err(format!(
            "key file {} must hold 32 bytes (raw or hex)",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
dev_mode = true
[listen]
rest = "127.0.0.1:0"
[database]
backend = "mem"
[authority]
key_id = "svc-1"
signing_key_file = "/nonexistent"
"#;

    #[test]
    fn parses_minimal_and_rejects_unknown_fields() {
        let c = Config::from_toml_str(MIN).unwrap();
        assert!(c.dev_mode);
        let bad = format!("{MIN}\n[limits]\nmystery = 1\n");
        assert!(Config::from_toml_str(&bad).is_err());
    }

    #[test]
    fn request_lifetime_must_cover_owner_authorizations() {
        let short = format!("{MIN}\n[policy]\nmax_request_ttl_ms = 120000\n");
        let e = Config::from_toml_str(&short).unwrap_err();
        assert!(e.0.contains("max_request_ttl_ms"), "{}", e.0);
        let enough = format!(
            "{MIN}\n[policy]\nmax_request_ttl_ms = {}\n",
            sec_protocol::wire::OWNER_AUTHORIZATION_TTL_MS
        );
        Config::from_toml_str(&enough).expect("owner authorization lifetime");
    }

    #[test]
    fn mem_store_needs_dev_mode() {
        let t = MIN.replace("dev_mode = true", "dev_mode = false");
        assert!(Config::from_toml_str(&t).is_err());
    }

    #[test]
    fn inline_database_password_is_refused() {
        let t = MIN.replace(
            "backend = \"mem\"",
            "backend = \"postgres\"\nurl = \"postgres://u:secret@localhost/db\"",
        );
        let e = Config::from_toml_str(&t).unwrap_err();
        assert!(e.0.contains("password"));
        assert!(!e.0.contains("secret"));
    }

    #[test]
    fn ckks_context_tenant_scope_parses_and_rejects_empty_or_invalid() {
        let ctx = |tenants: &str| {
            format!(
                "{MIN}\n[ckks]\nworker_path = \"/w\"\nworker_sha256 = \"{}\"\n\
                 [[ckks.contexts]]\nkey_dir = \"/k\"\n{tenants}",
                "ab".repeat(32)
            )
        };
        let c = Config::from_toml_str(&ctx("tenants = [\"tenant-a\", \"tenant-b\"]\n")).unwrap();
        let scope = c.ckks.unwrap().contexts[0].tenant_scope().unwrap().unwrap();
        assert_eq!(scope.len(), 2);
        let c = Config::from_toml_str(&ctx("")).unwrap();
        assert!(
            c.ckks.unwrap().contexts[0]
                .tenant_scope()
                .unwrap()
                .is_none()
        );
        assert!(Config::from_toml_str(&ctx("tenants = []\n")).is_err());
        assert!(Config::from_toml_str(&ctx("tenants = [\"\"]\n")).is_err());
    }

    #[test]
    fn fake_ckks_needs_dev_mode() {
        let t = format!(
            "{}\n[ckks]\nallow_fake = true\n",
            MIN.replace("dev_mode = true", "")
        )
        .replace(
            "backend = \"mem\"",
            "backend = \"postgres\"\nurl = \"postgres://u@h/d\"",
        );
        assert!(Config::from_toml_str(&t).is_err());
    }

    #[test]
    fn secret_file_permissions_are_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, hex::encode([7u8; 32])).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_key32(&p).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(*load_key32(&p).unwrap(), [7u8; 32]);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(*load_key32(&p).unwrap(), [7u8; 32]);
    }
}
