//! The assembled service: configuration, state store, authority, keyring, CKKS backends,
//! Qdrant, projector, limits and the replay-nonce cache. Transports hold an
//! `Arc<AppState>` and call [`crate::commands::execute`].

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sec_ckks::CkksBackend;
use sec_policy::PolicyConfig;
use sec_protocol::ids::{CollectionId, TenantId};
use sec_protocol::{Digest32, ErrorCode, SecError};
use sec_qdrant_adapter::{ProjectionBuilder, QdrantClient, QdrantConfig};
use sec_state::{MemStore, PgStore, StateStore, StoreConfig};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::audit::AuditLog;
use crate::auth::TokenTable;
use crate::ckks::CkksRegistry;
use crate::clock::Clock;
use crate::config::{Config, ConfigResult, DatabaseBackend, cfg_err, read_secret_file};
use crate::keyring::{Keyring, ManagedSealer};
use crate::nonce_floor::NonceFloor;
use crate::signer::Authority;

/// Single-use keys of the process: request nonces of record writes and deletes, and
/// owner-signed CKKS query authorizations.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum ReplayKey {
    /// `(tenant, collection, request nonce)` of a write/delete (spec §11).
    Nonce(TenantId, CollectionId, [u8; 16]),
    /// `(tenant, collection, request id)` of an owner-signed CKKS query.
    CkksQuery(TenantId, CollectionId, sec_protocol::ids::RequestId),
}

/// Seen single-use keys: `key -> (request digest, retain until)`.
///
/// Spec §11 makes the request nonce single-use within the request lifetime. Exact retries of
/// writes are resolved by the durable operations table before this cache is consulted; the
/// cache rejects a *different* request reusing a nonce, and any second use of a signed CKKS
/// query before it expires. A key is reserved under the lock before the request executes, so
/// concurrent duplicates cannot both pass. Expired entries are purged in expiry order
/// (`O(log n)` each); the cache holds at most `limits.max_replay_entries` keys and refuses new
/// ones with `UNAVAILABLE` when full. It is process-local (not durable across restarts or
/// replicas): SECURITY_MODEL §4.
pub(crate) struct ReplayCache {
    seen: HashMap<ReplayKey, (Digest32, u64)>,
    by_expiry: std::collections::BTreeSet<(u64, ReplayKey)>,
    /// Keys held per tenant (each tenant is bounded by `max_per_tenant`).
    per_tenant: HashMap<TenantId, usize>,
    max_entries: usize,
    max_per_tenant: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        let max = crate::config::default_max_replay_entries();
        ReplayCache::new(max, max - max / 4)
    }
}

impl ReplayKey {
    fn tenant(&self) -> &TenantId {
        match self {
            ReplayKey::Nonce(t, _, _) | ReplayKey::CkksQuery(t, _, _) => t,
        }
    }
}

impl ReplayCache {
    pub(crate) fn new(max_entries: usize, max_per_tenant: usize) -> Self {
        ReplayCache {
            seen: HashMap::new(),
            by_expiry: std::collections::BTreeSet::new(),
            per_tenant: HashMap::new(),
            max_entries,
            max_per_tenant: max_per_tenant.clamp(1, max_entries.max(1)),
        }
    }

    fn forget_tenant_entry(&mut self, tenant: &TenantId) {
        if let Some(n) = self.per_tenant.get_mut(tenant) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_tenant.remove(tenant);
            }
        }
    }

    fn purge(&mut self, now_ms: u64) {
        while let Some((until, _)) = self.by_expiry.first() {
            if *until > now_ms {
                break;
            }
            let Some((_, key)) = self.by_expiry.pop_first() else {
                break;
            };
            if self.seen.get(&key).is_some_and(|(_, u)| *u <= now_ms) {
                self.seen.remove(&key);
                self.forget_tenant_entry(key.tenant());
            }
        }
    }

    /// Reserve `key` for `digest` until `until_ms`. A key held by another digest is
    /// `REPLAY_CONFLICT`; the same digest again is accepted when `allow_same` (exact retries of
    /// idempotent writes), otherwise it is a replay too.
    pub(crate) fn reserve(
        &mut self,
        key: ReplayKey,
        digest: Digest32,
        until_ms: u64,
        now_ms: u64,
        allow_same: bool,
    ) -> Result<(), SecError> {
        self.purge(now_ms);
        if let Some((d, until)) = self.seen.get(&key).copied() {
            if d != digest || !allow_same {
                return Err(SecError::new(
                    ErrorCode::ReplayConflict,
                    "single-use request key was already used",
                ));
            }
            if until_ms > until {
                self.by_expiry.remove(&(until, key.clone()));
                self.by_expiry.insert((until_ms, key.clone()));
                self.seen.insert(key, (d, until_ms));
            }
            return Ok(());
        }
        if self.seen.len() >= self.max_entries
            || self.per_tenant.get(key.tenant()).copied().unwrap_or(0) >= self.max_per_tenant
        {
            return Err(SecError::new(
                ErrorCode::Unavailable,
                "replay cache is full; retry later",
            ));
        }
        *self.per_tenant.entry(key.tenant().clone()).or_insert(0) += 1;
        self.by_expiry.insert((until_ms, key.clone()));
        self.seen.insert(key, (digest, until_ms));
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    fn key(n: u8) -> ReplayKey {
        tkey("t", n)
    }

    fn tkey(tenant: &str, n: u8) -> ReplayKey {
        ReplayKey::Nonce(
            TenantId::new(tenant).unwrap(),
            CollectionId::new_random(),
            [n; 16],
        )
    }

    /// One tenant filling its share does not deny the others; expiry returns the share.
    #[test]
    fn per_tenant_bound_isolates_tenants() {
        let mut c = ReplayCache::new(10, 3);
        let d = sec_protocol::sha256(b"1");
        for n in 0..3 {
            c.reserve(tkey("b", n), d, 100, 0, true).unwrap();
        }
        assert_eq!(
            c.reserve(tkey("b", 9), d, 100, 0, true).unwrap_err().code,
            ErrorCode::Unavailable
        );
        for n in 0..3 {
            c.reserve(tkey("a", n), d, 100, 0, true).unwrap();
        }
        c.reserve(tkey("b", 9), d, 300, 101, true).unwrap();
        assert_eq!(c.per_tenant.get(&TenantId::new("b").unwrap()), Some(&1));
    }

    #[test]
    fn reserve_rejects_reuse_and_expires_in_order() {
        let mut c = ReplayCache::new(3, 3);
        let d1 = sec_protocol::sha256(b"1");
        let d2 = sec_protocol::sha256(b"2");
        let k = key(1);
        c.reserve(k.clone(), d1, 100, 0, true).unwrap();
        c.reserve(k.clone(), d1, 100, 1, true).unwrap();
        assert_eq!(
            c.reserve(k.clone(), d2, 100, 1, true).unwrap_err().code,
            ErrorCode::ReplayConflict
        );
        assert_eq!(
            c.reserve(k.clone(), d1, 100, 1, false).unwrap_err().code,
            ErrorCode::ReplayConflict
        );
        c.reserve(key(2), d1, 50, 1, true).unwrap();
        c.reserve(key(3), d1, 200, 1, true).unwrap();
        assert_eq!(
            c.reserve(key(4), d1, 200, 1, true).unwrap_err().code,
            ErrorCode::Unavailable,
            "full"
        );
        // key(2) expires first and frees a slot; key(1) is still held.
        c.reserve(key(4), d1, 200, 60, true).unwrap();
        assert_eq!(c.len(), 3);
        c.reserve(k.clone(), d2, 300, 150, true).unwrap();
    }
}

pub struct AppState {
    pub config: Config,
    pub store: Arc<dyn StateStore>,
    pub authority: Arc<Authority>,
    pub keyring: Arc<Keyring>,
    pub sealer: Arc<ManagedSealer>,
    pub floor: Option<Arc<NonceFloor>>,
    pub ckks: Arc<CkksRegistry>,
    pub qdrant: Option<ProjectionBuilder>,
    pub tokens: TokenTable,
    pub audit: AuditLog,
    pub clock: Clock,
    /// Wakes the projector after a managed write.
    pub projector_wake: Arc<Notify>,
    /// Global concurrency limit of API requests (health routes are exempt).
    pub concurrency: Arc<Semaphore>,
    /// Per-tenant concurrency limits (`limits.tenant_concurrency`), one per configured tenant.
    tenant_concurrency: HashMap<TenantId, Arc<Semaphore>>,
    /// Last `/readyz` answer (cached for [`READINESS_CACHE`]; one probe at a time).
    ready_cache: tokio::sync::Mutex<Option<(std::time::Instant, Readiness)>>,
    readiness_probes: std::sync::atomic::AtomicU64,
    pub(crate) replay: Mutex<ReplayCache>,
    /// Qdrant passthrough of the compat routes (`[compat] passthrough` with `[qdrant]`).
    pub compat_upstream: Option<crate::compat::Upstream>,
    pg_pool: Option<deadpool_postgres::Pool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").finish_non_exhaustive()
    }
}

impl AppState {
    /// Policy configuration at `now_ms`.
    pub fn policy_config(&self, now_ms: u64) -> PolicyConfig {
        let mut cfg = PolicyConfig::new(now_ms, self.authority.key_ref().clone());
        let p = &self.config.policy;
        cfg.max_clock_skew_ms = p.max_clock_skew_ms;
        cfg.max_request_ttl_ms = p.max_request_ttl_ms;
        cfg.min_session_ttl_ms = p.min_session_ttl_ms;
        cfg.max_session_ttl_ms = p.max_session_ttl_ms;
        cfg.allow_fake_ckks = self.ckks.allow_fake();
        cfg.retired_service_authorities = self.config.authority.retired.clone();
        cfg.trusted_export_authorities = self.config.authority.trusted_export_authorities.clone();
        cfg.ckks_profiles = self.ckks.profiles();
        cfg.ckks_context_tenants = self.ckks.tenant_scopes();
        cfg
    }

    /// Qdrant projection builder, or `UNAVAILABLE` if Qdrant is not configured.
    pub fn qdrant(&self) -> Result<&ProjectionBuilder, SecError> {
        self.qdrant.as_ref().ok_or_else(|| {
            SecError::new(
                ErrorCode::Unavailable,
                "vector projection is not configured on this service",
            )
        })
    }

    /// Take a global concurrency permit, or `UNAVAILABLE` at once when none is free.
    pub fn admit_global(&self) -> Result<OwnedSemaphorePermit, SecError> {
        self.concurrency
            .clone()
            .try_acquire_owned()
            .map_err(|_| unavailable_at_limit())
    }

    /// Take the principal's tenant permit (after authentication), or `UNAVAILABLE` at once
    /// when the tenant already has `limits.tenant_concurrency` requests in flight.
    pub fn admit_tenant(&self, tenant: &TenantId) -> Result<OwnedSemaphorePermit, SecError> {
        let sem = self.tenant_concurrency.get(tenant).ok_or_else(|| {
            // Every authenticated principal comes from the token table, whose tenants all
            // have a semaphore.
            SecError::internal()
        })?;
        sem.clone().try_acquire_owned().map_err(|_| {
            SecError::new(ErrorCode::Unavailable, "tenant is at its concurrency limit")
        })
    }

    /// Readiness as served by `/readyz`: computed at most once per [`READINESS_CACHE`] and
    /// by one caller at a time (the others wait for, then share, its answer), each backend
    /// check bounded by [`READINESS_CHECK_TIMEOUT`]. Unauthenticated callers therefore cannot
    /// multiply database, Qdrant or CKKS worker round trips.
    pub async fn readiness_cached(&self) -> Readiness {
        let mut cache = self.ready_cache.lock().await;
        if let Some((at, r)) = *cache
            && at.elapsed() < READINESS_CACHE
        {
            return r;
        }
        let r = self.readiness().await;
        *cache = Some((std::time::Instant::now(), r));
        r
    }

    /// Backend probes run by [`Self::readiness`] since start (tests).
    pub fn readiness_probes(&self) -> u64 {
        self.readiness_probes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn add_task(&self, h: JoinHandle<()>) {
        if let Ok(mut t) = self.tasks.lock() {
            t.push(h);
        }
    }

    /// Readiness (coarse booleans only), probed now; every check is bounded by
    /// [`READINESS_CHECK_TIMEOUT`] (a hung backend reads as not ready).
    pub async fn readiness(&self) -> Readiness {
        use tokio::time::timeout;
        self.readiness_probes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let t = READINESS_CHECK_TIMEOUT;
        let database = timeout(t, self.store_ready()).await.unwrap_or(false);
        let ckks = if self.ckks.is_empty() {
            None
        } else {
            Some(timeout(t, self.ckks.ready()).await.unwrap_or(false))
        };
        let qdrant = match &self.qdrant {
            None => None,
            Some(q) => Some(matches!(
                timeout(t, q.client().server_version()).await,
                Ok(Ok(v)) if v.is_supported()
            )),
        };
        // A nonce floor suspension (design §14(c)) blocks managed seals of pre-suspension
        // incarnations but nothing else, so it is reported without failing readiness: the
        // operator reincarnates the affected collections (`admin reincarnate`) or acknowledges
        // (`admin nonce-anchor`).
        let managed_writes = if self.sealer.keyring().entries().is_empty() {
            None
        } else {
            Some(
                !timeout(t, self.sealer.restore_detected())
                    .await
                    .unwrap_or(true),
            )
        };
        let audit = self.audit.has_file().then(|| self.audit.healthy());
        Readiness {
            ready: database
                && ckks.unwrap_or(true)
                && qdrant.unwrap_or(true)
                && audit != Some(false),
            database,
            audit,
            ckks,
            qdrant,
            managed_writes,
        }
    }

    async fn store_ready(&self) -> bool {
        match &self.pg_pool {
            None => true,
            Some(pool) => {
                let Ok(client) = pool.get().await else {
                    return false;
                };
                let expected = sec_state::pg::MIGRATIONS
                    .iter()
                    .map(|(v, _, _)| *v)
                    .max()
                    .unwrap_or(0);
                match client
                    .query_one(
                        "SELECT coalesce(max(version), 0) FROM schema_migrations",
                        &[],
                    )
                    .await
                {
                    // A newer schema (a rolled-back binary) is not ready: `migrate` refuses it.
                    Ok(row) => row.try_get::<_, i32>(0).is_ok_and(|v| v == expected),
                    Err(_) => false,
                }
            }
        }
    }

    /// Wait until the active projection of a collection reflects `revision` (tests).
    pub async fn wait_projected(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        revision: u64,
        timeout: Duration,
    ) -> Result<u64, SecError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let meta = self.store.get_collection_meta(tenant, collection).await?;
            if let Some(active) = meta.active_projection_generation {
                let g = self
                    .store
                    .get_projection_generation(tenant, collection, active)
                    .await?;
                if let Some(g) = g
                    && g.source_revision >= revision
                {
                    return Ok(g.source_revision);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SecError::new(
                    ErrorCode::Unavailable,
                    "projection did not reach the revision in time",
                ));
            }
            self.projector_wake.notify_one();
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Stop background tasks and CKKS worker processes, and close the audit log.
    pub fn shutdown(&self) {
        self.stop_background();
        self.audit.close();
    }

    /// Stop background tasks and CKKS worker processes but keep the audit log open (the end
    /// of `serve`): requests abandoned at the drain deadline still hold this state, and when
    /// they are dropped with the runtime their `OUTCOME_PENDING` records must reach the audit
    /// file. The log is flushed and closed when the last reference goes ([`Drop`]).
    pub fn stop_background(&self) {
        if let Ok(mut t) = self.tasks.lock() {
            for h in t.drain(..) {
                h.abort();
            }
        }
        self.ckks.shutdown();
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// How long a `/readyz` answer is reused.
pub const READINESS_CACHE: Duration = Duration::from_secs(1);

/// Bound of each readiness backend check.
pub const READINESS_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

fn unavailable_at_limit() -> SecError {
    SecError::new(
        ErrorCode::Unavailable,
        "service is at its concurrency limit",
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Readiness {
    pub ready: bool,
    pub database: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ckks: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qdrant: Option<bool>,
    /// `false` when managed-key restore detection fired (the database was restored or another
    /// instance shares it): managed writes to pre-restore incarnations are refused with
    /// `RECOVERY_REQUIRED` until reincarnated. Absent without managed keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_writes: Option<bool>,
    /// `false` when the audit file failed under `audit.on_failure = "fail_closed"`. Absent
    /// without an audit file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<bool>,
}

/// An injected CKKS backend and the tenants it serves (`None`: every tenant).
type ScopedBackend = (Arc<dyn CkksBackend>, Option<BTreeSet<TenantId>>);

/// Builds an [`AppState`] from a [`Config`], with optional test injections.
pub struct ServiceBuilder {
    config: Config,
    store: Option<Arc<dyn StateStore>>,
    pg_pool: Option<deadpool_postgres::Pool>,
    ckks_backends: Vec<ScopedBackend>,
    clock: Clock,
    start_projector: bool,
    start_sweeper: bool,
    managed_writes: bool,
}

impl ServiceBuilder {
    pub fn new(config: Config) -> ServiceBuilder {
        ServiceBuilder {
            config,
            store: None,
            pg_pool: None,
            ckks_backends: Vec::new(),
            clock: Clock::new(),
            start_projector: true,
            start_sweeper: true,
            managed_writes: true,
        }
    }

    /// Use this state store instead of the configured one (tests).
    pub fn with_store(mut self, store: Arc<dyn StateStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Use this PostgreSQL store (tests: a per-test database); readiness checks its schema.
    pub fn with_pg_store(mut self, store: PgStore) -> Self {
        self.pg_pool = Some(store.pool().clone());
        self.store = Some(Arc::new(store));
        self
    }

    /// Add a CKKS backend (tests: the fake backend, or a real pool started by the test).
    /// Fake backends are still refused unless `ckks.allow_fake = true`.
    pub fn with_ckks_backend(mut self, backend: Arc<dyn CkksBackend>) -> Self {
        self.ckks_backends.push((backend, None));
        self
    }

    /// Like [`Self::with_ckks_backend`], usable only by `tenants` (`ckks.contexts.tenants`).
    pub fn with_ckks_backend_for_tenants(
        mut self,
        backend: Arc<dyn CkksBackend>,
        tenants: BTreeSet<TenantId>,
    ) -> Self {
        self.ckks_backends.push((backend, Some(tenants)));
        self
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Do not spawn background tasks (projector, session sweeper): admin commands.
    pub fn without_projector(mut self) -> Self {
        self.start_projector = false;
        self.start_sweeper = false;
        self
    }

    /// A process that never seals managed fields (read-only admin commands): the nonce floor
    /// is not opened, no writer epoch is registered and every seal is refused.
    pub fn without_managed_writes(mut self) -> Self {
        self.managed_writes = false;
        self
    }

    /// Do not spawn the private session sweeper (tests that drive expiry explicitly).
    pub fn without_sweeper(mut self) -> Self {
        self.start_sweeper = false;
        self
    }

    pub async fn build(self) -> ConfigResult<Arc<AppState>> {
        let config = self.config;
        let max_replay_entries = config.limits.max_replay_entries;
        let max_replay_per_tenant = config.limits.max_replay_entries_per_tenant();
        config.validate()?;
        let mut pg_pool = self.pg_pool;
        let store: Arc<dyn StateStore> = match self.store {
            Some(s) => s,
            None => match config.database.backend {
                DatabaseBackend::Mem => Arc::new(MemStore::new(store_config(&config))),
                DatabaseBackend::Postgres => {
                    let pg_config = config.database_config()?;
                    let options = config.database_connect_options(&pg_config)?;
                    let pg =
                        PgStore::connect_with_options(pg_config, store_config(&config), options)
                            .await
                            .map_err(|e| cfg_err(format!("database: {}", e.message)))?;
                    pg_pool = Some(pg.pool().clone());
                    Arc::new(pg)
                }
            },
        };
        let authority = Arc::new(Authority::load(
            config.authority.key_id.clone(),
            &config.authority.signing_key_file,
        )?);
        let keyring = Arc::new(Keyring::load(&config.managed_keys)?);
        let floor = match &config.nonce_floor_path {
            Some(p) if self.managed_writes => Some(Arc::new(NonceFloor::open(p)?)),
            _ => None,
        };
        let sealer = if self.managed_writes {
            Arc::new(ManagedSealer::new(
                store.clone(),
                keyring.clone(),
                floor.clone(),
                config.limits.nonce_lease_size,
            ))
        } else {
            Arc::new(ManagedSealer::read_only(store.clone(), keyring.clone()))
        };
        // Restore detection at startup (registers no writer epoch: that happens on the first
        // seal of a key).
        sealer
            .check_all()
            .await
            .map_err(|e| cfg_err(format!("managed nonce floor: {}", e.message)))?;
        let mut ckks = match &config.ckks {
            Some(c) => CkksRegistry::start(c).await?,
            None => CkksRegistry::empty(false),
        };
        for (b, tenants) in self.ckks_backends {
            let digest = b
                .context_info()
                .await
                .map_err(|e| cfg_err(format!("ckks backend: {}", e.message)))?
                .context_digest;
            ckks.add(b, None)
                .await
                .map_err(|e| cfg_err(format!("ckks backend: {}", e.message)))?;
            if let Some(t) = tenants {
                ckks.restrict_to_tenants(&digest, t)
                    .map_err(|e| cfg_err(format!("ckks backend: {}", e.message)))?;
            }
        }
        let mut compat_upstream = None;
        let qdrant = match &config.qdrant {
            Some(q) if q.enabled => {
                let key = match &q.api_key_file {
                    Some(p) => {
                        let bytes = read_secret_file(p)?;
                        let text = std::str::from_utf8(&bytes)
                            .map_err(|_| cfg_err("qdrant api key file is not UTF-8"))?;
                        Some(Zeroizing::new(
                            text.trim_end_matches(['\n', '\r']).to_owned(),
                        ))
                    }
                    None => None,
                };
                let ca_pem = match &q.ca_file {
                    Some(p) => Some(crate::config::read_ca_file(p)?),
                    None => None,
                };
                if config.compat.enabled && config.compat.passthrough {
                    compat_upstream = Some(
                        crate::compat::Upstream::new(
                            &q.url,
                            key.clone(),
                            Duration::from_millis(q.request_timeout_ms),
                            ca_pem.as_deref(),
                            q.allow_insecure_http,
                        )
                        .map_err(|e| cfg_err(format!("compat upstream client: {}", e.message)))?,
                    );
                }
                let mut qc = QdrantConfig::new(q.url.clone(), None);
                qc.api_key = key;
                qc.ca_pem = ca_pem;
                qc.allow_insecure_http = q.allow_insecure_http;
                qc.request_timeout = Duration::from_millis(q.request_timeout_ms);
                let client =
                    QdrantClient::new(qc).map_err(|e| cfg_err(format!("qdrant: {}", e.message)))?;
                Some(ProjectionBuilder::new(client))
            }
            _ => None,
        };
        let tokens = TokenTable::from_config(&config.auth.tokens)?;
        let audit = AuditLog::open(config.audit.path.as_deref(), config.audit.on_failure)?;
        let concurrency = Arc::new(Semaphore::new(config.limits.global_concurrency));
        let per_tenant = config.limits.tenant_concurrency();
        let tenant_concurrency = config
            .auth
            .tokens
            .iter()
            .map(|t| (t.tenant_id.clone(), Arc::new(Semaphore::new(per_tenant))))
            .collect();
        let projector_enabled =
            self.start_projector && config.projector.enabled && qdrant.is_some();
        let state = Arc::new(AppState {
            config,
            store,
            authority,
            keyring,
            sealer,
            floor,
            ckks: Arc::new(ckks),
            qdrant,
            tokens,
            audit,
            clock: self.clock,
            projector_wake: Arc::new(Notify::new()),
            concurrency,
            tenant_concurrency,
            ready_cache: tokio::sync::Mutex::new(None),
            readiness_probes: std::sync::atomic::AtomicU64::new(0),
            replay: Mutex::new(ReplayCache::new(max_replay_entries, max_replay_per_tenant)),
            compat_upstream,
            pg_pool,
            tasks: Mutex::new(Vec::new()),
        });
        if projector_enabled {
            let h = crate::projector::spawn(Arc::downgrade(&state));
            state.add_task(h);
        }
        if self.start_sweeper && state.config.sessions.sweeper_enabled {
            let h = crate::sweeper::spawn(Arc::downgrade(&state));
            state.add_task(h);
        }
        if self.start_sweeper && state.config.sessions.gc_enabled {
            let h = crate::sweeper::spawn_gc(Arc::downgrade(&state));
            state.add_task(h);
        }
        Ok(state)
    }
}

/// State store settings of this deployment: expiry decisions use the caller's clock bounded by
/// the database clock plus the allowed clock skew (`policy.max_clock_skew_ms`), so one
/// instance with a fast clock cannot expire what the others still consider live.
fn store_config(config: &Config) -> StoreConfig {
    StoreConfig {
        max_clock_ahead_ms: Some(config.policy.max_clock_skew_ms),
        ..StoreConfig::default()
    }
}
