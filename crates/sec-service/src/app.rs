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
use tokio::sync::{Notify, Semaphore};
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
    max_entries: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        ReplayCache::new(crate::config::default_max_replay_entries())
    }
}

impl ReplayCache {
    pub(crate) fn new(max_entries: usize) -> Self {
        ReplayCache {
            seen: HashMap::new(),
            by_expiry: std::collections::BTreeSet::new(),
            max_entries,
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
        if self.seen.len() >= self.max_entries {
            return Err(SecError::new(
                ErrorCode::Unavailable,
                "replay cache is full; retry later",
            ));
        }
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
        ReplayKey::Nonce(
            TenantId::new("t").unwrap(),
            CollectionId::new_random(),
            [n; 16],
        )
    }

    #[test]
    fn reserve_rejects_reuse_and_expires_in_order() {
        let mut c = ReplayCache::new(3);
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

    pub(crate) fn add_task(&self, h: JoinHandle<()>) {
        if let Ok(mut t) = self.tasks.lock() {
            t.push(h);
        }
    }

    /// Readiness (coarse booleans only).
    pub async fn readiness(&self) -> Readiness {
        let database = self.store_ready().await;
        let ckks = if self.ckks.is_empty() {
            None
        } else {
            Some(self.ckks.ready().await)
        };
        let qdrant = match &self.qdrant {
            None => None,
            Some(q) => Some(matches!(
                q.client().server_version().await,
                Ok(v) if v.is_supported()
            )),
        };
        // Restore detection (design §14(c)) blocks managed seals of pre-restore incarnations
        // but nothing else, so it is reported without failing readiness: the operator
        // reincarnates the affected collections (`admin reincarnate`).
        let managed_writes = if self.sealer.keyring().entries().is_empty() {
            None
        } else {
            Some(!self.sealer.restore_detected().await)
        };
        Readiness {
            ready: database && ckks.unwrap_or(true) && qdrant.unwrap_or(true),
            database,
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
                    Ok(row) => row.try_get::<_, i32>(0).is_ok_and(|v| v >= expected),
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
                let gens = self
                    .store
                    .list_projection_generations(tenant, collection)
                    .await?;
                if let Some(g) = gens.iter().find(|g| g.generation == active)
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

    /// Stop background tasks and CKKS worker processes.
    pub fn shutdown(&self) {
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

    /// Do not spawn the private session sweeper (tests that drive expiry explicitly).
    pub fn without_sweeper(mut self) -> Self {
        self.start_sweeper = false;
        self
    }

    pub async fn build(self) -> ConfigResult<Arc<AppState>> {
        let config = self.config;
        let max_replay_entries = config.limits.max_replay_entries;
        config.validate()?;
        let mut pg_pool = self.pg_pool;
        let store: Arc<dyn StateStore> = match self.store {
            Some(s) => s,
            None => match config.database.backend {
                DatabaseBackend::Mem => Arc::new(MemStore::new(StoreConfig::default())),
                DatabaseBackend::Postgres => {
                    let pg = PgStore::connect_config(
                        config.database_config()?,
                        StoreConfig::default(),
                        config.database.pool_size,
                    )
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
            Some(p) => Some(Arc::new(NonceFloor::open(p)?)),
            None => None,
        };
        let sealer = Arc::new(ManagedSealer::new(
            store.clone(),
            keyring.clone(),
            floor.clone(),
            config.limits.nonce_lease_size,
        ));
        sealer
            .register_all()
            .await
            .map_err(|e| cfg_err(format!("managed nonce writer: {}", e.message)))?;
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
                if config.compat.enabled && config.compat.passthrough {
                    compat_upstream = Some(
                        crate::compat::Upstream::new(
                            &q.url,
                            key.clone(),
                            Duration::from_millis(q.request_timeout_ms),
                        )
                        .map_err(|_| cfg_err("compat upstream client"))?,
                    );
                }
                let mut qc = QdrantConfig::new(q.url.clone(), None);
                qc.api_key = key;
                qc.request_timeout = Duration::from_millis(q.request_timeout_ms);
                let client =
                    QdrantClient::new(qc).map_err(|e| cfg_err(format!("qdrant: {}", e.message)))?;
                Some(ProjectionBuilder::new(client))
            }
            _ => None,
        };
        let tokens = TokenTable::from_config(&config.auth.tokens)?;
        let audit = AuditLog::open(config.audit.path.as_deref())?;
        let concurrency = Arc::new(Semaphore::new(config.limits.global_concurrency));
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
            replay: Mutex::new(ReplayCache::new(max_replay_entries)),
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
