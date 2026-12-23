//! PostgreSQL 18 [`StateStore`] (tokio-postgres + deadpool).
//!
//! Every call is one short `SERIALIZABLE` transaction (plus, for session calls, a preceding
//! short transaction that expires due sessions so that expiry persists even when the call
//! itself is rejected — the in-memory store behaves the same). Head transitions lock the
//! collection and head rows with `SELECT … FOR UPDATE`. Serialization failures, deadlocks and
//! concurrent duplicate inserts roll back and retry the same closure a bounded number of
//! times; the closure only replays already-prepared data (receipt signing is deterministic),
//! never payload encryption.

mod migrate;
pub mod tls;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use async_trait::async_trait;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use sec_crypto::nonce::NonceLease;
use sec_protocol::head::{RootEntry, SignedStateHead, StateHead};
use sec_protocol::ids::{
    CollectionId, ExportId, FenceToken, IncarnationId, IndexName, KeyEpoch, KeyId, LogicalId,
    RequestId, SessionId, TenantId,
};
use sec_protocol::manifest::{Signature, SignedManifest};
use sec_protocol::profile::Operation;
use sec_protocol::request::{OperationStatus, SignedReceipt};
use sec_protocol::wire::{
    BucketWire, CollectionStatus, CollectionView, IndexedBucket, PrivateCommitBinding,
    ReadWindowResponse, RecordedWindow, SessionGrant, SessionKind, StageBucketsResponse,
};
use sec_protocol::{Digest32, SecError};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::{IsolationLevel, NoTls, Row};
use uuid::Uuid;

pub use migrate::{MIGRATIONS, latest_version, migrate};

use crate::codec;
use crate::layout::{find_layout, index_layouts};
use crate::logic::{self, CollState, Existing, StageDecision, WindowDecision, to_i64};
use crate::types::*;
use crate::{ReceiptSigner, StateStore};

type PgError = tokio_postgres::Error;
type Tx<'a> = deadpool_postgres::Transaction<'a>;

/// Map a driver error to a public error without leaking its text.
pub(crate) fn db_error(e: PgError) -> SecError {
    let code = e.code().map(|c| c.code().to_owned());
    if e.is_closed() || code.is_none() {
        tracing::warn!(sqlstate = ?code, "state store connection error");
        return err::unavailable("state store unavailable");
    }
    let constraint = unique_constraint(&e);
    let mapped = classify_db_error(e.code(), constraint);
    if mapped.code == sec_protocol::ErrorCode::Internal {
        tracing::warn!(sqlstate = ?code, constraint = ?constraint, "state store error");
    } else if mapped.code == sec_protocol::ErrorCode::Unavailable {
        tracing::warn!(sqlstate = ?code, constraint = ?constraint, "state store contention");
    }
    mapped
}

/// Public error of a database error that has an SQLSTATE (the retry loop has already given up
/// on it, or it was never retryable).
fn classify_db_error(code: Option<&SqlState>, constraint: Option<&str>) -> SecError {
    match code {
        // Retries exhausted under contention: the caller may retry the request.
        Some(c)
            if *c == SqlState::T_R_SERIALIZATION_FAILURE
                || *c == SqlState::T_R_DEADLOCK_DETECTED =>
        {
            err::unavailable("state store contention")
        }
        Some(c) if *c == SqlState::UNIQUE_VIOLATION && constraint == Some("operations_digest") => {
            err::replay("request digest already recorded under another request id")
        }
        // A duplicate-key race that kept losing through every retry: contention as well, not
        // an internal fault (each retry re-reads the winner's row).
        Some(c)
            if *c == SqlState::UNIQUE_VIOLATION && constraint.is_some_and(is_race_constraint) =>
        {
            err::unavailable("state store contention")
        }
        // lock_timeout, statement_timeout, idle_in_transaction_session_timeout (the service's
        // session deadlines): the request may be retried.
        Some(c)
            if *c == SqlState::LOCK_NOT_AVAILABLE
                || *c == SqlState::QUERY_CANCELED
                || *c == SqlState::IDLE_IN_TRANSACTION_SESSION_TIMEOUT =>
        {
            err::unavailable("state store timeout")
        }
        _ => SecError::internal(),
    }
}

fn unique_constraint(e: &PgError) -> Option<&str> {
    e.as_db_error().and_then(|d| d.constraint())
}

/// Unique constraints that two concurrent transactions can race on; a retry re-reads the row
/// the winner inserted (idempotent paths) or fails with the store's own error.
fn is_race_constraint(name: &str) -> bool {
    name.ends_with("_pkey")
        || matches!(
            name,
            "sessions_one_open"
                | "sessions_fence"
                | "collections_global_id"
                | "owner_requests_abandon_id"
        )
}

fn is_retryable(e: &PgError) -> bool {
    match e.code() {
        Some(c)
            if *c == SqlState::T_R_SERIALIZATION_FAILURE
                || *c == SqlState::T_R_DEADLOCK_DETECTED =>
        {
            true
        }
        Some(c) if *c == SqlState::UNIQUE_VIOLATION => {
            unique_constraint(e).is_some_and(is_race_constraint)
        }
        _ => false,
    }
}

pub(crate) enum TxErr {
    Db(PgError),
    Sec(SecError),
}

impl From<PgError> for TxErr {
    fn from(e: PgError) -> Self {
        TxErr::Db(e)
    }
}

impl From<SecError> for TxErr {
    fn from(e: SecError) -> Self {
        TxErr::Sec(e)
    }
}

type TxResult<T> = Result<T, TxErr>;

/// Run `$body` in a SERIALIZABLE transaction bound to `$tx`, retrying on serialization
/// failure / deadlock / duplicate-key races. `$body` must be safe to re-run: it may only use
/// prepared inputs.
macro_rules! in_tx {
    ($store:expr, |$tx:ident| $body:expr) => {{
        let store = $store;
        let mut attempt: u32 = 0;
        loop {
            let mut client = store.client().await?;
            let $tx = client
                .build_transaction()
                .isolation_level(IsolationLevel::Serializable)
                .start()
                .await
                .map_err(db_error)?;
            let res: TxResult<_> = async { $body }.await;
            let res = match res {
                Ok(v) => $tx.commit().await.map(|()| v).map_err(TxErr::Db),
                Err(e) => {
                    drop($tx);
                    Err(e)
                }
            };
            // The connection goes back to the pool before any backoff: a retrying request
            // never pins one while it sleeps.
            drop(client);
            match res {
                Ok(v) => break Ok(v),
                Err(TxErr::Sec(e)) => break Err(e),
                Err(TxErr::Db(e)) if is_retryable(&e) && attempt < store.cfg.max_tx_retries => {
                    attempt += 1;
                    tracing::debug!(attempt, "retrying state store transaction");
                    store.backoff(attempt).await;
                }
                Err(TxErr::Db(e)) => break Err(db_error(e)),
            }
        }
    }};
}

/// Pool and transport settings of [`PgStore::connect_with_options`].
#[derive(Debug, Clone)]
pub struct PgConnectOptions {
    pub pool_size: usize,
    /// Longest wait for a free pooled connection.
    pub wait_timeout: Duration,
    /// Longest time to establish (or recycle-check) one connection; also the driver's
    /// connect timeout unless the URL sets one.
    pub create_timeout: Duration,
    /// Verifying TLS connector; `None` connects without TLS (and refuses a configuration
    /// with `sslmode=require`).
    pub tls: Option<tls::PgTls>,
}

impl PgConnectOptions {
    /// No TLS, 30 s pool wait, 10 s connect.
    pub fn new(pool_size: usize) -> PgConnectOptions {
        PgConnectOptions {
            pool_size,
            wait_timeout: Duration::from_secs(30),
            create_timeout: Duration::from_secs(10),
            tls: None,
        }
    }
}

/// PostgreSQL state store.
#[derive(Clone)]
pub struct PgStore {
    pool: Pool,
    cfg: StoreConfig,
}

impl std::fmt::Debug for PgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStore").finish_non_exhaustive()
    }
}

impl PgStore {
    /// Connect with a `postgres://` URL, apply pending migrations and return the store.
    pub async fn connect(url: &str, cfg: StoreConfig) -> StoreResult<PgStore> {
        Self::connect_with_pool_size(url, cfg, 16).await
    }

    pub async fn connect_with_pool_size(
        url: &str,
        cfg: StoreConfig,
        max_size: usize,
    ) -> StoreResult<PgStore> {
        let pg: tokio_postgres::Config = url
            .parse()
            .map_err(|_| SecError::invalid("invalid database url"))?;
        Self::connect_config(pg, cfg, max_size).await
    }

    /// Connect with a parsed driver configuration (no TLS, default pool timeouts). A
    /// configuration that requires TLS (`sslmode=require`) is refused; use
    /// [`Self::connect_with_options`] with a [`tls::PgTls`] connector for it.
    pub async fn connect_config(
        pg: tokio_postgres::Config,
        cfg: StoreConfig,
        max_size: usize,
    ) -> StoreResult<PgStore> {
        Self::connect_with_options(pg, cfg, PgConnectOptions::new(max_size)).await
    }

    /// Connect with a parsed driver configuration, an optional verifying TLS connector and
    /// bounded pool waits: a checkout that finds no free connection within
    /// `options.wait_timeout`, or a new connection that is not established within
    /// `options.create_timeout`, is `UNAVAILABLE` instead of waiting forever.
    pub async fn connect_with_options(
        mut pg: tokio_postgres::Config,
        cfg: StoreConfig,
        options: PgConnectOptions,
    ) -> StoreResult<PgStore> {
        let manager_config = ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        };
        if pg.get_connect_timeout().is_none() {
            pg.connect_timeout(options.create_timeout);
        }
        let mgr = match options.tls {
            Some(tls) => {
                pg.ssl_mode(tokio_postgres::config::SslMode::Require);
                Manager::from_config(pg, tls, manager_config)
            }
            None => {
                // Without a connector a URL that asks for TLS is refused, never downgraded to
                // plaintext; `prefer` (the driver default) connects without TLS.
                if pg.get_ssl_mode() == tokio_postgres::config::SslMode::Require {
                    return Err(SecError::invalid(
                        "the database URL asks for sslmode=require but no TLS connector is configured",
                    ));
                }
                pg.ssl_mode(tokio_postgres::config::SslMode::Disable);
                Manager::from_config(pg, NoTls, manager_config)
            }
        };
        let pool = Pool::builder(mgr)
            .max_size(options.pool_size)
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .wait_timeout(Some(options.wait_timeout))
            .create_timeout(Some(options.create_timeout))
            .recycle_timeout(Some(options.create_timeout))
            .build()
            .map_err(|_| SecError::invalid("invalid pool configuration"))?;
        let store = PgStore { pool, cfg };
        store.migrate().await?;
        Ok(store)
    }

    /// Use an existing pool (migrations are applied).
    pub async fn from_pool(pool: Pool, cfg: StoreConfig) -> StoreResult<PgStore> {
        let store = PgStore { pool, cfg };
        store.migrate().await?;
        Ok(store)
    }

    /// Apply pending migrations. Refuses a database migrated by a newer release; errors carry
    /// the server's explanation (startup only).
    pub async fn migrate(&self) -> StoreResult<usize> {
        let mut client = self.pool.get().await.map_err(|e| match e {
            deadpool_postgres::PoolError::Backend(e) => {
                migrate::startup_error("cannot connect to the state store", &e)
            }
            other => {
                tracing::error!(error = %other, "cannot connect to the state store");
                SecError::new(
                    sec_protocol::ErrorCode::Unavailable,
                    format!("cannot connect to the state store: {other}"),
                )
            }
        })?;
        migrate::migrate(&mut client).await
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    async fn client(&self) -> StoreResult<deadpool_postgres::Object> {
        self.pool.get().await.map_err(|_| {
            tracing::warn!("state store pool unavailable");
            err::unavailable("state store unavailable")
        })
    }

    /// Whether a new operation of `t` fits its quota (`TenantQuotas::max_retained_operations`).
    /// Read on its own, outside the serializable transaction of the operation: counting there
    /// would make every write of the tenant conflict with every other. The outer error is a
    /// store failure; the inner one is the quota's refusal, applied by the caller only if the
    /// request turns out to be new.
    async fn operation_quota(&self, t: &TenantId) -> StoreResult<StoreResult<()>> {
        let Some(max) = self.cfg.quotas.max_retained_operations else {
            return Ok(Ok(()));
        };
        let held: i64 = self
            .client()
            .await?
            .query_one(
                "SELECT coalesce(sum(retained_operations), 0)::bigint FROM collection_heads \
                 WHERE tenant_id = $1",
                &[&t.as_str()],
            )
            .await
            .map_err(db_error)?
            .get(0);
        Ok(logic::check_quota(
            u(held)?,
            Some(max),
            logic::OPERATION_QUOTA,
        ))
    }

    async fn backoff(&self, attempt: u32) {
        let jitter = u64::from(Uuid::new_v4().as_bytes()[0] % 8);
        let ms = (1u64 << attempt.min(6)) + jitter;
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    /// `now` bounded by the database clock (`expiry_now`) outside a transaction.
    async fn bounded_now(&self, now: u64) -> StoreResult<u64> {
        if self.cfg.max_clock_ahead_ms.is_none() {
            return Ok(now);
        }
        in_tx!(self, |tx| expiry_now(&tx, &self.cfg, now).await)
    }

    /// Expire due sessions of one collection in its own short transaction.
    async fn expire_coll(&self, t: &TenantId, c: &CollectionId, now: u64) -> StoreResult<u64> {
        in_tx!(self, |tx| {
            // The one lock order of every head transition: the collection row, then the head
            // row (`load_coll`). Taking the head row first here deadlocked against writers.
            match load_coll(&tx, t, c, true).await {
                Ok(_) => {}
                Err(TxErr::Sec(_)) => return Ok(0),
                Err(e) => return Err(e),
            }
            let now = expiry_now(&tx, &self.cfg, now).await?;
            let n = expire_due(&tx, t, c, now).await?;
            lift_stale_export_freeze(&tx, t, c, now).await?;
            Ok(n)
        })
    }

    /// Move a generation to `dropping` (`dropped == false`) or `dropped`. Only a droppable
    /// generation (`logic::droppable`) may be claimed; a generation already claimed may be
    /// marked dropped. Repeats are no-ops.
    async fn claim_drop(
        &self,
        t: &TenantId,
        c: &CollectionId,
        generation: u64,
        now: u64,
        dropped: bool,
    ) -> StoreResult<()> {
        in_tx!(self, |tx| {
            let s = load_coll(&tx, t, c, true).await?;
            let g = load_gen(&tx, t, c, generation)
                .await?
                .ok_or_else(|| err::not_found("projection generation not found"))?;
            let target = if dropped {
                ProjectionStatus::Dropped
            } else {
                ProjectionStatus::Dropping
            };
            if g.status == ProjectionStatus::Dropped || g.status == target {
                return Ok(());
            }
            if !(dropped && g.status == ProjectionStatus::Dropping) {
                let now = expiry_now(&tx, &self.cfg, now).await?;
                if !load_droppable(&tx, t, c, &s, now)
                    .await?
                    .iter()
                    .any(|d| d.generation == generation)
                {
                    return Err(TxErr::Sec(err::unavailable(
                        "projection generation is still in use",
                    )));
                }
            }
            set_gen_status(&tx, t, c, generation, target, now).await?;
            Ok(())
        })
    }

    /// Delete the versions superseded at or below `floor` by a version written after `done`
    /// (the floor of the last completed pass), `StoreConfig::version_gc_page` new versions per
    /// transaction, without the collection lock: concurrent writes only add versions above
    /// the floor, and reads below the floor are already refused. A tombstone left as the only
    /// version of its key goes too. When every page is done, `done` moves to `floor`; a pass
    /// cut short repeats the remaining range next time (deletes are idempotent). Returns
    /// `(deleted rows, transactions)`.
    async fn gc_versions_paged(
        &self,
        t: &TenantId,
        c: &CollectionId,
        kind: GcKind,
        done: u64,
        floor: u64,
    ) -> StoreResult<(u64, u64)> {
        if done >= floor {
            return Ok((0, 0));
        }
        let page = i64::from(self.cfg.version_gc_page.max(1));
        let (lo, hi) = (to_i64(done)?, to_i64(floor)?);
        let tn = t.as_str();
        let mut cursor = VersionCursor::start(lo);
        let (mut deleted, mut batches) = (0u64, 0u64);
        loop {
            let (n, next) = in_tx!(self, |tx| {
                let (n, next) = match kind {
                    GcKind::Records => gc_record_page(&tx, tn, c, lo, hi, &cursor, page).await?,
                    GcKind::Buckets => gc_bucket_page(&tx, tn, c, lo, hi, &cursor, page).await?,
                };
                Ok((n, next))
            })?;
            deleted += n;
            batches += 1;
            match next {
                Some(next) => cursor = next,
                None => break,
            }
        }
        let col = kind.done_column();
        in_tx!(self, |tx| {
            exec(
                &tx,
                &format!(
                    "UPDATE collection_heads SET {col} = GREATEST({col}, $3) \
                     WHERE tenant_id = $1 AND collection_id = $2"
                ),
                &[&tn, &c.0, &hi],
            )
            .await?;
            Ok(())
        })?;
        Ok((deleted, batches))
    }
}

/// Which versions a paged GC pass collects.
#[derive(Clone, Copy)]
enum GcKind {
    Records,
    Buckets,
}

impl GcKind {
    fn done_column(self) -> &'static str {
        match self {
            GcKind::Records => "record_gc_done",
            GcKind::Buckets => "bucket_gc_done",
        }
    }
}

/// Floor of the last completed version-GC pass.
async fn gc_done(tx: &Tx<'_>, t: &TenantId, c: &CollectionId, kind: GcKind) -> TxResult<u64> {
    let r = opt_row(
        tx,
        &format!(
            "SELECT {} FROM collection_heads WHERE tenant_id = $1 AND collection_id = $2",
            kind.done_column()
        ),
        &[&t.as_str(), &c.0],
    )
    .await?
    .ok_or_else(SecError::internal)?;
    Ok(u(r.get(0))?)
}

/// Keyset position in the new versions of a paged GC pass: `(version, key...)` of the last
/// version examined.
struct VersionCursor {
    version: i64,
    index: String,
    key: String,
    bucket: i64,
}

impl VersionCursor {
    fn start(done: i64) -> VersionCursor {
        VersionCursor {
            version: done,
            index: String::new(),
            key: String::new(),
            bucket: -1,
        }
    }
}

/// One page of record-version GC: up to `page` versions in `(lo, hi]` after `cur`, ordered by
/// `(data_generation, logical_id)` (index `records_generation`).
async fn gc_record_page(
    tx: &Tx<'_>,
    tn: &str,
    c: &CollectionId,
    lo: i64,
    hi: i64,
    cur: &VersionCursor,
    page: i64,
) -> TxResult<(u64, Option<VersionCursor>)> {
    let news = rows(
        tx,
        "SELECT logical_id, data_generation FROM records \
         WHERE tenant_id = $1 AND collection_id = $2 AND data_generation > $3 \
           AND data_generation <= $4 AND (data_generation, logical_id) > ($5, $6) \
         ORDER BY data_generation, logical_id LIMIT $7",
        &[&tn, &c.0, &lo, &hi, &cur.version, &cur.key, &page],
    )
    .await?;
    let ids: Vec<String> = news.iter().map(|r| r.get(0)).collect();
    let gens: Vec<i64> = news.iter().map(|r| r.get(1)).collect();
    if ids.is_empty() {
        return Ok((0, None));
    }
    // Older versions of every key that has a new version at or below the floor.
    let superseded = exec(
        tx,
        "DELETE FROM records r USING unnest($3::text[], $4::bigint[]) AS n(lid, g) \
         WHERE r.tenant_id = $1 AND r.collection_id = $2 AND r.logical_id = n.lid \
           AND r.data_generation < n.g",
        &[&tn, &c.0, &ids, &gens],
    )
    .await?;
    // A new tombstone that is now the only version of its key.
    let tombstones = exec(
        tx,
        "DELETE FROM records r USING unnest($3::text[], $4::bigint[]) AS n(lid, g) \
         WHERE r.tenant_id = $1 AND r.collection_id = $2 AND r.logical_id = n.lid \
           AND r.data_generation = n.g AND r.tombstone \
           AND NOT EXISTS (SELECT 1 FROM records o WHERE o.tenant_id = r.tenant_id \
             AND o.collection_id = r.collection_id AND o.logical_id = r.logical_id \
             AND o.data_generation <> r.data_generation)",
        &[&tn, &c.0, &ids, &gens],
    )
    .await?;
    let next = (i64::try_from(ids.len()).unwrap_or(i64::MAX) >= page).then(|| VersionCursor {
        version: gens[gens.len() - 1],
        key: ids[ids.len() - 1].clone(),
        ..VersionCursor::start(lo)
    });
    Ok((superseded + tombstones, next))
}

/// One page of bucket-version GC: up to `page` versions in `(lo, hi]` after `cur`, ordered by
/// `(write_revision, index_name, bucket_id)` (index `bucket_versions_revision`).
async fn gc_bucket_page(
    tx: &Tx<'_>,
    tn: &str,
    c: &CollectionId,
    lo: i64,
    hi: i64,
    cur: &VersionCursor,
    page: i64,
) -> TxResult<(u64, Option<VersionCursor>)> {
    let news = rows(
        tx,
        "SELECT index_name, bucket_id, write_revision FROM bucket_versions \
         WHERE tenant_id = $1 AND collection_id = $2 AND write_revision > $3 \
           AND write_revision <= $4 \
           AND (write_revision, index_name, bucket_id) > ($5, $6, $7) \
         ORDER BY write_revision, index_name, bucket_id LIMIT $8",
        &[
            &tn,
            &c.0,
            &lo,
            &hi,
            &cur.version,
            &cur.index,
            &cur.bucket,
            &page,
        ],
    )
    .await?;
    if news.is_empty() {
        return Ok((0, None));
    }
    let names: Vec<String> = news.iter().map(|r| r.get(0)).collect();
    let buckets: Vec<i64> = news.iter().map(|r| r.get(1)).collect();
    let revs: Vec<i64> = news.iter().map(|r| r.get(2)).collect();
    let deleted = exec(
        tx,
        "DELETE FROM bucket_versions b \
         USING unnest($3::text[], $4::bigint[], $5::bigint[]) AS n(ix, bid, rev) \
         WHERE b.tenant_id = $1 AND b.collection_id = $2 AND b.index_name = n.ix \
           AND b.bucket_id = n.bid AND b.write_revision < n.rev",
        &[&tn, &c.0, &names, &buckets, &revs],
    )
    .await?;
    let last = news.len() - 1;
    let next = (i64::try_from(news.len()).unwrap_or(i64::MAX) >= page).then(|| VersionCursor {
        version: revs[last],
        index: names[last].clone(),
        key: String::new(),
        bucket: buckets[last],
    });
    Ok((deleted, next))
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

async fn rows(tx: &Tx<'_>, sql: &str, p: &[&(dyn ToSql + Sync)]) -> Result<Vec<Row>, PgError> {
    let st = tx.prepare_cached(sql).await?;
    tx.query(&st, p).await
}

async fn opt_row(
    tx: &Tx<'_>,
    sql: &str,
    p: &[&(dyn ToSql + Sync)],
) -> Result<Option<Row>, PgError> {
    let st = tx.prepare_cached(sql).await?;
    tx.query_opt(&st, p).await
}

async fn exec(tx: &Tx<'_>, sql: &str, p: &[&(dyn ToSql + Sync)]) -> Result<u64, PgError> {
    let st = tx.prepare_cached(sql).await?;
    tx.execute(&st, p).await
}

fn u(v: i64) -> StoreResult<u64> {
    u64::try_from(v).map_err(|_| SecError::internal())
}

fn u32_of(v: i64) -> StoreResult<u32> {
    u32::try_from(v).map_err(|_| SecError::internal())
}

fn opt_digest(v: Option<Vec<u8>>) -> StoreResult<Option<Digest32>> {
    v.map(|b| codec::digest_from(&b)).transpose()
}

fn kind_cols(kind: &SessionKind) -> (&'static str, Option<Uuid>) {
    match kind {
        SessionKind::Genesis => ("genesis", None),
        SessionKind::Search => ("search", None),
        SessionKind::Recovery {
            original_session_id,
        } => ("recovery", Some(original_session_id.0)),
    }
}

fn parse_kind(kind: &str, orig: Option<Uuid>) -> StoreResult<SessionKind> {
    match (kind, orig) {
        ("genesis", None) => Ok(SessionKind::Genesis),
        ("search", None) => Ok(SessionKind::Search),
        ("recovery", Some(o)) => Ok(SessionKind::Recovery {
            original_session_id: SessionId(o),
        }),
        _ => Err(SecError::internal()),
    }
}

fn lease_cols(p: &LeasePurpose) -> (&'static str, Option<Uuid>, Option<i64>) {
    match p {
        LeasePurpose::Scan => ("scan", None, None),
        LeasePurpose::Export { export_id } => ("export", Some(export_id.0), None),
        LeasePurpose::Projection { generation } => ("projection", None, Some(*generation as i64)),
    }
}

// ---------------------------------------------------------------------------------------------
// Collection rows
// ---------------------------------------------------------------------------------------------

const COLL_SELECT: &str = "SELECT c.manifest, c.manifest_digest, c.policy_digest, c.status, \
     c.created_at_ms, h.incarnation_id, h.manifest_digest, h.data_generation, h.access_revision, \
     h.root_set, h.checkpoint_commitment, h.last_request_digest, h.head_signature, \
     h.lease_generation, h.fence, h.frozen_by_export, h.active_projection_generation, \
     h.record_gc_floor, h.bucket_gc_floor, h.acked_access_revision, c.origin_request_id, \
     c.deleted_at_ms, c.delete_request_id, c.purged_at_ms \
     FROM collections c JOIN collection_heads h \
       ON h.tenant_id = c.tenant_id AND h.collection_id = c.collection_id \
     WHERE c.tenant_id = $1 AND c.collection_id = $2";

async fn load_coll(tx: &Tx<'_>, t: &TenantId, c: &CollectionId, lock: bool) -> TxResult<CollState> {
    let sql = if lock {
        format!("{COLL_SELECT} FOR UPDATE")
    } else {
        COLL_SELECT.to_owned()
    };
    let row = opt_row(tx, &sql, &[&t.as_str(), &c.0])
        .await?
        .ok_or_else(|| err::not_found("collection not found"))?;
    Ok(coll_from_row(*c, &row)?)
}

fn coll_from_row(c: CollectionId, r: &Row) -> StoreResult<CollState> {
    let manifest: SignedManifest = codec::from_json(r.get(0))?;
    let head = StateHead {
        collection_id: c,
        incarnation_id: IncarnationId(r.get(5)),
        manifest_digest: codec::digest_from(&r.get::<_, Vec<u8>>(6))?,
        data_generation: u(r.get(7))?,
        access_revision: u(r.get(8))?,
        root_set: codec::from_json(r.get(9))?,
        client_checkpoint_commitment: opt_digest(r.get(10))?,
        last_request_digest: opt_digest(r.get(11))?,
    };
    let signature: Signature = codec::from_json(r.get(12))?;
    Ok(CollState {
        manifest,
        manifest_digest: codec::digest_from(&r.get::<_, Vec<u8>>(1))?,
        policy_digest: codec::digest_from(&r.get::<_, Vec<u8>>(2))?,
        status: parse_status(r.get(3))?,
        head: SignedStateHead { head, signature },
        meta: CollectionMeta {
            created_at_ms: u(r.get(4))?,
            lease_generation: u(r.get(13))?,
            fence: u(r.get(14))?,
            frozen_by_export: r.get::<_, Option<Uuid>>(15).map(ExportId),
            active_projection_generation: r.get::<_, Option<i64>>(16).map(u).transpose()?,
            record_gc_floor: u(r.get(17))?,
            bucket_gc_floor: u(r.get(18))?,
            acked_access_revision: u(r.get(19))?,
            origin_request_id: r
                .get::<_, Option<String>>(20)
                .map(RequestId::new)
                .transpose()
                .map_err(|_| SecError::internal())?,
            deleted_at_ms: r.get::<_, Option<i64>>(21).map(u).transpose()?,
            delete_request_id: r
                .get::<_, Option<String>>(22)
                .map(RequestId::new)
                .transpose()
                .map_err(|_| SecError::internal())?,
            purged_at_ms: r.get::<_, Option<i64>>(23).map(u).transpose()?,
        },
    })
}

/// Persist the mutable part of a collection (head, counters, status).
async fn save_coll(tx: &Tx<'_>, t: &TenantId, c: &CollectionId, s: &CollState) -> TxResult<()> {
    let h = s.head();
    let m = &s.meta;
    exec(
        tx,
        "UPDATE collection_heads SET manifest_digest = $3, data_generation = $4, \
         access_revision = $5, root_set = $6, checkpoint_commitment = $7, \
         last_request_digest = $8, head_signature = $9, lease_generation = $10, fence = $11, \
         frozen_by_export = $12, active_projection_generation = $13, record_gc_floor = $14, \
         bucket_gc_floor = $15, acked_access_revision = $16 \
         WHERE tenant_id = $1 AND collection_id = $2",
        &[
            &t.as_str(),
            &c.0,
            &h.manifest_digest.0.to_vec(),
            &to_i64(h.data_generation)?,
            &to_i64(h.access_revision)?,
            &codec::to_json(&h.root_set)?,
            &h.client_checkpoint_commitment.map(|d| d.0.to_vec()),
            &h.last_request_digest.map(|d| d.0.to_vec()),
            &codec::to_json(&s.head.signature)?,
            &to_i64(m.lease_generation)?,
            &to_i64(m.fence)?,
            &m.frozen_by_export.map(|e| e.0),
            &m.active_projection_generation.map(to_i64).transpose()?,
            &to_i64(m.record_gc_floor)?,
            &to_i64(m.bucket_gc_floor)?,
            &to_i64(m.acked_access_revision)?,
        ],
    )
    .await?;
    exec(
        tx,
        "UPDATE collections SET status = $3, manifest = $4, manifest_digest = $5, \
         policy_digest = $6, deleted_at_ms = $7, delete_request_id = $8, purged_at_ms = $9 \
         WHERE tenant_id = $1 AND collection_id = $2",
        &[
            &t.as_str(),
            &c.0,
            &status_str(s.status),
            &codec::to_json(&s.manifest)?,
            &s.manifest_digest.0.to_vec(),
            &s.policy_digest.0.to_vec(),
            &m.deleted_at_ms.map(to_i64).transpose()?,
            &m.delete_request_id.as_ref().map(|r| r.as_str()),
            &m.purged_at_ms.map(to_i64).transpose()?,
        ],
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------------

const SESSION_COLS: &str = "session_id, kind, original_session_id, owner_key_id, \
     lease_generation, fence, baseline_data_generation, baseline_access_revision, \
     baseline_roots, opened_at_ms, expires_at_ms, status, prepared_request_id, \
     prepared_request_digest, request_id, grant_digest, grant_expires_at_ms";

fn session_from_row(r: &Row) -> StoreResult<SessionRecord> {
    Ok(SessionRecord {
        session_id: SessionId(r.get(0)),
        kind: parse_kind(r.get(1), r.get(2))?,
        owner_key_id: KeyId::new(r.get::<_, String>(3)).map_err(|_| SecError::internal())?,
        lease_generation: u(r.get(4))?,
        fence: FenceToken(u(r.get(5))?),
        baseline_data_generation: u(r.get(6))?,
        baseline_access_revision: u(r.get(7))?,
        baseline_roots: codec::from_json(r.get(8))?,
        opened_at_ms: u(r.get(9))?,
        expires_at_ms: u(r.get(10))?,
        status: SessionStatus::parse(r.get(11)).ok_or_else(SecError::internal)?,
        windows: Vec::new(),
        prepared_request_id: r
            .get::<_, Option<String>>(12)
            .map(RequestId::new)
            .transpose()
            .map_err(|_| SecError::internal())?,
        prepared_request_digest: opt_digest(r.get(13))?,
        request_id: r
            .get::<_, Option<String>>(14)
            .map(RequestId::new)
            .transpose()
            .map_err(|_| SecError::internal())?,
        grant_digest: opt_digest(r.get(15))?,
        // NULL for sessions opened before migration 0005.
        grant_expires_at_ms: match r.get::<_, Option<i64>>(16) {
            Some(v) => u(v)?,
            None => u(r.get(10))?,
        },
    })
}

/// Load sessions matching `cond` (SQL over alias `s`, params from $3) with their windows.
/// Sessions of one collection matching `cond` (`$1` tenant, `$2` collection).
fn sessions_sql(cond: &str) -> String {
    format!(
        "SELECT {SESSION_COLS} FROM sessions s WHERE s.tenant_id = $1 AND s.collection_id = $2 \
         AND ({cond}) ORDER BY s.lease_generation"
    )
}

async fn load_sessions(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    cond: &str,
    extra: &[&(dyn ToSql + Sync)],
) -> TxResult<Vec<SessionRecord>> {
    let sql = sessions_sql(cond);
    let tname = t.as_str();
    let mut params: Vec<&(dyn ToSql + Sync)> = vec![&tname, &c.0];
    params.extend_from_slice(extra);
    let mut out = Vec::new();
    for r in rows(tx, &sql, &params).await? {
        out.push(session_from_row(&r)?);
    }
    if out.is_empty() {
        return Ok(out);
    }
    let ids: Vec<Uuid> = out.iter().map(|s| s.session_id.0).collect();
    let wrows = rows(
        tx,
        "SELECT session_id, seq, index_name, leaves, window_digest, replay, recorded_at_ms \
         FROM read_windows WHERE tenant_id = $1 AND collection_id = $2 AND session_id = ANY($3) \
         ORDER BY session_id, seq",
        &[&tname, &c.0, &ids],
    )
    .await?;
    let mut by_session: HashMap<Uuid, Vec<StoredWindow>> = HashMap::new();
    for r in wrows {
        let seq: i32 = r.get(1);
        by_session.entry(r.get(0)).or_default().push(StoredWindow {
            window: RecordedWindow {
                seq: u32::try_from(seq).map_err(|_| SecError::internal())?,
                index: IndexName::new(r.get::<_, String>(2)).map_err(|_| SecError::internal())?,
                leaves: codec::decode_leaves(&r.get::<_, Vec<u8>>(3))?,
                window_digest: codec::digest_from(&r.get::<_, Vec<u8>>(4))?,
            },
            replay: r.get(5),
            recorded_at_ms: u(r.get(6))?,
        });
    }
    for s in &mut out {
        s.windows = by_session.remove(&s.session_id.0).unwrap_or_default();
    }
    Ok(out)
}

async fn load_session(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    id: &SessionId,
) -> TxResult<SessionRecord> {
    load_sessions(tx, t, c, "s.session_id = $3", &[&id.0])
        .await?
        .pop()
        .ok_or_else(|| TxErr::Sec(err::not_found("session not found")))
}

async fn load_group(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    root: &SessionId,
) -> TxResult<Vec<SessionRecord>> {
    load_sessions(
        tx,
        t,
        c,
        "s.session_id = $3 OR s.original_session_id = $3",
        &[&root.0],
    )
    .await
}

async fn group_of(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    s: &SessionRecord,
) -> TxResult<Vec<SessionRecord>> {
    match &s.kind {
        SessionKind::Recovery {
            original_session_id,
        } => load_group(tx, t, c, original_session_id).await,
        _ => Ok(Vec::new()),
    }
}

/// SQL twin of `logic::is_unresolved_root_in` over alias `s`: an expired non-recovery session
/// whose group (itself or one of its recovery sessions) recorded a new window.
const UNRESOLVED_COND: &str = "s.status = 'expired' AND s.kind <> 'recovery' AND ( \
       EXISTS (SELECT 1 FROM read_windows w WHERE w.tenant_id = s.tenant_id \
         AND w.collection_id = s.collection_id AND w.session_id = s.session_id AND NOT w.replay) \
    OR EXISTS (SELECT 1 FROM sessions r JOIN read_windows w ON w.tenant_id = r.tenant_id \
         AND w.collection_id = r.collection_id AND w.session_id = r.session_id AND NOT w.replay \
         WHERE r.tenant_id = s.tenant_id AND r.collection_id = s.collection_id \
         AND r.original_session_id = s.session_id))";

/// Open sessions and unresolved roots (they pin their baselines).
async fn load_pinning(tx: &Tx<'_>, t: &TenantId, c: &CollectionId) -> TxResult<Vec<SessionRecord>> {
    load_sessions(
        tx,
        t,
        c,
        &format!("s.status = 'open' OR ({UNRESOLVED_COND})"),
        &[],
    )
    .await
}

async fn load_op(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    request_id: &RequestId,
) -> TxResult<Option<OperationRecord>> {
    let row = opt_row(
        tx,
        "SELECT request_id, request_digest, operation, status, session_id, receipt, \
         prepared_binding, acked, ack_checkpoint FROM operations \
         WHERE tenant_id = $1 AND collection_id = $2 AND request_id = $3",
        &[&t.as_str(), &c.0, &request_id.as_str()],
    )
    .await?;
    Ok(row.map(|r| op_from_row(&r)).transpose()?)
}

fn op_from_row(r: &Row) -> StoreResult<OperationRecord> {
    let receipt: Option<serde_json::Value> = r.get(5);
    let binding: Option<serde_json::Value> = r.get(6);
    Ok(OperationRecord {
        request_id: RequestId::new(r.get::<_, String>(0)).map_err(|_| SecError::internal())?,
        request_digest: codec::digest_from(&r.get::<_, Vec<u8>>(1))?,
        operation: Operation::parse(r.get(2)).ok_or_else(SecError::internal)?,
        status: parse_op_status(r.get(3))?,
        session_id: r.get::<_, Option<Uuid>>(4).map(SessionId),
        receipt: receipt.map(codec::from_json).transpose()?,
        prepared_binding: binding.map(codec::from_json).transpose()?,
        acked: r.get(7),
        ack_checkpoint: opt_digest(r.get(8))?,
    })
}

/// Insert or overwrite an operation row (prepared → committed keeps the same key). A row of
/// the same request id with another request digest is never overwritten: `ReplayConflict`
/// (`MemStore` refuses the same way), so a head change can never commit next to a stale
/// operation row.
async fn upsert_op(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    op: &OperationRecord,
    now: u64,
) -> TxResult<()> {
    let receipt = op.receipt.as_ref().map(codec::to_json).transpose()?;
    let binding = op
        .prepared_binding
        .as_ref()
        .map(codec::to_json)
        .transpose()?;
    let written = exec(
        tx,
        "INSERT INTO operations (tenant_id, collection_id, request_id, request_digest, operation, \
           status, session_id, receipt, prepared_binding, acked, ack_checkpoint, created_at_ms) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (tenant_id, collection_id, request_id) DO UPDATE SET \
           status = EXCLUDED.status, session_id = EXCLUDED.session_id, \
           receipt = EXCLUDED.receipt, prepared_binding = EXCLUDED.prepared_binding, \
           acked = EXCLUDED.acked, ack_checkpoint = EXCLUDED.ack_checkpoint \
         WHERE operations.request_digest = EXCLUDED.request_digest",
        &[
            &t.as_str(),
            &c.0,
            &op.request_id.as_str(),
            &op.request_digest.0.to_vec(),
            &op.operation.as_str(),
            &op_status_str(op.status),
            &op.session_id.map(|s| s.0),
            &receipt,
            &binding,
            &op.acked,
            &op.ack_checkpoint.map(|d| d.0.to_vec()),
            &to_i64(now)?,
        ],
    )
    .await?;
    if written == 0 {
        return Err(TxErr::Sec(err::replay(
            "request id reused with a different request",
        )));
    }
    Ok(())
}

async fn first_group_prepared(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    group: &[SessionRecord],
) -> TxResult<Option<OperationRecord>> {
    for s in group {
        if let Some(r) = &s.prepared_request_id
            && let Some(op) = load_op(tx, t, c, r).await?
        {
            return Ok(Some(op));
        }
    }
    Ok(None)
}

/// Clock for expiry decisions in this transaction: the caller's `now`, bounded by the
/// database clock plus `StoreConfig::max_clock_ahead_ms` (no bound configured: `now`).
async fn expiry_now(tx: &Tx<'_>, cfg: &StoreConfig, now: u64) -> TxResult<u64> {
    let Some(ahead) = cfg.max_clock_ahead_ms else {
        return Ok(now);
    };
    let db = db_clock_ms(tx).await?;
    let bound = db.saturating_add(ahead);
    if now > bound {
        warn_clock_ahead(now - db);
    }
    Ok(now.min(bound))
}

/// The database clock (`clock_timestamp()`) in Unix milliseconds.
async fn db_clock_ms(tx: &Tx<'_>) -> TxResult<u64> {
    let r = opt_row(
        tx,
        "SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint",
        &[],
    )
    .await?
    .ok_or_else(SecError::internal)?;
    Ok(u(r.get(0))?)
}

/// Log (at most once a minute per process) that this instance's clock runs ahead of the
/// database by more than the configured bound.
fn warn_clock_ahead(ahead_ms: u64) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let last = LAST.load(Ordering::Relaxed);
    if wall.saturating_sub(last) >= 60_000
        && LAST
            .compare_exchange(last, wall, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(
            ahead_ms,
            "this instance's clock is ahead of the database clock beyond the configured bound; \
             expiry decisions use the bound"
        );
    }
}

/// Expire every due session of a collection (design §5, spec §15). The caller holds the
/// collection lock (`load_coll(.., true)`).
async fn expire_due(tx: &Tx<'_>, t: &TenantId, c: &CollectionId, now: u64) -> TxResult<u64> {
    let now_i = to_i64(now)?;
    let due = load_sessions(
        tx,
        t,
        c,
        "s.status = 'open' AND s.expires_at_ms <= $3",
        &[&now_i],
    )
    .await?;
    for s in &due {
        let effect = logic::expiry_effect(s);
        exec(
            tx,
            "UPDATE sessions SET status = 'expired' \
             WHERE tenant_id = $1 AND collection_id = $2 AND session_id = $3",
            &[&t.as_str(), &c.0, &s.session_id.0],
        )
        .await?;
        // A frozen collection stays frozen; unresolved sessions are derived from the session
        // table when it is unfrozen.
        if effect.needs_recovery && !unresolved(tx, t, c).await?.is_empty() {
            exec(
                tx,
                "UPDATE collections SET status = 'recovery_required' \
                 WHERE tenant_id = $1 AND collection_id = $2 \
                 AND status NOT IN ('deleted', 'frozen')",
                &[&t.as_str(), &c.0],
            )
            .await?;
        }
        if effect.abort_prepared {
            exec(
                tx,
                "UPDATE operations SET status = 'aborted' WHERE tenant_id = $1 \
                 AND collection_id = $2 AND session_id = $3 AND status = 'prepared'",
                &[&t.as_str(), &c.0, &s.session_id.0],
            )
            .await?;
        }
        clear_staged(tx, t, c, &s.session_id).await?;
    }
    Ok(due.len() as u64)
}

async fn clear_staged(tx: &Tx<'_>, t: &TenantId, c: &CollectionId, s: &SessionId) -> TxResult<()> {
    for sql in [
        "DELETE FROM staged_buckets WHERE tenant_id = $1 AND collection_id = $2 AND session_id = $3",
        "DELETE FROM staged_chunks WHERE tenant_id = $1 AND collection_id = $2 AND session_id = $3",
    ] {
        exec(tx, sql, &[&t.as_str(), &c.0, &s.0]).await?;
    }
    Ok(())
}

async fn open_exists(tx: &Tx<'_>, t: &TenantId, c: &CollectionId) -> TxResult<bool> {
    Ok(open_session(tx, t, c).await?.is_some())
}

async fn open_session(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
) -> TxResult<Option<SessionRecord>> {
    Ok(load_sessions(tx, t, c, "s.status = 'open'", &[])
        .await?
        .pop())
}

async fn unresolved(tx: &Tx<'_>, t: &TenantId, c: &CollectionId) -> TxResult<Vec<SessionRecord>> {
    load_sessions(tx, t, c, UNRESOLVED_COND, &[]).await
}

/// Lift the freeze of an export that no longer runs (lease gone or expired): abort the export,
/// release its lease, clear the freeze and leave `frozen` (design §11).
async fn lift_stale_export_freeze(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    now: u64,
) -> TxResult<()> {
    let coll = match load_coll(tx, t, c, true).await {
        Ok(coll) => coll,
        Err(TxErr::Sec(_)) => return Ok(()),
        Err(e) => return Err(e),
    };
    let Some(e) = coll.meta.frozen_by_export else {
        return Ok(());
    };
    let pin = match load_export(tx, t, c, &coll, &e).await {
        Ok(p) => Some(p),
        Err(TxErr::Sec(_)) => None,
        Err(e) => return Err(e),
    };
    let lease = match &pin {
        Some(p) => load_lease(tx, t, c, p.lease_id, true).await?,
        None => None,
    };
    if !logic::export_freeze_is_stale(pin.as_ref(), lease.as_ref(), now) {
        return Ok(());
    }
    let now_i = to_i64(now)?;
    if let Some(p) = &pin
        && p.status == ExportStatus::Producing
    {
        exec(
            tx,
            "UPDATE exports SET status = 'aborted', finished_at_ms = $4 WHERE tenant_id = $1 \
             AND collection_id = $2 AND export_id = $3",
            &[&t.as_str(), &c.0, &e.0, &now_i],
        )
        .await?;
        exec(
            tx,
            "DELETE FROM read_leases WHERE tenant_id = $1 AND collection_id = $2 AND lease_id = $3",
            &[&t.as_str(), &c.0, &p.lease_id],
        )
        .await?;
    }
    exec(
        tx,
        "UPDATE collection_heads SET frozen_by_export = NULL WHERE tenant_id = $1 \
         AND collection_id = $2",
        &[&t.as_str(), &c.0],
    )
    .await?;
    exec(
        tx,
        "UPDATE collections SET status = 'active' WHERE tenant_id = $1 AND collection_id = $2 \
         AND status = 'frozen'",
        &[&t.as_str(), &c.0],
    )
    .await?;
    Ok(())
}

async fn set_session_status(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    s: &SessionId,
    status: SessionStatus,
) -> TxResult<()> {
    exec(
        tx,
        "UPDATE sessions SET status = $4 WHERE tenant_id = $1 AND collection_id = $2 \
         AND session_id = $3",
        &[&t.as_str(), &c.0, &s.0, &status.as_str()],
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Records and buckets
// ---------------------------------------------------------------------------------------------

fn record_from_row(r: &Row) -> StoreResult<Option<StoredRecord>> {
    let tombstone: bool = r.get(2);
    if tombstone {
        return Ok(None);
    }
    let public: Option<serde_json::Value> = r.get(3);
    let mut content = RecordContent {
        public: public
            .map(codec::from_json)
            .transpose()?
            .unwrap_or_default(),
        vector: r
            .get::<_, Option<Vec<u8>>>(4)
            .map(|b| codec::decode_vector(&b))
            .transpose()?,
        ..Default::default()
    };
    let sealed: Vec<u8> = r
        .get::<_, Option<Vec<u8>>>(5)
        .ok_or_else(SecError::internal)?;
    codec::decode_sealed(&sealed, &mut content)?;
    Ok(Some(StoredRecord {
        logical_id: LogicalId::new(r.get::<_, String>(0)).map_err(|_| SecError::internal())?,
        version_generation: u(r.get(1))?,
        content,
    }))
}

async fn scan_tx(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    g: u64,
    cursor: Option<&ScanCursor>,
    limit: u32,
) -> TxResult<ScanPage> {
    let after: Option<&str> = cursor.map(|c| c.after.as_str());
    let found = rows(
        tx,
        "SELECT logical_id, data_generation, tombstone, public_fields, vector, sealed FROM ( \
           SELECT DISTINCT ON (logical_id) logical_id, data_generation, tombstone, \
             public_fields, vector, sealed \
           FROM records WHERE tenant_id = $1 AND collection_id = $2 AND data_generation <= $3 \
             AND ($4::text IS NULL OR logical_id > $4::text COLLATE \"C\") \
           ORDER BY logical_id, data_generation DESC) v \
         WHERE NOT tombstone ORDER BY logical_id LIMIT $5",
        &[
            &t.as_str(),
            &c.0,
            &to_i64(g)?,
            &after,
            &(i64::from(limit) + 1),
        ],
    )
    .await?;
    let mut records = Vec::new();
    for r in &found {
        if let Some(rec) = record_from_row(r)? {
            records.push(rec);
        }
    }
    let more = records.len() > limit as usize;
    records.truncate(limit as usize);
    let next = if more {
        records.last().map(|r| ScanCursor {
            data_generation: g,
            after: r.logical_id.clone(),
        })
    } else {
        None
    };
    Ok(ScanPage {
        data_generation: g,
        records,
        next,
    })
}

fn bucket_from_row(r: &Row) -> StoreResult<StoredBucket> {
    Ok(StoredBucket {
        bucket_id: u(r.get(0))?,
        write_revision: u(r.get(1))?,
        ciphertext: r.get(2),
        node_hash: codec::digest_from(&r.get::<_, Vec<u8>>(3))?,
    })
}

async fn buckets_at(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    index: &IndexName,
    rev: u64,
    ids: &[u64],
    with_ciphertext: bool,
) -> TxResult<Vec<StoredBucket>> {
    let ids_i: Vec<i64> = ids.iter().map(|i| to_i64(*i)).collect::<StoreResult<_>>()?;
    let ct = if with_ciphertext {
        "ciphertext"
    } else {
        "''::bytea"
    };
    let sql = format!(
        "SELECT DISTINCT ON (bucket_id) bucket_id, write_revision, {ct}, node_hash \
         FROM bucket_versions WHERE tenant_id = $1 AND collection_id = $2 AND index_name = $3 \
           AND bucket_id = ANY($4) AND write_revision <= $5 \
         ORDER BY bucket_id, write_revision DESC"
    );
    let found = rows(
        tx,
        &sql,
        &[&t.as_str(), &c.0, &index.as_str(), &ids_i, &to_i64(rev)?],
    )
    .await?;
    found
        .iter()
        .map(|r| bucket_from_row(r).map_err(TxErr::Sec))
        .collect()
}

async fn insert_buckets(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    index: &IndexName,
    buckets: &[StoredBucket],
) -> TxResult<()> {
    for chunk in buckets.chunks(512) {
        let ids: Vec<i64> = chunk
            .iter()
            .map(|b| to_i64(b.bucket_id))
            .collect::<StoreResult<_>>()?;
        let revs: Vec<i64> = chunk
            .iter()
            .map(|b| to_i64(b.write_revision))
            .collect::<StoreResult<_>>()?;
        let cts: Vec<&[u8]> = chunk.iter().map(|b| b.ciphertext.as_slice()).collect();
        let hashes: Vec<&[u8]> = chunk.iter().map(|b| &b.node_hash.0[..]).collect();
        exec(
            tx,
            "INSERT INTO bucket_versions (tenant_id, collection_id, index_name, bucket_id, \
               write_revision, ciphertext, node_hash) \
             SELECT $1, $2, $3, b, w, ct, nh \
             FROM UNNEST($4::bigint[], $5::bigint[], $6::bytea[], $7::bytea[]) AS u(b, w, ct, nh)",
            &[
                &t.as_str(),
                &c.0,
                &index.as_str(),
                &ids,
                &revs,
                &cts,
                &hashes,
            ],
        )
        .await?;
    }
    Ok(())
}

async fn load_staged(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    s: &SessionId,
) -> TxResult<Vec<IndexedBucket>> {
    let found = rows(
        tx,
        "SELECT index_name, bucket_id, write_revision, ciphertext FROM staged_buckets \
         WHERE tenant_id = $1 AND collection_id = $2 AND session_id = $3 \
         ORDER BY index_name, bucket_id",
        &[&t.as_str(), &c.0, &s.0],
    )
    .await?;
    let mut out = Vec::with_capacity(found.len());
    for r in found {
        out.push(IndexedBucket {
            index: IndexName::new(r.get::<_, String>(0)).map_err(|_| SecError::internal())?,
            bucket: BucketWire {
                bucket_id: u(r.get(1))?,
                write_revision: u(r.get(2))?,
                ciphertext: r.get(3),
            },
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Leases, projections, exports
// ---------------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------------
// Owner request replay keys
// ---------------------------------------------------------------------------------------------

async fn load_owner_request(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    digest: &Digest32,
) -> TxResult<Option<logic::OwnerRecord>> {
    let Some(r) = opt_row(
        tx,
        "SELECT purpose, request_id, session_id, valid_until_ms FROM owner_requests \
         WHERE tenant_id = $1 AND collection_id = $2 AND request_digest = $3",
        &[&t.as_str(), &c.0, &digest.0.to_vec()],
    )
    .await?
    else {
        return Ok(None);
    };
    let use_ = match (r.get::<_, &str>(0), r.get::<_, Option<Uuid>>(2)) {
        ("open", Some(sid)) => logic::OwnerUse::Open(SessionId(sid)),
        ("abandon", None) => logic::OwnerUse::Abandon,
        _ => return Err(TxErr::Sec(SecError::internal())),
    };
    Ok(Some(logic::OwnerRecord {
        use_,
        request_id: RequestId::new(r.get::<_, String>(1)).map_err(|_| SecError::internal())?,
        valid_until_ms: u(r.get(3))?,
    }))
}

/// Move a session's lease to `(opened_at_ms, expires_at_ms)` (`logic::progress_lease`).
///
/// A session opened before migration 0005 has no `grant_expires_at_ms` (its grant carried the
/// lease end at that time); the first move pins it to the old lease end (the right-hand side
/// reads the row before the update), so the grant, and with it the recorded grant digest,
/// never changes on renewal.
async fn set_session_lease(
    tx: &Tx<'_>,
    tenant: &TenantId,
    collection: &CollectionId,
    session: &SessionId,
    (start, expires): (u64, u64),
) -> TxResult<()> {
    exec(
        tx,
        "UPDATE sessions SET grant_expires_at_ms = COALESCE(grant_expires_at_ms, expires_at_ms), \
         opened_at_ms = $4, expires_at_ms = $5 WHERE tenant_id = $1 \
         AND collection_id = $2 AND session_id = $3",
        &[
            &tenant.as_str(),
            &collection.0,
            &session.0,
            &to_i64(start)?,
            &to_i64(expires)?,
        ],
    )
    .await?;
    Ok(())
}

async fn abandon_request_id_taken(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    request_id: &RequestId,
) -> TxResult<bool> {
    Ok(opt_row(
        tx,
        "SELECT 1 FROM owner_requests WHERE tenant_id = $1 AND collection_id = $2 \
         AND purpose = 'abandon' AND request_id = $3",
        &[&t.as_str(), &c.0, &request_id.as_str()],
    )
    .await?
    .is_some())
}

/// Windows a consumed abandon revealed (empty for one consumed before migration 0006).
async fn load_abandon_windows(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    digest: &Digest32,
) -> TxResult<Vec<RecordedWindow>> {
    let r = opt_row(
        tx,
        "SELECT revealed_windows FROM owner_requests WHERE tenant_id = $1 \
         AND collection_id = $2 AND request_digest = $3",
        &[&t.as_str(), &c.0, &digest.0.to_vec()],
    )
    .await?;
    match r.and_then(|r| r.get::<_, Option<serde_json::Value>>(0)) {
        Some(v) => Ok(codec::from_json(v)?),
        None => Ok(Vec::new()),
    }
}

/// Record a consumed owner key (an existing row for the same digest is kept). `revealed`:
/// the windows an abandon revealed.
async fn insert_owner_request(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    r: &OwnerRequest,
    rec: &logic::OwnerRecord,
    revealed: Option<&Vec<RecordedWindow>>,
    now: u64,
) -> TxResult<()> {
    let revealed = revealed.map(codec::to_json).transpose()?;
    let (purpose, sid) = match &rec.use_ {
        logic::OwnerUse::Open(s) => ("open", Some(s.0)),
        logic::OwnerUse::Abandon => ("abandon", None),
    };
    exec(
        tx,
        "INSERT INTO owner_requests (tenant_id, collection_id, request_digest, purpose, \
           request_id, session_id, valid_until_ms, created_at_ms, revealed_windows) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (tenant_id, collection_id, request_digest) DO NOTHING",
        &[
            &t.as_str(),
            &c.0,
            &r.digest.0.to_vec(),
            &purpose,
            &rec.request_id.as_str(),
            &sid,
            &to_i64(r.valid_until_ms)?,
            &to_i64(now)?,
            &revealed,
        ],
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Leases, projections, exports (continued)
// ---------------------------------------------------------------------------------------------

const LEASE_COLS: &str = "lease_id, purpose, export_id, projection_generation, data_generation, \
     access_revision, expires_at_ms, released";

fn lease_from_row(t: &TenantId, c: &CollectionId, r: &Row) -> StoreResult<ReadLease> {
    let purpose = match (
        r.get::<_, &str>(1),
        r.get::<_, Option<Uuid>>(2),
        r.get::<_, Option<i64>>(3),
    ) {
        ("scan", None, None) => LeasePurpose::Scan,
        ("export", Some(e), None) => LeasePurpose::Export {
            export_id: ExportId(e),
        },
        ("projection", None, Some(g)) => LeasePurpose::Projection { generation: u(g)? },
        _ => return Err(SecError::internal()),
    };
    Ok(ReadLease {
        lease_id: r.get(0),
        tenant_id: t.clone(),
        collection_id: *c,
        purpose,
        data_generation: u(r.get(4))?,
        access_revision: u(r.get(5))?,
        expires_at_ms: u(r.get(6))?,
        released: r.get(7),
    })
}

/// Live leases of a collection. Released leases are deleted and expired ones are collected by
/// `gc_history`, so this reads only leases that still exist, through the
/// `read_leases_expiry` index: its cost does not grow with the number of searches ever run.
async fn load_leases(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    now: u64,
) -> TxResult<Vec<ReadLease>> {
    let sql = format!(
        "SELECT {LEASE_COLS} FROM read_leases WHERE tenant_id = $1 AND collection_id = $2 \
         AND expires_at_ms > $3 AND NOT released"
    );
    let found = rows(tx, &sql, &[&t.as_str(), &c.0, &to_i64(now)?]).await?;
    found
        .iter()
        .map(|r| lease_from_row(t, c, r).map_err(TxErr::Sec))
        .collect()
}

async fn load_lease(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    id: Uuid,
    lock: bool,
) -> TxResult<Option<ReadLease>> {
    let sql = format!(
        "SELECT {LEASE_COLS} FROM read_leases WHERE tenant_id = $1 AND collection_id = $2 \
         AND lease_id = $3{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    Ok(opt_row(tx, &sql, &[&t.as_str(), &c.0, &id])
        .await?
        .map(|r| lease_from_row(t, c, &r))
        .transpose()?)
}

async fn insert_lease(tx: &Tx<'_>, l: &ReadLease) -> TxResult<()> {
    let (purpose, export_id, generation) = lease_cols(&l.purpose);
    exec(
        tx,
        "INSERT INTO read_leases (tenant_id, collection_id, lease_id, purpose, export_id, \
           projection_generation, data_generation, access_revision, expires_at_ms, released) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, false)",
        &[
            &l.tenant_id.as_str(),
            &l.collection_id.0,
            &l.lease_id,
            &purpose,
            &export_id,
            &generation,
            &to_i64(l.data_generation)?,
            &to_i64(l.access_revision)?,
            &to_i64(l.expires_at_ms)?,
        ],
    )
    .await?;
    Ok(())
}

fn gen_from_row(r: &Row) -> StoreResult<ProjectionGeneration> {
    Ok(ProjectionGeneration {
        generation: u(r.get(0))?,
        source_revision: u(r.get(1))?,
        status: ProjectionStatus::parse(r.get(2)).ok_or_else(SecError::internal)?,
        point_count: r.get::<_, Option<i64>>(3).map(u).transpose()?,
        created_at_ms: u(r.get(4))?,
    })
}

async fn load_gens(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
) -> TxResult<Vec<ProjectionGeneration>> {
    let found = rows(tx, LIVE_GENS_SQL, &[&t.as_str(), &c.0]).await?;
    found
        .iter()
        .map(|r| gen_from_row(r).map_err(TxErr::Sec))
        .collect()
}

/// Tables purged with a deleted collection, children before their parents. `collections` and
/// `collection_heads` stay as the tombstone.
const PURGE_TABLES: [&str; 15] = [
    "record_owner_marks",
    "read_windows",
    "staged_buckets",
    "staged_chunks",
    "sessions",
    "records",
    "bucket_versions",
    "operations",
    "outbox",
    "read_leases",
    "exports",
    "owner_requests",
    "single_use_keys",
    "ckks_query_usage",
    "projection_generations",
];

/// Delete a collection loaded under its lock (`logic::plan_delete`): mark it deleted, revoke
/// its read leases and claim every live projection generation for dropping, in the caller's
/// transaction. Returns the generations still to drop from Qdrant.
async fn delete_coll(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    s: &mut CollState,
    request_id: Option<&RequestId>,
    now: u64,
) -> TxResult<DeleteOutcome> {
    let replayed = logic::plan_delete(s, request_id)?;
    if !replayed {
        logic::apply_delete(s, request_id, now);
        save_coll(tx, t, c, s).await?;
        exec(
            tx,
            "DELETE FROM read_leases WHERE tenant_id = $1 AND collection_id = $2",
            &[&t.as_str(), &c.0],
        )
        .await?;
        exec(
            tx,
            "UPDATE projection_generations SET status = 'dropping' \
             WHERE tenant_id = $1 AND collection_id = $2 AND status <> 'dropped'",
            &[&t.as_str(), &c.0],
        )
        .await?;
    }
    let pending = rows(
        tx,
        "SELECT generation FROM projection_generations \
         WHERE tenant_id = $1 AND collection_id = $2 AND status = 'dropping' \
         ORDER BY generation",
        &[&t.as_str(), &c.0],
    )
    .await?;
    Ok(DeleteOutcome {
        status: s.status,
        replayed,
        pending_generations: pending
            .iter()
            .map(|r| u(r.get(0)))
            .collect::<StoreResult<_>>()?,
    })
}

/// Live generations (`projection_generations_live` index): dropped rows are history.
const LIVE_GENS_SQL: &str = "SELECT generation, source_revision, status, point_count, \
     created_at_ms FROM projection_generations WHERE tenant_id = $1 AND collection_id = $2 \
       AND status <> 'dropped' ORDER BY generation";

const GEN_BY_KEY_SQL: &str = "SELECT generation, source_revision, status, point_count, \
     created_at_ms FROM projection_generations WHERE tenant_id = $1 AND collection_id = $2 \
       AND generation = $3";

/// One generation by key (any status, dropped included).
async fn load_gen(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    g: u64,
) -> TxResult<Option<ProjectionGeneration>> {
    Ok(
        opt_row(tx, GEN_BY_KEY_SQL, &[&t.as_str(), &c.0, &to_i64(g)?])
            .await?
            .map(|r| gen_from_row(&r))
            .transpose()?,
    )
}

/// Generations that may be claimed for dropping (`logic::droppable`), from live rows only.
async fn load_droppable(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    s: &CollState,
    now: u64,
) -> TxResult<Vec<ProjectionGeneration>> {
    let gens = load_gens(tx, t, c).await?;
    let leases = load_leases(tx, t, c, now).await?;
    Ok(logic::droppable(
        &gens,
        s.meta.active_projection_generation,
        &leases,
        now,
    ))
}

async fn set_gen_status(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    g: u64,
    status: ProjectionStatus,
    now: u64,
) -> TxResult<()> {
    exec(
        tx,
        "UPDATE projection_generations SET status = $4, \
           activated_at_ms = CASE WHEN $4 = 'active' THEN $5 ELSE activated_at_ms END, \
           retired_at_ms = CASE WHEN $4 = 'retired' THEN $5 ELSE retired_at_ms END \
         WHERE tenant_id = $1 AND collection_id = $2 AND generation = $3",
        &[
            &t.as_str(),
            &c.0,
            &to_i64(g)?,
            &status.as_str(),
            &to_i64(now)?,
        ],
    )
    .await?;
    Ok(())
}

async fn load_export(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    coll: &CollState,
    id: &ExportId,
) -> TxResult<ExportPin> {
    let r = opt_row(
        tx,
        "SELECT status, data_generation, access_revision, root_set, checkpoint_commitment, \
           lease_id, freezes_sessions, created_at_ms, request_id, request_digest, \
           manifest_digest \
         FROM exports WHERE tenant_id = $1 AND collection_id = $2 AND export_id = $3",
        &[&t.as_str(), &c.0, &id.0],
    )
    .await?
    .ok_or_else(|| err::not_found("export not found"))?;
    let root_set: Vec<RootEntry> = codec::from_json(r.get(3))?;
    let request = match (r.get::<_, Option<String>>(8), opt_digest(r.get(9))?) {
        (Some(id), Some(d)) => Some((RequestId::new(id).map_err(|_| SecError::internal())?, d)),
        _ => None,
    };
    Ok(ExportPin {
        export_id: *id,
        tenant_id: t.clone(),
        collection_id: *c,
        incarnation_id: coll.head().incarnation_id,
        manifest: coll.manifest.clone(),
        data_generation: u(r.get(1))?,
        access_revision: u(r.get(2))?,
        root_set,
        checkpoint_commitment: opt_digest(r.get(4))?,
        lease_id: r.get(5),
        freezes_sessions: r.get(6),
        status: ExportStatus::parse(r.get(0)).ok_or_else(SecError::internal)?,
        created_at_ms: u(r.get(7))?,
        request,
        manifest_digest: opt_digest(r.get(10))?,
    })
}

/// Exports of `t` being produced under a live lease.
async fn producing_exports(tx: &Tx<'_>, t: &TenantId, now: u64) -> TxResult<u64> {
    let r = opt_row(
        tx,
        "SELECT count(*) FROM exports e JOIN read_leases l ON l.tenant_id = e.tenant_id \
           AND l.collection_id = e.collection_id AND l.lease_id = e.lease_id \
         WHERE e.tenant_id = $1 AND e.status = 'producing' AND NOT l.released \
           AND l.expires_at_ms > $2",
        &[&t.as_str(), &to_i64(now)?],
    )
    .await?;
    Ok(u(r.map_or(0, |r| r.get(0)))?)
}

/// Consume a single-use key (`logic::check_single_use`): both stores accept it once until its
/// window ends. A concurrent use of the same key waits on the primary key and then sees this
/// one.
async fn consume_single_use(
    tx: &Tx<'_>,
    t: &TenantId,
    c: &CollectionId,
    kind: SingleUseKind,
    k: &SingleUseKey,
    same_ok: bool,
    now: u64,
) -> TxResult<()> {
    let stored = opt_row(
        tx,
        "SELECT request_digest, valid_until_ms FROM single_use_keys WHERE tenant_id = $1 \
         AND collection_id = $2 AND kind = $3 AND key = $4 FOR UPDATE",
        &[&t.as_str(), &c.0, &kind.as_str(), &k.key],
    )
    .await?
    .map(|r| Ok::<_, SecError>((codec::digest_from(&r.get::<_, Vec<u8>>(0))?, u(r.get(1))?)))
    .transpose()?;
    logic::check_single_use(stored, k, same_ok, now)?;
    exec(
        tx,
        "INSERT INTO single_use_keys (tenant_id, collection_id, kind, key, request_digest, \
           valid_until_ms) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (tenant_id, collection_id, kind, key) DO UPDATE SET \
           request_digest = EXCLUDED.request_digest, valid_until_ms = EXCLUDED.valid_until_ms",
        &[
            &t.as_str(),
            &c.0,
            &kind.as_str(),
            &k.key,
            &k.digest.0.to_vec(),
            &to_i64(k.valid_until_ms)?,
        ],
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// StateStore
// ---------------------------------------------------------------------------------------------

#[async_trait]
impl StateStore for PgStore {
    async fn create_collection(&self, input: CreateCollectionInput) -> StoreResult<CollectionView> {
        let state = logic::plan_create(&input)?;
        let m = &input.manifest.manifest;
        let t = &m.tenant_id;
        let c = &m.collection_id;
        let manifest_json = codec::to_json(&input.manifest)?;
        let now = to_i64(input.now_ms)?;
        in_tx!(self, |tx| {
            if opt_row(
                &tx,
                "SELECT 1 FROM collections WHERE tenant_id = $1 AND collection_id = $2",
                &[&t.as_str(), &c.0],
            )
            .await?
            .is_some()
            {
                return Err(TxErr::Sec(err::exists("collection already exists")));
            }
            // Collection ids are global (Qdrant names and point ids derive from them).
            if opt_row(
                &tx,
                "SELECT 1 FROM collections WHERE collection_id = $1",
                &[&c.0],
            )
            .await?
            .is_some()
            {
                return Err(TxErr::Sec(err::exists("collection id is already in use")));
            }
            if self.cfg.quotas.max_collections.is_some() {
                let held = opt_row(
                    &tx,
                    "SELECT count(*) FROM collections WHERE tenant_id = $1 \
                     AND purged_at_ms IS NULL",
                    &[&t.as_str()],
                )
                .await?;
                logic::check_quota(
                    u(held.map_or(0, |r| r.get(0)))?,
                    self.cfg.quotas.max_collections,
                    logic::COLLECTION_QUOTA,
                )?;
            }
            let origin = input.origin_request_id.as_ref().map(|r| r.as_str());
            exec(
                &tx,
                "INSERT INTO collections (tenant_id, collection_id, incarnation_id, profile, \
                   manifest, manifest_digest, policy_digest, status, created_at_ms, \
                   origin_request_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9)",
                &[
                    &t.as_str(),
                    &c.0,
                    &m.incarnation_id.0,
                    &m.profile.as_str(),
                    &manifest_json,
                    &state.manifest_digest.0.to_vec(),
                    &state.policy_digest.0.to_vec(),
                    &now,
                    &origin,
                ],
            )
            .await?;
            exec(
                &tx,
                "INSERT INTO collection_heads (tenant_id, collection_id, incarnation_id, \
                   manifest_digest, data_generation, access_revision, root_set, head_signature) \
                 VALUES ($1, $2, $3, $4, 0, 0, '[]'::jsonb, $5)",
                &[
                    &t.as_str(),
                    &c.0,
                    &m.incarnation_id.0,
                    &state.manifest_digest.0.to_vec(),
                    &codec::to_json(&state.head.signature)?,
                ],
            )
            .await?;
            save_coll(&tx, t, c, &state).await?;
            Ok(state.view())
        })
    }

    async fn get_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<CollectionView> {
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            c.not_deleted()?;
            Ok(c.view())
        })
    }

    async fn get_collection_meta(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<CollectionMeta> {
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            c.not_deleted()?;
            Ok(c.meta)
        })
    }

    async fn find_collections_by_name(
        &self,
        tenant: &TenantId,
        display_name: &str,
    ) -> StoreResult<Vec<CollectionId>> {
        in_tx!(self, |tx| {
            let found = rows(
                &tx,
                "SELECT collection_id FROM collections WHERE tenant_id = $1 \
                   AND status <> 'deleted' AND manifest->'manifest'->>'display_name' = $2 \
                 ORDER BY collection_id",
                &[&tenant.as_str(), &display_name],
            )
            .await?;
            Ok(found.iter().map(|r| CollectionId(r.get(0))).collect())
        })
    }

    async fn set_collection_status(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        status: CollectionStatus,
        now_ms: u64,
    ) -> StoreResult<CollectionView> {
        self.expire_coll(tenant, collection, now_ms).await?;
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            if status == CollectionStatus::Deleted {
                c.not_deleted()?;
                delete_coll(&tx, tenant, collection, &mut c, None, now_ms).await?;
                return Ok(c.view());
            }
            let has_unresolved = !unresolved(&tx, tenant, collection).await?.is_empty();
            c.status = logic::plan_set_status(&c, status, has_unresolved)?;
            save_coll(&tx, tenant, collection, &c).await?;
            Ok(c.view())
        })
    }

    async fn delete_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_id: &RequestId,
        now_ms: u64,
    ) -> StoreResult<DeleteOutcome> {
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            delete_coll(&tx, tenant, collection, &mut c, Some(request_id), now_ms).await
        })
    }

    async fn list_deleted_collections(
        &self,
        after: Option<CollectionKey>,
        limit: u32,
    ) -> StoreResult<Vec<CollectionKey>> {
        let (at, ac) = match &after {
            Some(k) => (Some(k.tenant_id.as_str()), Some(k.collection_id.0)),
            None => (None, None),
        };
        in_tx!(self, |tx| {
            let found = rows(
                &tx,
                "SELECT tenant_id, collection_id FROM collections \
                 WHERE status = 'deleted' AND purged_at_ms IS NULL \
                   AND ($1::text IS NULL OR (tenant_id COLLATE \"C\", collection_id) \
                        > ($1::text COLLATE \"C\", $2::uuid)) \
                 ORDER BY tenant_id COLLATE \"C\", collection_id LIMIT $3",
                &[&at, &ac, &i64::from(limit)],
            )
            .await?;
            let mut out = Vec::with_capacity(found.len());
            for r in found {
                out.push(CollectionKey {
                    tenant_id: TenantId::new(r.get::<_, String>(0))
                        .map_err(|_| SecError::internal())?,
                    collection_id: CollectionId(r.get(1)),
                });
            }
            Ok(out)
        })
    }

    async fn purge_deleted_collection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        retention: Retention,
        now_ms: u64,
    ) -> StoreResult<PurgeReport> {
        let page = i64::from(self.cfg.version_gc_page.max(1));
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            if c.meta.purged_at_ms.is_some() {
                return Ok(PurgeReport {
                    rows: 0,
                    purged: true,
                });
            }
            let now = expiry_now(&tx, &self.cfg, now_ms).await?;
            let live = opt_row(
                &tx,
                "SELECT count(*) FROM projection_generations \
                 WHERE tenant_id = $1 AND collection_id = $2 AND status <> 'dropped'",
                &[&tenant.as_str(), &collection.0],
            )
            .await?
            .map(|r| r.get::<_, i64>(0))
            .unwrap_or(0);
            if !logic::purge_due(
                &c,
                usize::try_from(live).unwrap_or(usize::MAX),
                &retention,
                now,
            ) {
                return Ok(PurgeReport::default());
            }
            // One page per table per transaction, children before their parents; the
            // collection is deleted, so nothing adds rows meanwhile.
            let mut deleted = 0u64;
            for table in PURGE_TABLES {
                let sql = format!(
                    "DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} \
                     WHERE tenant_id = $1 AND collection_id = $2 LIMIT $3)"
                );
                let n = exec(&tx, &sql, &[&tenant.as_str(), &collection.0, &page]).await?;
                deleted += n;
                if n >= page as u64 {
                    return Ok(PurgeReport {
                        rows: deleted,
                        purged: false,
                    });
                }
            }
            c.meta.purged_at_ms = Some(now);
            save_coll(&tx, tenant, collection, &c).await?;
            Ok(PurgeReport {
                rows: deleted,
                purged: true,
            })
        })
    }

    async fn write_records(
        &self,
        op: WriteOp,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt> {
        let t = &op.tenant_id;
        let cid = &op.collection_id;
        // Encode outside the transaction: retries replay the same bytes.
        let mut encoded = Vec::with_capacity(op.mutations.len());
        for m in &op.mutations {
            match m {
                RecordMutation::Put {
                    logical_id,
                    content,
                } => encoded.push((
                    logical_id.as_str(),
                    false,
                    Some(codec::to_json(&content.public)?),
                    content.vector.as_ref().map(|v| codec::encode_vector(v)),
                    Some(codec::encode_sealed(content)),
                )),
                RecordMutation::Delete { logical_id } => {
                    encoded.push((logical_id.as_str(), true, None, None, None))
                }
            }
        }
        let now = to_i64(op.now_ms)?;
        // Logical ids whose new version carries an owner record version (client_ckks_storage).
        let versioned: Vec<&str> = op
            .mutations
            .iter()
            .filter_map(|m| match m {
                RecordMutation::Put {
                    logical_id,
                    content,
                } if content.owner_version.is_some() => Some(logical_id.as_str()),
                _ => None,
            })
            .collect();
        let quota = self.operation_quota(t).await?;
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, t, cid, true).await?;
            let existing = load_op(&tx, t, cid, &op.request_id).await?;
            match logic::check_existing(existing.as_ref(), &op.request_digest)? {
                Existing::Committed(r) => return Ok(*r),
                Existing::Prepared => {
                    return Err(TxErr::Sec(err::pending("operation outcome is pending")));
                }
                Existing::None => {}
            }
            quota.clone()?;
            let plan = logic::plan_write(&c, &op, signer)?;
            if let Some(n) = &op.nonce {
                consume_single_use(&tx, t, cid, SingleUseKind::RequestNonce, n, true, op.now_ms)
                    .await?;
            }
            if !versioned.is_empty() {
                let marks = rows(
                    &tx,
                    "SELECT logical_id, owner_version FROM record_owner_marks \
                     WHERE tenant_id = $1 AND collection_id = $2 AND logical_id = ANY($3::text[])",
                    &[&t.as_str(), &cid.0, &versioned],
                )
                .await?
                .iter()
                .map(|r| {
                    let id =
                        LogicalId::new(r.get::<_, String>(0)).map_err(|_| SecError::internal())?;
                    Ok((id, logic::owner_mark_from_i64(r.get(1))))
                })
                .collect::<StoreResult<BTreeMap<_, _>>>()?;
                let new = logic::plan_owner_marks(&marks, &op.mutations)?;
                let ids: Vec<&str> = new.iter().map(|(id, _)| id.as_str()).collect();
                let versions: Vec<i64> = new
                    .iter()
                    .map(|(_, v)| logic::owner_mark_to_i64(*v))
                    .collect();
                exec(
                    &tx,
                    "INSERT INTO record_owner_marks \
                       (tenant_id, collection_id, logical_id, owner_version) \
                     SELECT $1, $2, n.lid, n.v FROM unnest($3::text[], $4::bigint[]) AS n(lid, v) \
                     ON CONFLICT (tenant_id, collection_id, logical_id) DO UPDATE \
                       SET owner_version = GREATEST(record_owner_marks.owner_version, \
                         EXCLUDED.owner_version)",
                    &[&t.as_str(), &cid.0, &ids, &versions],
                )
                .await?;
            }
            let g = to_i64(plan.new_generation)?;
            for (id, tomb, public, vector, sealed) in &encoded {
                exec(
                    &tx,
                    "INSERT INTO records (tenant_id, collection_id, logical_id, data_generation, \
                       tombstone, public_fields, vector, sealed) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    &[&t.as_str(), &cid.0, id, &g, tomb, public, vector, sealed],
                )
                .await?;
            }
            c.head = plan.new_head.clone();
            save_coll(&tx, t, cid, &c).await?;
            upsert_op(&tx, t, cid, &plan.op, op.now_ms).await?;
            if let Some(kind) = plan.outbox {
                exec(
                    &tx,
                    "INSERT INTO outbox (tenant_id, collection_id, kind, status, created_at_ms) \
                     VALUES ($1, $2, $3, 'pending', $4)",
                    &[&t.as_str(), &cid.0, &codec::to_json(&kind)?, &now],
                )
                .await?;
            }
            Ok(plan.receipt)
        })
    }

    async fn reserve_queries(&self, input: ReserveQueriesInput) -> StoreResult<()> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        in_tx!(self, |tx| {
            load_coll(&tx, t, cid, false).await?.not_deleted()?;
            if let Some(b) = &input.budget {
                let usage = opt_row(
                    &tx,
                    "SELECT window_start_ms, used FROM ckks_query_usage WHERE tenant_id = $1 \
                     AND collection_id = $2 FOR UPDATE",
                    &[&t.as_str(), &cid.0],
                )
                .await?
                .map(|r| Ok::<_, SecError>((u(r.get(0))?, u(r.get(1))?)))
                .transpose()?;
                let (start, used) =
                    logic::plan_query_charge(usage, input.queries, b, input.now_ms)?;
                exec(
                    &tx,
                    "INSERT INTO ckks_query_usage (tenant_id, collection_id, window_start_ms, \
                       used) VALUES ($1, $2, $3, $4) \
                     ON CONFLICT (tenant_id, collection_id) DO UPDATE SET \
                       window_start_ms = EXCLUDED.window_start_ms, used = EXCLUDED.used",
                    &[&t.as_str(), &cid.0, &to_i64(start)?, &to_i64(used)?],
                )
                .await?;
            }
            for k in &input.signed {
                consume_single_use(
                    &tx,
                    t,
                    cid,
                    SingleUseKind::CkksQuery,
                    k,
                    false,
                    input.now_ms,
                )
                .await?;
            }
            Ok(())
        })
    }

    async fn scan_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        data_generation: u64,
        cursor: Option<ScanCursor>,
        limit: u32,
    ) -> StoreResult<ScanPage> {
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            logic::check_scan_args(
                &c,
                data_generation,
                cursor.as_ref(),
                limit,
                self.cfg.max_scan_limit,
            )?;
            scan_tx(
                &tx,
                tenant,
                collection,
                data_generation,
                cursor.as_ref(),
                limit,
            )
            .await
        })
    }

    async fn get_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        ids: &[LogicalId],
        data_generation: Option<u64>,
    ) -> StoreResult<RecordLookup> {
        if ids.len() > self.cfg.max_scan_limit as usize {
            return Err(err::limit("too many ids"));
        }
        let names: Vec<&str> = ids.iter().map(|i| i.as_str()).collect();
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            c.not_deleted()?;
            let g = data_generation.unwrap_or(c.head().data_generation);
            c.check_record_generation(g)?;
            let found = rows(
                &tx,
                "SELECT DISTINCT ON (logical_id) logical_id, data_generation, tombstone, \
                   public_fields, vector, sealed \
                 FROM records WHERE tenant_id = $1 AND collection_id = $2 \
                   AND logical_id = ANY($3::text[]) AND data_generation <= $4 \
                 ORDER BY logical_id, data_generation DESC",
                &[&tenant.as_str(), &collection.0, &names, &to_i64(g)?],
            )
            .await?;
            let mut by_id = BTreeMap::new();
            for r in &found {
                if let Some(rec) = record_from_row(r)? {
                    by_id.insert(rec.logical_id.clone(), rec);
                }
            }
            let mut out = RecordLookup {
                data_generation: g,
                found: Vec::new(),
                missing: Vec::new(),
            };
            for id in ids {
                match by_id.get(id) {
                    Some(r) => out.found.push(r.clone()),
                    None => out.missing.push(id.clone()),
                }
            }
            Ok(out)
        })
    }

    async fn acquire_read_lease(&self, input: AcquireLeaseInput) -> StoreResult<ReadLease> {
        in_tx!(self, |tx| {
            let c = load_coll(&tx, &input.tenant_id, &input.collection_id, true).await?;
            if let LeasePurpose::Projection { generation } = input.purpose {
                let g = load_gen(&tx, &input.tenant_id, &input.collection_id, generation).await?;
                logic::check_projection_leasable(g.map(|g| g.status))?;
            }
            let lease = logic::plan_lease(&c, &input, &self.cfg)?;
            insert_lease(&tx, &lease).await?;
            Ok(lease)
        })
    }

    async fn renew_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
        ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<ReadLease> {
        in_tx!(self, |tx| {
            let l = load_lease(&tx, tenant, collection, lease_id, true)
                .await?
                .ok_or_else(|| err::fenced("read lease is not live"))?;
            let renewed = logic::plan_renew(&l, ttl_ms, now_ms, &self.cfg)?;
            exec(
                &tx,
                "UPDATE read_leases SET expires_at_ms = $4 WHERE tenant_id = $1 \
                 AND collection_id = $2 AND lease_id = $3",
                &[
                    &tenant.as_str(),
                    &collection.0,
                    &lease_id,
                    &to_i64(renewed.expires_at_ms)?,
                ],
            )
            .await?;
            Ok(renewed)
        })
    }

    async fn release_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
    ) -> StoreResult<()> {
        in_tx!(self, |tx| {
            let n = exec(
                &tx,
                "DELETE FROM read_leases WHERE tenant_id = $1 AND collection_id = $2 \
                 AND lease_id = $3",
                &[&tenant.as_str(), &collection.0, &lease_id],
            )
            .await?;
            if n == 0 {
                return Err(TxErr::Sec(err::not_found("lease not found")));
            }
            Ok(())
        })
    }

    async fn check_read_lease(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        lease_id: Uuid,
        now_ms: u64,
    ) -> StoreResult<ReadLease> {
        in_tx!(self, |tx| {
            let l = load_lease(&tx, tenant, collection, lease_id, false)
                .await?
                .ok_or_else(|| err::fenced("read lease is not live"))?;
            if !l.is_live(now_ms) {
                return Err(TxErr::Sec(err::fenced("read lease expired")));
            }
            Ok(l)
        })
    }

    async fn gc_record_versions(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<GcReport> {
        // 1. A short transaction under the collection lock fixes the horizon and raises the
        //    floor: from its commit on, reads below the floor are refused, so every version
        //    superseded at or below it is garbage.
        let (floor, done) = in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            c.not_deleted()?;
            let now = expiry_now(&tx, &self.cfg, now_ms).await?;
            let leases = load_leases(&tx, tenant, collection, now).await?;
            let h = logic::record_horizon(&c, &leases, now);
            c.meta.record_gc_floor = c.meta.record_gc_floor.max(h);
            save_coll(&tx, tenant, collection, &c).await?;
            let done = gc_done(&tx, tenant, collection, GcKind::Records).await?;
            Ok((c.meta.record_gc_floor, done))
        })?;
        // 2. Without the lock, page by page: only versions written since the last completed
        //    pass (`record_gc_done`) can supersede anything not yet collected.
        let (deleted, batches) = self
            .gc_versions_paged(tenant, collection, GcKind::Records, done, floor)
            .await?;
        Ok(GcReport {
            deleted,
            floor,
            batches,
        })
    }

    async fn gc_bucket_versions(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<GcReport> {
        self.expire_coll(tenant, collection, now_ms).await?;
        let (floor, done) = in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            c.not_deleted()?;
            let now = expiry_now(&tx, &self.cfg, now_ms).await?;
            let leases = load_leases(&tx, tenant, collection, now).await?;
            let pinned = load_pinning(&tx, tenant, collection).await?;
            let h = logic::bucket_horizon(&c, &leases, &pinned, now);
            c.meta.bucket_gc_floor = c.meta.bucket_gc_floor.max(h);
            save_coll(&tx, tenant, collection, &c).await?;
            let done = gc_done(&tx, tenant, collection, GcKind::Buckets).await?;
            Ok((c.meta.bucket_gc_floor, done))
        })?;
        let (deleted, batches) = self
            .gc_versions_paged(tenant, collection, GcKind::Buckets, done, floor)
            .await?;
        Ok(GcReport {
            deleted,
            floor,
            batches,
        })
    }

    async fn register_writer_above(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        floor: u32,
    ) -> StoreResult<u32> {
        let epoch = to_i64(key_epoch.0)?;
        in_tx!(self, |tx| {
            exec(
                &tx,
                "INSERT INTO nonce_usage (key_id, key_epoch) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[&key_id.as_str(), &epoch],
            )
            .await?;
            let r = rows(
                &tx,
                "SELECT max_writer_epoch FROM nonce_usage WHERE key_id = $1 AND key_epoch = $2 \
                 FOR UPDATE",
                &[&key_id.as_str(), &epoch],
            )
            .await?;
            let max = u32_of(r.first().ok_or_else(SecError::internal)?.get(0))?;
            let we = max
                .max(floor)
                .checked_add(1)
                .ok_or_else(|| err::budget("writer epochs exhausted"))?;
            exec(
                &tx,
                "UPDATE nonce_usage SET max_writer_epoch = $3 WHERE key_id = $1 AND key_epoch = $2",
                &[&key_id.as_str(), &epoch, &i64::from(we)],
            )
            .await?;
            exec(
                &tx,
                "INSERT INTO nonce_writers (key_id, key_epoch, writer_epoch) VALUES ($1, $2, $3)",
                &[&key_id.as_str(), &epoch, &i64::from(we)],
            )
            .await?;
            Ok(we)
        })
    }

    async fn reserve_nonces(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        writer_epoch: u32,
        count: u64,
    ) -> StoreResult<NonceLease> {
        let epoch = to_i64(key_epoch.0)?;
        let we = i64::from(writer_epoch);
        in_tx!(self, |tx| {
            let usage = opt_row(
                &tx,
                "SELECT used FROM nonce_usage WHERE key_id = $1 AND key_epoch = $2 FOR UPDATE",
                &[&key_id.as_str(), &epoch],
            )
            .await?
            .ok_or_else(|| SecError::invalid(crate::UNKNOWN_NONCE_WRITER))?;
            let used = u(usage.get(0))?;
            let writer = opt_row(
                &tx,
                "SELECT next_counter FROM nonce_writers WHERE key_id = $1 AND key_epoch = $2 \
                 AND writer_epoch = $3 FOR UPDATE",
                &[&key_id.as_str(), &epoch, &we],
            )
            .await?
            .ok_or_else(|| SecError::invalid(crate::UNKNOWN_NONCE_WRITER))?;
            let next = u(writer.get(0))?;
            let end = logic::check_reserve(used, count, next, &self.cfg)?;
            exec(
                &tx,
                "UPDATE nonce_writers SET next_counter = $4 WHERE key_id = $1 AND key_epoch = $2 \
                 AND writer_epoch = $3",
                &[&key_id.as_str(), &epoch, &we, &to_i64(end)?],
            )
            .await?;
            exec(
                &tx,
                "INSERT INTO nonce_ranges (key_id, key_epoch, writer_epoch, range_start, range_end) \
                 VALUES ($1, $2, $3, $4, $5)",
                &[&key_id.as_str(), &epoch, &we, &to_i64(next)?, &to_i64(end)?],
            )
            .await?;
            exec(
                &tx,
                "UPDATE nonce_usage SET used = used + $3 WHERE key_id = $1 AND key_epoch = $2",
                &[&key_id.as_str(), &epoch, &to_i64(count)?],
            )
            .await?;
            Ok(NonceLease {
                key_id: key_id.clone(),
                key_epoch,
                writer_epoch,
                next,
                end,
            })
        })
    }

    async fn nonce_usage(&self, key_id: &KeyId, key_epoch: KeyEpoch) -> StoreResult<NonceUsage> {
        let epoch = to_i64(key_epoch.0)?;
        in_tx!(self, |tx| {
            let r = opt_row(
                &tx,
                "SELECT used, max_writer_epoch FROM nonce_usage WHERE key_id = $1 AND key_epoch = $2",
                &[&key_id.as_str(), &epoch],
            )
            .await?;
            let (used, max_writer_epoch) = match r {
                Some(r) => (u(r.get(0))?, u32_of(r.get(1))?),
                None => (0, 0),
            };
            Ok(NonceUsage {
                used,
                limit: self.cfg.nonce_limit_per_key,
                max_writer_epoch,
            })
        })
    }

    async fn open_session(&self, input: OpenSessionInput) -> StoreResult<SessionGrant> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        self.expire_coll(t, cid, input.now_ms).await?;
        let quota = self.operation_quota(t).await?;
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, t, cid, true).await?;
            let (group, prepared) = match &input.kind {
                SessionKind::Recovery {
                    original_session_id,
                } => {
                    let g = load_group(&tx, t, cid, original_session_id).await?;
                    let p = first_group_prepared(&tx, t, cid, &g)
                        .await?
                        .map(|o| o.request_digest);
                    (g, p)
                }
                _ => (Vec::new(), None),
            };
            let open = open_session(&tx, t, cid).await?;
            if let Some(r) = &input.owner_request {
                logic::check_owner_window(r, input.now_ms)?;
                let consumed = load_owner_request(&tx, t, cid, &r.digest).await?;
                logic::check_open_replay(consumed.as_ref(), open.as_ref())?;
            }
            let unres = unresolved(&tx, t, cid).await?;
            let plan = logic::plan_open(
                &c,
                &input,
                open.as_ref(),
                &unres,
                &group,
                prepared,
                &self.cfg,
            )?;
            if !plan.existing && logic::open_counts_against_quota(&input.kind) {
                quota.clone()?;
            }
            if let (Some(r), Some(request_id)) = (&input.owner_request, &input.request_id) {
                let rec = logic::OwnerRecord {
                    use_: logic::OwnerUse::Open(plan.session.session_id),
                    request_id: request_id.clone(),
                    valid_until_ms: r.valid_until_ms,
                };
                insert_owner_request(&tx, t, cid, r, &rec, None, input.now_ms).await?;
            }
            if plan.existing {
                return Ok(plan.grant);
            }
            let s = &plan.session;
            let (kind, orig) = kind_cols(&s.kind);
            exec(
                &tx,
                &format!(
                    "INSERT INTO sessions (tenant_id, collection_id, {SESSION_COLS}) VALUES \
                     ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NULL, NULL, \
                     $15, NULL, $16)"
                ),
                &[
                    &t.as_str(),
                    &cid.0,
                    &s.session_id.0,
                    &kind,
                    &orig,
                    &s.owner_key_id.as_str(),
                    &to_i64(s.lease_generation)?,
                    &to_i64(s.fence.0)?,
                    &to_i64(s.baseline_data_generation)?,
                    &to_i64(s.baseline_access_revision)?,
                    &codec::to_json(&s.baseline_roots)?,
                    &to_i64(s.opened_at_ms)?,
                    &to_i64(s.expires_at_ms)?,
                    &s.status.as_str(),
                    &s.request_id.as_ref().map(|r| r.as_str()),
                    &to_i64(s.grant_expires_at_ms)?,
                ],
            )
            .await?;
            c.meta.lease_generation = s.lease_generation;
            c.meta.fence = s.fence.0;
            save_coll(&tx, t, cid, &c).await?;
            Ok(plan.grant.clone())
        })
    }

    async fn get_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
    ) -> StoreResult<SessionRecord> {
        in_tx!(self, |tx| {
            load_coll(&tx, tenant, collection, false).await?;
            load_session(&tx, tenant, collection, session).await
        })
    }

    async fn renew_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        fence: FenceToken,
        ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<SessionRecord> {
        self.expire_coll(tenant, collection, now_ms).await?;
        in_tx!(self, |tx| {
            load_coll(&tx, tenant, collection, true).await?;
            let mut s = load_session(&tx, tenant, collection, session).await?;
            logic::check_live(&s, fence, now_ms)?;
            s.opened_at_ms = now_ms;
            s.expires_at_ms = logic::now_plus(now_ms, ttl_ms, self.cfg.max_session_ttl_ms)?;
            set_session_lease(
                &tx,
                tenant,
                collection,
                session,
                (s.opened_at_ms, s.expires_at_ms),
            )
            .await?;
            Ok(s)
        })
    }

    async fn record_read_window(&self, input: RecordWindowInput) -> StoreResult<WindowRecord> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        self.expire_coll(t, cid, input.now_ms).await?;
        in_tx!(self, |tx| {
            let c = load_coll(&tx, t, cid, true).await?;
            let s = load_session(&tx, t, cid, &input.session_id).await?;
            let prior = match &s.kind {
                SessionKind::Recovery {
                    original_session_id,
                } => {
                    let g = load_group(&tx, t, cid, original_session_id).await?;
                    logic::group_transcript(*original_session_id, &g, Some(s.session_id))
                }
                _ => Vec::new(),
            };
            let decision = logic::plan_window(&c, &s, &prior, &input)?;
            if let Some(lease) = logic::progress_lease(&s, input.now_ms) {
                set_session_lease(&tx, t, cid, &s.session_id, lease).await?;
            }
            match decision {
                WindowDecision::Existing(r) => Ok(r),
                WindowDecision::Insert(w, r) => {
                    exec(
                        &tx,
                        "INSERT INTO read_windows (tenant_id, collection_id, session_id, seq, \
                           index_name, leaves, window_digest, fence, baseline_access_revision, \
                           replay, recorded_at_ms) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                        &[
                            &t.as_str(),
                            &cid.0,
                            &s.session_id.0,
                            &i32::try_from(w.window.seq)
                                .map_err(|_| SecError::invalid("sequence out of range"))?,
                            &w.window.index.as_str(),
                            &codec::encode_leaves(&w.window.leaves),
                            &w.window.window_digest.0.to_vec(),
                            &to_i64(s.fence.0)?,
                            &to_i64(s.baseline_access_revision)?,
                            &w.replay,
                            &to_i64(w.recorded_at_ms)?,
                        ],
                    )
                    .await?;
                    Ok(r)
                }
            }
        })
    }

    async fn read_buckets(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        index: &IndexName,
        revision: u64,
        bucket_ids: &[u64],
    ) -> StoreResult<Vec<StoredBucket>> {
        let ids: Vec<u64> = bucket_ids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            c.not_deleted()?;
            c.require_private()?;
            c.check_bucket_revision(revision)?;
            let found = buckets_at(&tx, tenant, collection, index, revision, &ids, true).await?;
            if found.len() != ids.len() {
                return Err(TxErr::Sec(err::integrity("bucket version missing")));
            }
            Ok(found)
        })
    }

    async fn node_hashes(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        index: &IndexName,
        revision: u64,
        bucket_ids: &[u64],
    ) -> StoreResult<Vec<(u64, Digest32)>> {
        let ids: Vec<u64> = bucket_ids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            c.not_deleted()?;
            c.require_private()?;
            c.check_bucket_revision(revision)?;
            let found = buckets_at(&tx, tenant, collection, index, revision, &ids, false).await?;
            if found.len() != ids.len() {
                return Err(TxErr::Sec(err::integrity("bucket version missing")));
            }
            Ok(found
                .into_iter()
                .map(|b| (b.bucket_id, b.node_hash))
                .collect())
        })
    }

    async fn load_window(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        seq: u32,
    ) -> StoreResult<ReadWindowResponse> {
        let (window, transcript, baseline, incarnation, layout) = in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            c.not_deleted()?;
            let s = load_session(&tx, tenant, collection, session).await?;
            let w = s
                .windows
                .iter()
                .find(|w| w.window.seq == seq)
                .ok_or_else(|| err::not_found("window not recorded"))?;
            let layouts = index_layouts(&c.manifest.manifest)?;
            let layout = find_layout(&layouts, &w.window.index)?.clone();
            let group = group_of(&tx, tenant, collection, &s).await?;
            Ok((
                w.window.clone(),
                logic::session_transcript(&s, &group),
                s.baseline_access_revision,
                c.head().incarnation_id,
                layout,
            ))
        })?;
        crate::mem::build_window_response(
            self,
            tenant,
            collection,
            session,
            window,
            &transcript,
            baseline,
            incarnation,
            &layout,
        )
        .await
    }

    async fn prepare_commit(&self, input: PrepareCommitInput) -> StoreResult<OperationRecord> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        self.expire_coll(t, cid, input.now_ms).await?;
        in_tx!(self, |tx| {
            let c = load_coll(&tx, t, cid, true).await?;
            let s = load_session(&tx, t, cid, &input.session_id).await?;
            let existing = load_op(&tx, t, cid, &input.binding.request_id).await?;
            match logic::plan_prepare(&c, &s, existing.as_ref(), &input)? {
                None => existing.ok_or_else(|| TxErr::Sec(SecError::internal())),
                Some(op) => {
                    upsert_op(&tx, t, cid, &op, input.now_ms).await?;
                    exec(
                        &tx,
                        "UPDATE sessions SET prepared_request_id = $4, prepared_request_digest = $5 \
                         WHERE tenant_id = $1 AND collection_id = $2 AND session_id = $3",
                        &[
                            &t.as_str(),
                            &cid.0,
                            &s.session_id.0,
                            &op.request_id.as_str(),
                            &op.request_digest.0.to_vec(),
                        ],
                    )
                    .await?;
                    Ok(op)
                }
            }
        })
    }

    async fn stage_buckets(&self, input: StageInput) -> StoreResult<StageBucketsResponse> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        let chunk_seq =
            i32::try_from(input.chunk_seq).map_err(|_| SecError::invalid("chunk out of range"))?;
        self.expire_coll(t, cid, input.now_ms).await?;
        in_tx!(self, |tx| {
            let c = load_coll(&tx, t, cid, true).await?;
            let s = load_session(&tx, t, cid, &input.session_id).await?;
            let group = group_of(&tx, t, cid, &s).await?;
            let transcript = logic::session_transcript(&s, &group);
            let chunk = opt_row(
                &tx,
                "SELECT chunk_digest FROM staged_chunks WHERE tenant_id = $1 AND collection_id = $2 \
                 AND session_id = $3 AND index_name = $4 AND chunk_seq = $5",
                &[&t.as_str(), &cid.0, &s.session_id.0, &input.index.as_str(), &chunk_seq],
            )
            .await?
            .map(|r| codec::digest_from(&r.get::<_, Vec<u8>>(0)))
            .transpose()?;
            let staged_ids: BTreeSet<u64> = rows(
                &tx,
                "SELECT bucket_id FROM staged_buckets WHERE tenant_id = $1 AND collection_id = $2 \
                 AND session_id = $3 AND index_name = $4",
                &[&t.as_str(), &cid.0, &s.session_id.0, &input.index.as_str()],
            )
            .await?
            .iter()
            .map(|r| u(r.get(0)))
            .collect::<StoreResult<_>>()?;
            let decision = logic::plan_stage(&c, &s, &transcript, chunk, &staged_ids, &input)?;
            if let Some(lease) = logic::progress_lease(&s, input.now_ms) {
                set_session_lease(&tx, t, cid, &s.session_id, lease).await?;
            }
            if let StageDecision::Insert { digest } = decision {
                for b in &input.buckets {
                    exec(
                        &tx,
                        "INSERT INTO staged_buckets (tenant_id, collection_id, session_id, \
                           index_name, bucket_id, chunk_seq, write_revision, ciphertext) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        &[
                            &t.as_str(),
                            &cid.0,
                            &s.session_id.0,
                            &input.index.as_str(),
                            &to_i64(b.bucket_id)?,
                            &chunk_seq,
                            &to_i64(b.write_revision)?,
                            &b.ciphertext,
                        ],
                    )
                    .await?;
                }
                exec(
                    &tx,
                    "INSERT INTO staged_chunks (tenant_id, collection_id, session_id, index_name, \
                       chunk_seq, chunk_digest) VALUES ($1, $2, $3, $4, $5, $6)",
                    &[
                        &t.as_str(),
                        &cid.0,
                        &s.session_id.0,
                        &input.index.as_str(),
                        &chunk_seq,
                        &digest.0.to_vec(),
                    ],
                )
                .await?;
            }
            let total = rows(
                &tx,
                "SELECT count(*) FROM staged_buckets WHERE tenant_id = $1 AND collection_id = $2 \
                 AND session_id = $3",
                &[&t.as_str(), &cid.0, &s.session_id.0],
            )
            .await?;
            let total: i64 = total.first().map_or(0, |r| r.get(0));
            Ok(StageBucketsResponse {
                chunk_seq: input.chunk_seq,
                staged_buckets: u(total)?,
            })
        })
    }

    async fn commit_private(
        &self,
        input: CommitInput,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        // An exact retry of a committed request must return its receipt even after the
        // session expired, so look it up before expiring anything.
        let existing = in_tx!(self, |tx| {
            load_coll(&tx, t, cid, false).await?;
            load_op(&tx, t, cid, &input.binding.request_id).await
        })?;
        if let Existing::Committed(r) =
            logic::check_existing(existing.as_ref(), &input.request_digest)?
        {
            return Ok(*r);
        }
        self.expire_coll(t, cid, input.now_ms).await?;
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, t, cid, true).await?;
            let existing = load_op(&tx, t, cid, &input.binding.request_id).await?;
            if let Existing::Committed(r) =
                logic::check_existing(existing.as_ref(), &input.request_digest)?
            {
                return Ok(*r);
            }
            let s = load_session(&tx, t, cid, &input.binding.session_id).await?;
            let group = group_of(&tx, t, cid, &s).await?;
            let original_prepared: Option<PrivateCommitBinding> =
                first_group_prepared(&tx, t, cid, &group)
                    .await?
                    .and_then(|o| o.prepared_binding);
            let staged = load_staged(&tx, t, cid, &s.session_id).await?;
            // Stored node hashes of the head being replaced (head row is locked).
            let head_rev = c.head().access_revision;
            let mut hashes: HashMap<(IndexName, u64), Digest32> = HashMap::new();
            for (index, ids) in logic::commit_frontier(&c, &staged, &input.inline_buckets)? {
                if ids.is_empty() || s.kind == SessionKind::Genesis {
                    continue;
                }
                for b in buckets_at(&tx, t, cid, &index, head_rev, &ids, false).await? {
                    hashes.insert((index.clone(), b.bucket_id), b.node_hash);
                }
            }
            let plan = {
                let ctx = logic::CommitCtx {
                    coll: &c,
                    session: &s,
                    group: &group,
                    original_prepared: original_prepared.as_ref(),
                    staged: &staged,
                    input: &input,
                };
                let lookup = |i: &IndexName, id: u64| hashes.get(&(i.clone(), id)).copied();
                logic::plan_commit(&ctx, &lookup, signer)?
            };
            // Step 8: bucket versions, head, operation + receipt, session closed.
            let mut per_index: BTreeMap<IndexName, Vec<StoredBucket>> = BTreeMap::new();
            for (index, b) in plan.buckets {
                per_index.entry(index).or_default().push(b);
            }
            for (index, buckets) in &per_index {
                insert_buckets(&tx, t, cid, index, buckets).await?;
            }
            c.head = plan.new_head;
            if c.status == CollectionStatus::RecoveryRequired {
                c.status = CollectionStatus::Active;
            }
            save_coll(&tx, t, cid, &c).await?;
            for g in &group {
                if let Some(r) = &g.prepared_request_id {
                    exec(
                        &tx,
                        "UPDATE operations SET status = 'aborted' WHERE tenant_id = $1 \
                         AND collection_id = $2 AND request_id = $3 AND status = 'prepared'",
                        &[&t.as_str(), &cid.0, &r.as_str()],
                    )
                    .await?;
                }
                if g.session_id != s.session_id && logic::is_group_root_to_resolve(g) {
                    set_session_status(&tx, t, cid, &g.session_id, SessionStatus::Recovered)
                        .await?;
                }
            }
            upsert_op(&tx, t, cid, &plan.op, input.now_ms).await?;
            set_session_status(&tx, t, cid, &s.session_id, SessionStatus::Committed).await?;
            clear_staged(&tx, t, cid, &s.session_id).await?;
            Ok(plan.receipt)
        })
    }

    async fn abort_session(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        fence: FenceToken,
        now_ms: u64,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<()> {
        self.expire_coll(tenant, collection, now_ms).await?;
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, true).await?;
            let s = load_session(&tx, tenant, collection, session).await?;
            logic::plan_abort(&c, &s, fence, now_ms)?;
            let prepared = rows(
                &tx,
                "SELECT request_id FROM operations WHERE tenant_id = $1 AND collection_id = $2 \
                 AND session_id = $3 AND status = 'prepared'",
                &[&tenant.as_str(), &collection.0, &session.0],
            )
            .await?;
            for r in prepared {
                let rid =
                    RequestId::new(r.get::<_, String>(0)).map_err(|_| SecError::internal())?;
                let mut op = load_op(&tx, tenant, collection, &rid)
                    .await?
                    .ok_or_else(SecError::internal)?;
                op.receipt = Some(logic::abort_receipt(&c, &op, tenant, now_ms, signer)?);
                op.status = OperationStatus::Aborted;
                upsert_op(&tx, tenant, collection, &op, now_ms).await?;
            }
            set_session_status(&tx, tenant, collection, session, SessionStatus::Aborted).await?;
            clear_staged(&tx, tenant, collection, session).await?;
            Ok(())
        })
    }

    async fn expire_sessions(&self, now_ms: u64) -> StoreResult<u64> {
        let now = to_i64(now_ms)?;
        let due = in_tx!(self, |tx| {
            let found = rows(
                &tx,
                "SELECT tenant_id, collection_id FROM sessions \
                 WHERE status = 'open' AND expires_at_ms <= $1 \
                 UNION SELECT tenant_id, collection_id FROM collection_heads \
                 WHERE frozen_by_export IS NOT NULL",
                &[&now],
            )
            .await?;
            let mut out = Vec::new();
            for r in found {
                out.push((
                    TenantId::new(r.get::<_, String>(0)).map_err(|_| SecError::internal())?,
                    CollectionId(r.get(1)),
                ));
            }
            Ok(out)
        })?;
        let mut total = 0;
        for (t, c) in due {
            total += self.expire_coll(&t, &c, now_ms).await?;
        }
        Ok(total)
    }

    async fn get_operation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_id: &RequestId,
    ) -> StoreResult<Option<OperationRecord>> {
        in_tx!(self, |tx| {
            load_coll(&tx, tenant, collection, false).await?;
            load_op(&tx, tenant, collection, request_id).await
        })
    }

    async fn ack_operation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        request_digest: &Digest32,
        checkpoint_commitment: Option<Digest32>,
        now_ms: u64,
    ) -> StoreResult<OperationRecord> {
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            let rid = opt_row(
                &tx,
                "SELECT request_id FROM operations WHERE tenant_id = $1 AND collection_id = $2 \
                 AND request_digest = $3",
                &[&tenant.as_str(), &collection.0, &request_digest.0.to_vec()],
            )
            .await?
            .ok_or_else(|| err::not_found("operation not found"))?;
            let rid = RequestId::new(rid.get::<_, String>(0)).map_err(|_| SecError::internal())?;
            let mut op = load_op(&tx, tenant, collection, &rid)
                .await?
                .ok_or_else(SecError::internal)?;
            let acked_rev = logic::plan_ack(&op, checkpoint_commitment)?;
            op.acked = true;
            op.ack_checkpoint = checkpoint_commitment;
            upsert_op(&tx, tenant, collection, &op, now_ms).await?;
            if let Some(r) = acked_rev {
                c.meta.acked_access_revision = c.meta.acked_access_revision.max(r);
                save_coll(&tx, tenant, collection, &c).await?;
            }
            Ok(op)
        })
    }

    async fn register_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        source_revision: u64,
        now_ms: u64,
    ) -> StoreResult<ProjectionGeneration> {
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, true).await?;
            let max = opt_row(
                &tx,
                "SELECT max(generation) FROM projection_generations \
                 WHERE tenant_id = $1 AND collection_id = $2",
                &[&tenant.as_str(), &collection.0],
            )
            .await?
            .and_then(|r| r.get::<_, Option<i64>>(0))
            .map(u)
            .transpose()?;
            let g = logic::plan_register_projection(&c, max, source_revision, now_ms)?;
            exec(
                &tx,
                "INSERT INTO projection_generations (tenant_id, collection_id, generation, \
                   source_revision, status, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &tenant.as_str(),
                    &collection.0,
                    &to_i64(g.generation)?,
                    &to_i64(g.source_revision)?,
                    &g.status.as_str(),
                    &to_i64(now_ms)?,
                ],
            )
            .await?;
            Ok(g)
        })
    }

    async fn mark_projection_ready(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        point_count: u64,
    ) -> StoreResult<ProjectionGeneration> {
        in_tx!(self, |tx| {
            load_coll(&tx, tenant, collection, true).await?;
            let gens = load_gens(&tx, tenant, collection).await?;
            let g = gens
                .iter()
                .find(|g| g.generation == generation)
                .ok_or_else(|| err::not_found("projection generation not found"))?;
            match logic::plan_ready(g, point_count)? {
                None => Ok(g.clone()),
                Some(new) => {
                    exec(
                        &tx,
                        "UPDATE projection_generations SET status = 'ready', point_count = $4 \
                         WHERE tenant_id = $1 AND collection_id = $2 AND generation = $3",
                        &[
                            &tenant.as_str(),
                            &collection.0,
                            &to_i64(generation)?,
                            &to_i64(point_count)?,
                        ],
                    )
                    .await?;
                    Ok(new)
                }
            }
        })
    }

    async fn activate_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        expected_active: Option<u64>,
        now_ms: u64,
    ) -> StoreResult<ProjectionGeneration> {
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            let gens = load_gens(&tx, tenant, collection).await?;
            if let Some(previous) = logic::plan_activate(&c, &gens, generation, expected_active)? {
                if let Some(p) = previous {
                    set_gen_status(
                        &tx,
                        tenant,
                        collection,
                        p,
                        ProjectionStatus::Retired,
                        now_ms,
                    )
                    .await?;
                }
                set_gen_status(
                    &tx,
                    tenant,
                    collection,
                    generation,
                    ProjectionStatus::Active,
                    now_ms,
                )
                .await?;
                c.meta.active_projection_generation = Some(generation);
                save_coll(&tx, tenant, collection, &c).await?;
            }
            let gens = load_gens(&tx, tenant, collection).await?;
            gens.into_iter()
                .find(|g| g.generation == generation)
                .ok_or_else(|| TxErr::Sec(SecError::internal()))
        })
    }

    async fn list_projection_generations(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
    ) -> StoreResult<Vec<ProjectionGeneration>> {
        in_tx!(self, |tx| {
            load_coll(&tx, tenant, collection, false).await?;
            load_gens(&tx, tenant, collection).await
        })
    }

    async fn get_projection_generation(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
    ) -> StoreResult<Option<ProjectionGeneration>> {
        in_tx!(self, |tx| {
            load_coll(&tx, tenant, collection, false).await?;
            load_gen(&tx, tenant, collection, generation).await
        })
    }

    async fn projection_generation_owner(
        &self,
        collection: &CollectionId,
        generation: u64,
    ) -> StoreResult<Option<GenerationOwner>> {
        in_tx!(self, |tx| {
            let Some(r) = opt_row(
                &tx,
                "SELECT c.tenant_id, c.status, h.active_projection_generation \
                 FROM collections c JOIN collection_heads h \
                   ON h.tenant_id = c.tenant_id AND h.collection_id = c.collection_id \
                 WHERE c.collection_id = $1 ORDER BY c.tenant_id COLLATE \"C\" LIMIT 1",
                &[&collection.0],
            )
            .await?
            else {
                return Ok(None);
            };
            let tenant_id =
                TenantId::new(r.get::<_, String>(0)).map_err(|_| SecError::internal())?;
            let deleted = parse_status(r.get(1))? == CollectionStatus::Deleted;
            let active = r.get::<_, Option<i64>>(2).map(u).transpose()?;
            let generation = load_gen(&tx, &tenant_id, collection, generation).await?;
            Ok(Some(GenerationOwner {
                tenant_id,
                deleted,
                active,
                generation,
            }))
        })
    }

    async fn droppable_projection_generations(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        now_ms: u64,
    ) -> StoreResult<Vec<ProjectionGeneration>> {
        in_tx!(self, |tx| {
            let s = load_coll(&tx, tenant, collection, false).await?;
            let now = expiry_now(&tx, &self.cfg, now_ms).await?;
            load_droppable(&tx, tenant, collection, &s, now).await
        })
    }

    async fn abandon_unresolved(&self, input: AbandonInput) -> StoreResult<AbandonOutcome> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        self.expire_coll(t, cid, input.now_ms).await?;
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, t, cid, true).await?;
            logic::check_owner_window(&input.owner_request, input.now_ms)?;
            let consumed = load_owner_request(&tx, t, cid, &input.owner_request.digest).await?;
            let taken = abandon_request_id_taken(&tx, t, cid, &input.request_id).await?;
            if logic::check_abandon_replay(consumed.as_ref(), taken, &input)? {
                c.not_deleted()?;
                return Ok(AbandonOutcome {
                    abandoned: 0,
                    status: c.status,
                    revealed: load_abandon_windows(&tx, t, cid, &input.owner_request.digest)
                        .await?,
                });
            }
            let all = load_sessions(&tx, t, cid, "s.status IN ('open', 'expired')", &[]).await?;
            let (ids, status) = logic::plan_abandon(&c, &all, &input)?;
            let revealed = logic::abandoned_windows(&all, &ids);
            let rec = logic::OwnerRecord {
                use_: logic::OwnerUse::Abandon,
                request_id: input.request_id.clone(),
                valid_until_ms: input.owner_request.valid_until_ms,
            };
            insert_owner_request(
                &tx,
                t,
                cid,
                &input.owner_request,
                &rec,
                Some(&revealed),
                input.now_ms,
            )
            .await?;
            for id in &ids {
                exec(
                    &tx,
                    "UPDATE operations SET status = 'aborted' WHERE tenant_id = $1 \
                     AND collection_id = $2 AND session_id = $3 AND status = 'prepared'",
                    &[&t.as_str(), &cid.0, &id.0],
                )
                .await?;
                set_session_status(&tx, t, cid, id, SessionStatus::Aborted).await?;
                clear_staged(&tx, t, cid, id).await?;
            }
            c.status = status;
            save_coll(&tx, t, cid, &c).await?;
            Ok(AbandonOutcome {
                abandoned: ids.len() as u64,
                status,
                revealed,
            })
        })
    }

    async fn set_session_grant_digest(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        session: &SessionId,
        grant_digest: Digest32,
    ) -> StoreResult<()> {
        in_tx!(self, |tx| {
            load_coll(&tx, tenant, collection, true).await?;
            let s = load_session(&tx, tenant, collection, session).await?;
            logic::check_grant_digest_update(&s, &grant_digest)?;
            exec(
                &tx,
                "UPDATE sessions SET grant_digest = $4 WHERE tenant_id = $1 \
                 AND collection_id = $2 AND session_id = $3",
                &[
                    &tenant.as_str(),
                    &collection.0,
                    &session.0,
                    &grant_digest.0.to_vec(),
                ],
            )
            .await?;
            Ok(())
        })
    }

    async fn rotate_manifest(
        &self,
        input: RotateManifestInput,
        signer: &dyn ReceiptSigner,
    ) -> StoreResult<SignedReceipt> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        let now = to_i64(input.now_ms)?;
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, t, cid, true).await?;
            let existing = load_op(&tx, t, cid, &input.request_id).await?;
            match logic::check_existing(existing.as_ref(), &input.request_digest)? {
                Existing::Committed(r) => return Ok(*r),
                Existing::Prepared => {
                    return Err(TxErr::Sec(err::pending("operation outcome is pending")));
                }
                Existing::None => {}
            }
            let plan = logic::plan_rotate(&c, &input, signer)?;
            c.manifest = plan.manifest.clone();
            c.manifest_digest = plan.manifest_digest;
            c.policy_digest = plan.policy_digest;
            c.head = plan.new_head.clone();
            save_coll(&tx, t, cid, &c).await?;
            upsert_op(&tx, t, cid, &plan.op, input.now_ms).await?;
            exec(
                &tx,
                "INSERT INTO outbox (tenant_id, collection_id, kind, status, created_at_ms) \
                 VALUES ($1, $2, $3, 'pending', $4)",
                &[
                    &t.as_str(),
                    &cid.0,
                    &codec::to_json(&OutboxKind::RebuildProjection {
                        target_revision: plan.new_generation,
                    })?,
                    &now,
                ],
            )
            .await?;
            Ok(plan.receipt.clone())
        })
    }

    async fn list_collections_for_gc(
        &self,
        after: Option<CollectionKey>,
        limit: u32,
    ) -> StoreResult<Vec<CollectionKey>> {
        let (at, ac) = match &after {
            Some(k) => (
                Some(k.tenant_id.as_str().to_owned()),
                Some(k.collection_id.0),
            ),
            None => (None, None),
        };
        let lim = i64::from(limit);
        in_tx!(self, |tx| {
            let found = rows(
                &tx,
                "SELECT tenant_id, collection_id FROM collections WHERE status <> 'deleted' \
                 AND ($1::text IS NULL OR tenant_id COLLATE \"C\" > $1::text \
                   OR (tenant_id = $1::text AND collection_id > $2::uuid)) \
                 ORDER BY tenant_id COLLATE \"C\", collection_id LIMIT $3",
                &[&at, &ac, &lim],
            )
            .await?;
            let mut out = Vec::new();
            for r in found {
                out.push(CollectionKey {
                    tenant_id: TenantId::new(r.get::<_, String>(0))
                        .map_err(|_| SecError::internal())?,
                    collection_id: CollectionId(r.get(1)),
                });
            }
            Ok(out)
        })
    }

    async fn begin_drop_projection(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        now_ms: u64,
    ) -> StoreResult<()> {
        self.claim_drop(tenant, collection, generation, now_ms, false)
            .await
    }

    async fn mark_projection_dropped(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        generation: u64,
        now_ms: u64,
    ) -> StoreResult<()> {
        self.claim_drop(tenant, collection, generation, now_ms, true)
            .await
    }

    async fn claim_outbox(
        &self,
        limit: u32,
        claim_ttl_ms: u64,
        now_ms: u64,
    ) -> StoreResult<Vec<OutboxItem>> {
        // Another instance's claim is taken over only once it expired by the bounded clock.
        let now_ms = self.bounded_now(now_ms).await?;
        let until = logic::now_plus(now_ms, claim_ttl_ms, self.cfg.max_lease_ttl_ms)?;
        let now = to_i64(now_ms)?;
        in_tx!(self, |tx| {
            let found = rows(
                &tx,
                "SELECT id, tenant_id, collection_id, kind, attempts FROM outbox \
                 WHERE status = 'pending' AND (claimed_until_ms IS NULL OR claimed_until_ms <= $1) \
                 ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED",
                &[&now, &i64::from(limit)],
            )
            .await?;
            let mut out = Vec::with_capacity(found.len());
            for r in found {
                let id: i64 = r.get(0);
                let token = Uuid::new_v4();
                let attempts: i32 = r.get(4);
                exec(
                    &tx,
                    "UPDATE outbox SET claim_token = $2, claimed_until_ms = $3, \
                     attempts = attempts + 1 WHERE id = $1",
                    &[&id, &token, &to_i64(until)?],
                )
                .await?;
                out.push(OutboxItem {
                    id: u(id)?,
                    tenant_id: TenantId::new(r.get::<_, String>(1))
                        .map_err(|_| SecError::internal())?,
                    collection_id: CollectionId(r.get(2)),
                    kind: codec::from_json(r.get(3))?,
                    attempts: u32::try_from(attempts + 1).map_err(|_| SecError::internal())?,
                    claim_token: token,
                    claimed_until_ms: until,
                });
            }
            Ok(out)
        })
    }

    async fn complete_outbox(&self, id: u64, claim_token: Uuid, now_ms: u64) -> StoreResult<()> {
        let id = to_i64(id)?;
        let now = to_i64(now_ms)?;
        in_tx!(self, |tx| {
            let r = opt_row(
                &tx,
                "SELECT claim_token FROM outbox WHERE id = $1 FOR UPDATE",
                &[&id],
            )
            .await?
            .ok_or_else(|| err::not_found("outbox item not found"))?;
            if r.get::<_, Option<Uuid>>(0) != Some(claim_token) {
                return Err(TxErr::Sec(err::fenced("outbox claim superseded")));
            }
            exec(
                &tx,
                "UPDATE outbox SET status = 'done', completed_at_ms = COALESCE(completed_at_ms, $2) \
                 WHERE id = $1",
                &[&id, &now],
            )
            .await?;
            Ok(())
        })
    }

    async fn gc_history(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        retention: Retention,
        now_ms: u64,
    ) -> StoreResult<HistoryGcReport> {
        // Sessions due for expiry are settled first (their staged data goes, recovery state is
        // derived) so the retention rules see final statuses.
        self.expire_coll(tenant, collection, now_ms).await?;
        let now_ms = self.bounded_now(now_ms).await?;
        let now = to_i64(now_ms)?;
        let cutoff = to_i64(now_ms.saturating_sub(retention.history_ms))?;
        let page = i64::from(self.cfg.history_gc_page.max(1));
        let private_ops = [
            Operation::PrivateBulkLoad,
            Operation::PrivateCommit,
            Operation::PrivateRecover,
        ]
        .map(|o| format!("'{}'", o.as_str()))
        .join(", ");
        // Page by page: each transaction deletes at most `page` rows (session groups) of every
        // kind under the head lock and releases it, so a large backlog never holds the
        // collection's transitions for long.
        let mut total = HistoryGcReport::default();
        loop {
            let (r, more) = in_tx!(self, |tx| {
                let tn = tenant.as_str();
                let cid = &collection.0;
                // Head lock first, like every transition of this collection.
                let c = load_coll(&tx, tenant, collection, true).await?;
                let head_revision = to_i64(c.head().access_revision)?;
                let leases = exec(
                    &tx,
                    "DELETE FROM read_leases WHERE tenant_id = $1 AND collection_id = $2 \
                     AND lease_id IN (SELECT lease_id FROM read_leases WHERE tenant_id = $1 \
                       AND collection_id = $2 AND (expires_at_ms <= $3 OR released) LIMIT $4)",
                    &[&tn, cid, &now, &page],
                )
                .await?;
                // Replay keys outlive their acceptance window by the retention: another
                // instance whose clock is behind this one's may still accept the signature.
                let owner_requests = exec(
                    &tx,
                    "DELETE FROM owner_requests WHERE tenant_id = $1 AND collection_id = $2 \
                     AND request_digest IN (SELECT request_digest FROM owner_requests \
                       WHERE tenant_id = $1 AND collection_id = $2 AND valid_until_ms <= $3 \
                       LIMIT $4)",
                    &[&tn, cid, &cutoff, &page],
                )
                .await?;
                let single_use_keys = exec(
                    &tx,
                    "DELETE FROM single_use_keys WHERE tenant_id = $1 AND collection_id = $2 \
                     AND ctid IN (SELECT ctid FROM single_use_keys \
                       WHERE tenant_id = $1 AND collection_id = $2 AND valid_until_ms <= $3 \
                       LIMIT $4)",
                    &[&tn, cid, &cutoff, &page],
                )
                .await?;
                let mut report = HistoryGcReport {
                    leases,
                    owner_requests,
                    single_use_keys,
                    ..HistoryGcReport::default()
                };
                // Roots of groups no recovery open can name any more, whose members all
                // finished before the cutoff (`logic::collectable_sessions`): not an unresolved
                // root, and not an expired search root that committed nothing while the head is
                // still at its baseline (`logic::is_recoverable_original`).
                let roots: Vec<Uuid> = rows(
                    &tx,
                    &format!(
                        "SELECT s.session_id FROM sessions s WHERE s.tenant_id = $1 \
                         AND s.collection_id = $2 AND s.kind <> 'recovery' AND s.status <> 'open' \
                         AND s.expires_at_ms <= $3 AND NOT ({UNRESOLVED_COND}) \
                         AND NOT (s.status = 'expired' AND s.kind = 'search' \
                           AND s.baseline_access_revision = $5 \
                           AND NOT EXISTS (SELECT 1 FROM sessions m WHERE m.tenant_id = s.tenant_id \
                             AND m.collection_id = s.collection_id \
                             AND m.original_session_id = s.session_id AND m.status = 'committed')) \
                         AND NOT EXISTS (SELECT 1 FROM sessions m WHERE m.tenant_id = s.tenant_id \
                           AND m.collection_id = s.collection_id \
                           AND m.original_session_id = s.session_id \
                           AND (m.status = 'open' OR m.expires_at_ms > $3)) \
                         LIMIT $4"
                    ),
                    &[&tn, cid, &cutoff, &page, &head_revision],
                )
                .await?
                .iter()
                .map(|r| r.get(0))
                .collect();
                let mut more = i64::try_from(roots.len()).unwrap_or(i64::MAX) >= page;
                if !roots.is_empty() {
                    let members: Vec<Uuid> = rows(
                        &tx,
                        "SELECT session_id FROM sessions WHERE tenant_id = $1 \
                         AND collection_id = $2 \
                         AND (session_id = ANY($3) OR original_session_id = ANY($3))",
                        &[&tn, cid, &roots],
                    )
                    .await?
                    .iter()
                    .map(|r| r.get(0))
                    .collect();
                    for table in ["read_windows", "staged_buckets", "staged_chunks"] {
                        exec(
                            &tx,
                            &format!(
                                "DELETE FROM {table} WHERE tenant_id = $1 AND collection_id = $2 \
                                 AND session_id = ANY($3)"
                            ),
                            &[&tn, cid, &members],
                        )
                        .await?;
                    }
                    report.sessions = exec(
                        &tx,
                        "DELETE FROM sessions WHERE tenant_id = $1 AND collection_id = $2 \
                         AND session_id = ANY($3)",
                        &[&tn, cid, &members],
                    )
                    .await?;
                }
                // `logic::operation_collectable` (index `operations_collectable`).
                report.operations = exec(
                    &tx,
                    &format!(
                        "DELETE FROM operations WHERE tenant_id = $1 AND collection_id = $2 \
                         AND request_id IN (SELECT o.request_id FROM operations o \
                           WHERE o.tenant_id = $1 AND o.collection_id = $2 \
                           AND (o.status = 'aborted' OR (o.status = 'committed' \
                             AND o.session_id IS NULL AND o.operation NOT IN ({private_ops}))) \
                           AND o.created_at_ms <= $3 \
                           AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.tenant_id = o.tenant_id \
                             AND s.collection_id = o.collection_id AND s.session_id = o.session_id) \
                           LIMIT $4)"
                    ),
                    &[&tn, cid, &cutoff, &page],
                )
                .await?;
                report.exports = exec(
                    &tx,
                    "DELETE FROM exports WHERE tenant_id = $1 AND collection_id = $2 \
                     AND export_id IN (SELECT export_id FROM exports WHERE tenant_id = $1 \
                       AND collection_id = $2 AND status <> 'producing' AND created_at_ms <= $3 \
                       LIMIT $4)",
                    &[&tn, cid, &cutoff, &page],
                )
                .await?;
                report.projection_generations = exec(
                    &tx,
                    "DELETE FROM projection_generations WHERE tenant_id = $1 \
                     AND collection_id = $2 AND generation IN (SELECT p.generation \
                       FROM projection_generations p WHERE p.tenant_id = $1 \
                       AND p.collection_id = $2 AND p.status = 'dropped' AND p.created_at_ms <= $3 \
                       AND p.generation < (SELECT max(n.generation) FROM projection_generations n \
                         WHERE n.tenant_id = p.tenant_id AND n.collection_id = p.collection_id) \
                       LIMIT $4)",
                    &[&tn, cid, &cutoff, &page],
                )
                .await?;
                let full = |n: u64| i64::try_from(n).unwrap_or(i64::MAX) >= page;
                more = more
                    || full(report.leases)
                    || full(report.owner_requests)
                    || full(report.single_use_keys)
                    || full(report.operations)
                    || full(report.exports)
                    || full(report.projection_generations);
                Ok((report, more))
            })?;
            total.leases += r.leases;
            total.owner_requests += r.owner_requests;
            total.single_use_keys += r.single_use_keys;
            total.sessions += r.sessions;
            total.operations += r.operations;
            total.exports += r.exports;
            total.projection_generations += r.projection_generations;
            if !more {
                return Ok(total);
            }
        }
    }

    async fn gc_outbox(&self, before_ms: u64, limit: u32) -> StoreResult<u64> {
        let before = to_i64(before_ms)?;
        in_tx!(self, |tx| {
            Ok(exec(
                &tx,
                "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE status = 'done' \
                 AND completed_at_ms <= $1 ORDER BY completed_at_ms LIMIT $2)",
                &[&before, &i64::from(limit)],
            )
            .await?)
        })
    }

    async fn create_export(&self, input: CreateExportInput) -> StoreResult<CreatedExport> {
        let t = &input.tenant_id;
        let cid = &input.collection_id;
        self.expire_coll(t, cid, input.now_ms).await?;
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, t, cid, true).await?;
            let earlier = match &input.request {
                Some(k) => {
                    let id = opt_row(
                        &tx,
                        "SELECT export_id FROM exports WHERE tenant_id = $1 \
                         AND collection_id = $2 AND request_id = $3",
                        &[&t.as_str(), &cid.0, &k.request_id.as_str()],
                    )
                    .await?
                    .map(|r| ExportId(r.get(0)));
                    match id {
                        Some(id) => Some((k, load_export(&tx, t, cid, &c, &id).await?)),
                        None => None,
                    }
                }
                None => None,
            };
            if let Some((k, p)) = &earlier {
                c.not_deleted()?;
                let lease = load_lease(&tx, t, cid, p.lease_id, true).await?;
                match logic::plan_export_retry(&c, p, lease.as_ref(), k, input.now_ms)? {
                    logic::ExportRetry::Join => {
                        return Ok(CreatedExport {
                            pin: p.clone(),
                            joined: true,
                        });
                    }
                    logic::ExportRetry::Again => {}
                }
            } else if opt_row(
                &tx,
                "SELECT 1 FROM exports WHERE tenant_id = $1 AND collection_id = $2 \
                 AND export_id = $3",
                &[&t.as_str(), &cid.0, &input.export_id.0],
            )
            .await?
            .is_some()
            {
                return Err(TxErr::Sec(err::exists("export already exists")));
            }
            if self.cfg.quotas.max_concurrent_exports.is_some() {
                logic::check_quota(
                    producing_exports(&tx, t, input.now_ms).await?,
                    self.cfg.quotas.max_concurrent_exports,
                    logic::EXPORT_QUOTA,
                )?;
            }
            let open = open_exists(&tx, t, cid).await?;
            let has_unresolved = !unresolved(&tx, t, cid).await?.is_empty();
            let (pin, lease) = match &earlier {
                Some((_, p)) => {
                    logic::plan_export_again(&c, &input, p, open, has_unresolved, &self.cfg)?
                }
                None => logic::plan_export(&c, &input, open, has_unresolved, &self.cfg)?,
            };
            if let Some((_, p)) = &earlier {
                exec(
                    &tx,
                    "DELETE FROM read_leases WHERE tenant_id = $1 AND collection_id = $2 \
                     AND lease_id = $3",
                    &[&t.as_str(), &cid.0, &p.lease_id],
                )
                .await?;
            }
            insert_lease(&tx, &lease).await?;
            exec(
                &tx,
                "INSERT INTO exports (tenant_id, collection_id, export_id, status, \
                   data_generation, access_revision, root_set, checkpoint_commitment, lease_id, \
                   freezes_sessions, created_at_ms, request_id, request_digest, manifest_digest) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
                 ON CONFLICT (tenant_id, collection_id, export_id) DO UPDATE SET \
                   status = EXCLUDED.status, lease_id = EXCLUDED.lease_id, \
                   finished_at_ms = NULL",
                &[
                    &t.as_str(),
                    &cid.0,
                    &pin.export_id.0,
                    &pin.status.as_str(),
                    &to_i64(pin.data_generation)?,
                    &to_i64(pin.access_revision)?,
                    &codec::to_json(&pin.root_set)?,
                    &pin.checkpoint_commitment.map(|d| d.0.to_vec()),
                    &pin.lease_id,
                    &pin.freezes_sessions,
                    &to_i64(pin.created_at_ms)?,
                    &pin.request.as_ref().map(|(r, _)| r.as_str()),
                    &pin.request.as_ref().map(|(_, d)| d.0.to_vec()),
                    &pin.manifest_digest.map(|d| d.0.to_vec()),
                ],
            )
            .await?;
            if pin.freezes_sessions {
                c.status = CollectionStatus::Frozen;
                c.meta.frozen_by_export = Some(pin.export_id);
                save_coll(&tx, t, cid, &c).await?;
            }
            Ok(CreatedExport { pin, joined: false })
        })
    }

    async fn get_export(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
    ) -> StoreResult<ExportPin> {
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            load_export(&tx, tenant, collection, &c, export_id).await
        })
    }

    async fn export_records(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        cursor: Option<ScanCursor>,
        limit: u32,
        now_ms: u64,
    ) -> StoreResult<ScanPage> {
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            let pin = load_export(&tx, tenant, collection, &c, export_id).await?;
            let lease = load_lease(&tx, tenant, collection, pin.lease_id, false).await?;
            logic::check_export_live(&pin, lease.as_ref(), now_ms)?;
            if let Some(cur) = &cursor
                && cur.data_generation != pin.data_generation
            {
                return Err(TxErr::Sec(SecError::invalid(
                    "cursor belongs to another revision",
                )));
            }
            if limit == 0 || limit > self.cfg.max_scan_limit {
                return Err(TxErr::Sec(SecError::invalid("limit out of range")));
            }
            scan_tx(
                &tx,
                tenant,
                collection,
                pin.data_generation,
                cursor.as_ref(),
                limit,
            )
            .await
        })
    }

    async fn export_buckets(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        index: &IndexName,
        after: Option<u64>,
        limit: u32,
        now_ms: u64,
    ) -> StoreResult<Vec<StoredBucket>> {
        let after_i = after.map(to_i64).transpose()?.unwrap_or(-1);
        in_tx!(self, |tx| {
            let c = load_coll(&tx, tenant, collection, false).await?;
            let pin = load_export(&tx, tenant, collection, &c, export_id).await?;
            let lease = load_lease(&tx, tenant, collection, pin.lease_id, false).await?;
            logic::check_export_live(&pin, lease.as_ref(), now_ms)?;
            c.require_private()?;
            let layouts = index_layouts(&c.manifest.manifest)?;
            find_layout(&layouts, index)?;
            if limit == 0 || limit > self.cfg.max_scan_limit {
                return Err(TxErr::Sec(SecError::invalid("limit out of range")));
            }
            let found = rows(
                &tx,
                "SELECT DISTINCT ON (bucket_id) bucket_id, write_revision, ciphertext, node_hash \
                 FROM bucket_versions WHERE tenant_id = $1 AND collection_id = $2 \
                   AND index_name = $3 AND bucket_id > $4 AND write_revision <= $5 \
                 ORDER BY bucket_id, write_revision DESC LIMIT $6",
                &[
                    &tenant.as_str(),
                    &collection.0,
                    &index.as_str(),
                    &after_i,
                    &to_i64(pin.access_revision)?,
                    &i64::from(limit),
                ],
            )
            .await?;
            found
                .iter()
                .map(|r| bucket_from_row(r).map_err(TxErr::Sec))
                .collect()
        })
    }

    async fn finish_export(
        &self,
        tenant: &TenantId,
        collection: &CollectionId,
        export_id: &ExportId,
        status: ExportStatus,
        now_ms: u64,
    ) -> StoreResult<ExportPin> {
        in_tx!(self, |tx| {
            let mut c = load_coll(&tx, tenant, collection, true).await?;
            let mut pin = load_export(&tx, tenant, collection, &c, export_id).await?;
            if logic::check_finish(&pin, status)? {
                exec(
                    &tx,
                    "DELETE FROM read_leases WHERE tenant_id = $1 AND collection_id = $2 \
                     AND lease_id = $3",
                    &[&tenant.as_str(), &collection.0, &pin.lease_id],
                )
                .await?;
                exec(
                    &tx,
                    "UPDATE exports SET status = $4, finished_at_ms = $5 WHERE tenant_id = $1 \
                     AND collection_id = $2 AND export_id = $3",
                    &[
                        &tenant.as_str(),
                        &collection.0,
                        &export_id.0,
                        &status.as_str(),
                        &to_i64(now_ms)?,
                    ],
                )
                .await?;
                if c.meta.frozen_by_export == Some(*export_id) {
                    c.meta.frozen_by_export = None;
                    if c.status == CollectionStatus::Frozen {
                        c.status = CollectionStatus::Active;
                    }
                    save_coll(&tx, tenant, collection, &c).await?;
                }
                pin.status = status;
            }
            Ok(pin)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_protocol::ErrorCode;

    /// A URL that requires TLS is refused when no TLS connector is configured, before any
    /// connection attempt; it used to be downgraded silently to plaintext.
    #[tokio::test]
    async fn sslmode_require_without_a_connector_is_refused() {
        let e = PgStore::connect(
            "postgres://u@127.0.0.1:1/x?sslmode=require&connect_timeout=1",
            StoreConfig::default(),
        )
        .await
        .expect_err("plaintext downgrade");
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{e:?}");
        assert!(e.message.contains("sslmode=require"), "{e:?}");
    }

    /// Run `f` against a fresh temporary database (skipped without PostgreSQL, see
    /// `conformance::pg_env`); the database is dropped even if `f` panics.
    #[cfg(feature = "conformance")]
    async fn with_pg<F, Fut>(f: F)
    where
        F: FnOnce(PgStore) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        use crate::conformance::Backend;
        use crate::conformance::pg_env::{PgBackend, admin_config};
        let Some(admin) = admin_config().await else {
            return;
        };
        let b = PgBackend::create(admin).await.expect("create database");
        let s = b.open_pg(StoreConfig::default()).await.expect("open");
        let outcome = tokio::spawn(f(s)).await;
        b.cleanup().await.expect("drop database");
        if let Err(e) = outcome {
            std::panic::resume_unwind(e.into_panic());
        }
    }

    /// `upsert_op` never silently keeps a row of the same request id with another digest
    /// (it used to update nothing and report success, unlike `MemStore`).
    #[cfg(feature = "conformance")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upsert_op_refuses_another_digest() {
        with_pg(|s| async move {
            let fx = crate::conformance::fixtures::ManagedFixture::create(&s).await;
            let (t, c) = (fx.tenant.clone(), fx.collection);
            let op = |d: u8, status: OperationStatus| OperationRecord {
                request_id: RequestId::new("r1").expect("id"),
                request_digest: Digest32([d; 32]),
                operation: Operation::WriteRecords,
                status,
                session_id: None,
                receipt: None,
                prepared_binding: None,
                acked: false,
                ack_checkpoint: None,
            };
            let r: StoreResult<()> = async {
                in_tx!(&s, |tx| {
                    upsert_op(&tx, &t, &c, &op(1, OperationStatus::Prepared), 1).await?;
                    upsert_op(&tx, &t, &c, &op(1, OperationStatus::Aborted), 2).await
                })
            }
            .await;
            r.expect("same digest overwrites");
            let r: StoreResult<()> = async {
                in_tx!(&s, |tx| {
                    upsert_op(&tx, &t, &c, &op(2, OperationStatus::Committed), 3).await
                })
            }
            .await;
            assert_eq!(r.expect_err("refused").code, ErrorCode::ReplayConflict);
            let kept = s
                .get_operation(&t, &c, &RequestId::new("r1").expect("id"))
                .await
                .expect("get")
                .expect("row");
            assert_eq!(
                (kept.request_digest, kept.status),
                (Digest32([1; 32]), OperationStatus::Aborted)
            );
        })
        .await;
    }

    /// Rows the plan of `sql` touched: rows returned and rows removed by filters, over every
    /// node and loop (`EXPLAIN ANALYZE`).
    #[cfg(feature = "conformance")]
    async fn rows_touched(s: &PgStore, sql: &str, params: &[&(dyn ToSql + Sync)]) -> f64 {
        fn walk(n: &serde_json::Value) -> f64 {
            let f = |k: &str| n.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0);
            let loops = f("Actual Loops").max(1.0);
            let own = (f("Actual Rows")
                + f("Rows Removed by Filter")
                + f("Rows Removed by Index Recheck"))
                * loops;
            own + n
                .get("Plans")
                .and_then(|p| p.as_array())
                .map(|p| p.iter().map(walk).sum())
                .unwrap_or(0.0)
        }
        let c = s.client().await.expect("client");
        let r = c
            .query_one(&format!("EXPLAIN (ANALYZE, FORMAT JSON) {sql}"), params)
            .await
            .expect("explain");
        let plan: serde_json::Value = r.get(0);
        walk(&plan[0]["Plan"])
    }

    /// The hot reads (unresolved sessions under the head lock at open/expiry/status change;
    /// the projection generation of a search) touch a bounded number of rows however much
    /// finished history the collection retains.
    #[cfg(feature = "conformance")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hot_reads_do_not_scan_history() {
        with_pg(|s| async move {
            let fx = crate::conformance::fixtures::ManagedFixture::create(&s).await;
            let (t, c) = (fx.tenant.as_str().to_owned(), fx.collection.0);
            let client = s.client().await.expect("client");
            client
                .execute(
                    "INSERT INTO sessions (tenant_id, collection_id, session_id, kind, \
                       owner_key_id, lease_generation, fence, baseline_data_generation, \
                       baseline_access_revision, baseline_roots, opened_at_ms, expires_at_ms, \
                       status) \
                     SELECT $1, $2, gen_random_uuid(), 'search', 'k', i, i, 0, 0, '[]', 0, 1, \
                       CASE WHEN i % 1000 = 0 THEN 'expired' ELSE 'committed' END \
                     FROM generate_series(1, 20000) i",
                    &[&t, &c],
                )
                .await
                .expect("sessions");
            client
                .execute(
                    "INSERT INTO projection_generations (tenant_id, collection_id, generation, \
                       source_revision, status, created_at_ms) \
                     SELECT $1, $2, i, 0, CASE WHEN i = 20000 THEN 'active' ELSE 'dropped' END, 0 \
                     FROM generate_series(1, 20000) i",
                    &[&t, &c],
                )
                .await
                .expect("generations");
            client
                .batch_execute("ANALYZE sessions; ANALYZE projection_generations")
                .await
                .expect("analyze");
            let p: [&(dyn ToSql + Sync); 2] = [&t, &c];
            let unresolved = rows_touched(&s, &sessions_sql(UNRESOLVED_COND), &p).await;
            assert!(
                unresolved < 200.0,
                "unresolved sessions touched {unresolved} rows"
            );
            let live = rows_touched(&s, LIVE_GENS_SQL, &p).await;
            assert!(live < 50.0, "live generations touched {live} rows");
            let g = 20000i64;
            let by_key = rows_touched(&s, GEN_BY_KEY_SQL, &[&t, &c, &g]).await;
            assert!(by_key < 10.0, "generation by key touched {by_key} rows");
        })
        .await;
    }

    /// The service's session deadlines (lock_timeout, statement_timeout,
    /// idle_in_transaction_session_timeout) surface as retryable `UNAVAILABLE`.
    #[test]
    fn session_deadlines_are_unavailable() {
        for c in [
            SqlState::LOCK_NOT_AVAILABLE,
            SqlState::QUERY_CANCELED,
            SqlState::IDLE_IN_TRANSACTION_SESSION_TIMEOUT,
        ] {
            assert_eq!(
                classify_db_error(Some(&c), None).code,
                ErrorCode::Unavailable,
                "{c:?}"
            );
        }
    }

    #[test]
    fn exhausted_races_are_unavailable_not_internal() {
        let code = |c: &SqlState, k: Option<&str>| classify_db_error(Some(c), k).code;
        assert_eq!(
            code(&SqlState::T_R_SERIALIZATION_FAILURE, None),
            ErrorCode::Unavailable
        );
        assert_eq!(
            code(&SqlState::T_R_DEADLOCK_DETECTED, None),
            ErrorCode::Unavailable
        );
        for k in [
            "operations_pkey",
            "sessions_one_open",
            "sessions_fence",
            "collections_global_id",
            "owner_requests_abandon_id",
            "owner_requests_pkey",
        ] {
            assert_eq!(
                code(&SqlState::UNIQUE_VIOLATION, Some(k)),
                ErrorCode::Unavailable,
                "{k}"
            );
        }
        assert_eq!(
            code(&SqlState::UNIQUE_VIOLATION, Some("operations_digest")),
            ErrorCode::ReplayConflict
        );
        // Not an allowlisted race: a bug, reported as INTERNAL.
        assert_eq!(
            code(&SqlState::UNIQUE_VIOLATION, Some("some_other_index")),
            ErrorCode::Internal
        );
        assert_eq!(code(&SqlState::CHECK_VIOLATION, None), ErrorCode::Internal);
    }
}
