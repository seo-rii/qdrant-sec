//! Background expiry of private sessions (spec §15) and version GC (spec §20).
//!
//! Every session operation already expires due sessions of its collection lazily; this task
//! bounds how long a dead lease stays visible for collections nobody touches. An expired
//! session that revealed reads leaves its collection `recovery_required` until a recovery
//! session completes the original operation (or the owner abandons it); an expired session
//! without reads is simply closed. The same pass lifts the freeze of exports whose producer
//! died. Only counts are logged.
//!
//! The GC task walks every live collection page by page and deletes record and bucket
//! versions below the store-computed horizon (live leases, open and unresolved sessions,
//! acknowledged checkpoints), then the history past `sessions.history_retention_ms`
//! (`StateStore::gc_history`: expired leases, spent owner request keys, finished sessions and
//! windows, operations no retry can need, finished exports, dropped projection generations),
//! then finishes deleted collections (drops projection generations a delete could not drop,
//! purges the rows past the retention; `gc_deleted`), and finally completed outbox rows past
//! `sessions.outbox_retention_ms`.

use std::sync::Weak;
use std::time::Duration;

use sec_protocol::SecError;
use sec_protocol::ids::{CollectionId, TenantId};
use sec_state::CollectionKey;
use serde::Serialize;
use tokio::task::JoinHandle;

use crate::app::AppState;

/// Result of one GC pass over a collection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct GcSummary {
    pub record_versions_deleted: u64,
    pub bucket_versions_deleted: u64,
    pub leases_deleted: u64,
    pub sessions_deleted: u64,
    pub operations_deleted: u64,
    pub owner_requests_deleted: u64,
    pub exports_deleted: u64,
    pub projection_generations_deleted: u64,
    pub outbox_rows_deleted: u64,
    /// Deleted collections whose rows were purged (the tombstone stays).
    pub deleted_collections_purged: u64,
}

impl GcSummary {
    fn add(&mut self, o: &GcSummary) {
        self.record_versions_deleted += o.record_versions_deleted;
        self.bucket_versions_deleted += o.bucket_versions_deleted;
        self.leases_deleted += o.leases_deleted;
        self.sessions_deleted += o.sessions_deleted;
        self.operations_deleted += o.operations_deleted;
        self.owner_requests_deleted += o.owner_requests_deleted;
        self.exports_deleted += o.exports_deleted;
        self.projection_generations_deleted += o.projection_generations_deleted;
        self.outbox_rows_deleted += o.outbox_rows_deleted;
        self.deleted_collections_purged += o.deleted_collections_purged;
    }
}

/// GC one collection: record versions for every profile, bucket versions for private ones,
/// then its history past the configured retention.
pub async fn gc_collection(
    state: &AppState,
    tenant: &TenantId,
    collection: &CollectionId,
) -> Result<GcSummary, SecError> {
    let now = state.clock.now_ms();
    let view = state.store.get_collection(tenant, collection).await?;
    let records = state
        .store
        .gc_record_versions(tenant, collection, now)
        .await?;
    let buckets = if view.manifest.manifest.profile.is_private() {
        state
            .store
            .gc_bucket_versions(tenant, collection, now)
            .await?
            .deleted
    } else {
        0
    };
    let retention = sec_state::Retention {
        history_ms: state.config.sessions.history_retention_ms,
    };
    let h = state
        .store
        .gc_history(tenant, collection, retention, state.clock.now_ms())
        .await?;
    Ok(GcSummary {
        record_versions_deleted: records.deleted,
        bucket_versions_deleted: buckets,
        leases_deleted: h.leases,
        sessions_deleted: h.sessions,
        operations_deleted: h.operations,
        owner_requests_deleted: h.owner_requests,
        exports_deleted: h.exports,
        projection_generations_deleted: h.projection_generations,
        outbox_rows_deleted: 0,
        deleted_collections_purged: 0,
    })
}

/// Delete completed outbox rows past `sessions.outbox_retention_ms`, page by page.
pub async fn gc_outbox(state: &AppState) -> Result<u64, SecError> {
    const PAGE: u32 = 1_000;
    let before = state
        .clock
        .now_ms()
        .saturating_sub(state.config.sessions.outbox_retention_ms);
    let mut total = 0;
    loop {
        let n = state.store.gc_outbox(before, PAGE).await?;
        total += n;
        if n < u64::from(PAGE) {
            return Ok(total);
        }
    }
}

/// Finish deleted collections: drop the projection generations a delete claimed but could
/// not drop (Qdrant was unavailable), then purge the collection's rows once every generation
/// is gone and `sessions.history_retention_ms` has passed since the delete (the collection and
/// head rows stay as a tombstone: ids are never reused). Returns the purged collections.
pub async fn gc_deleted(state: &AppState) -> Result<u64, SecError> {
    const PAGE: u32 = 256;
    let retention = sec_state::Retention {
        history_ms: state.config.sessions.history_retention_ms,
    };
    let mut purged = 0;
    let mut after: Option<CollectionKey> = None;
    loop {
        let page = state
            .store
            .list_deleted_collections(after.clone(), PAGE)
            .await?;
        let Some(last) = page.last().cloned() else {
            return Ok(purged);
        };
        for k in &page {
            let (t, c) = (&k.tenant_id, &k.collection_id);
            let pending: Vec<u64> = state
                .store
                .list_projection_generations(t, c)
                .await?
                .iter()
                .map(|g| g.generation)
                .collect();
            if !pending.is_empty() {
                crate::commands::collections::drop_pending(
                    state,
                    t,
                    c,
                    &pending,
                    state.clock.now_ms(),
                )
                .await;
            }
            loop {
                let r = state
                    .store
                    .purge_deleted_collection(t, c, retention, state.clock.now_ms())
                    .await?;
                if r.purged {
                    purged += 1;
                }
                if r.purged || r.rows == 0 {
                    break;
                }
            }
        }
        after = Some(last);
    }
}

/// One GC pass over every live collection, then the deleted ones; returns the totals.
pub async fn gc_all(state: &AppState) -> Result<GcSummary, SecError> {
    const PAGE: u32 = 256;
    let mut total = GcSummary::default();
    let mut after: Option<CollectionKey> = None;
    loop {
        let page = state
            .store
            .list_collections_for_gc(after.clone(), PAGE)
            .await?;
        let Some(last) = page.last().cloned() else {
            total.deleted_collections_purged = gc_deleted(state).await?;
            total.outbox_rows_deleted = gc_outbox(state).await?;
            return Ok(total);
        };
        for k in &page {
            match gc_collection(state, &k.tenant_id, &k.collection_id).await {
                Ok(s) => total.add(&s),
                // Deleted or busy since the listing: next pass.
                Err(e) => tracing::debug!(code = e.code.as_str(), "collection gc skipped"),
            }
        }
        after = Some(last);
    }
}

/// Background version GC (`sessions.gc_enabled`).
pub fn spawn_gc(state: Weak<AppState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Some(s) = state.upgrade() else { return };
            let every = Duration::from_millis(s.config.sessions.gc_interval_ms.max(1_000));
            match gc_all(&s).await {
                Ok(t) if t == GcSummary::default() => {}
                Ok(t) => tracing::info!(
                    records = t.record_versions_deleted,
                    buckets = t.bucket_versions_deleted,
                    leases = t.leases_deleted,
                    sessions = t.sessions_deleted,
                    operations = t.operations_deleted,
                    owner_requests = t.owner_requests_deleted,
                    exports = t.exports_deleted,
                    projection_generations = t.projection_generations_deleted,
                    outbox = t.outbox_rows_deleted,
                    purged_collections = t.deleted_collections_purged,
                    "gc"
                ),
                Err(e) => tracing::warn!(code = e.code.as_str(), "version gc failed"),
            }
            drop(s);
            tokio::time::sleep(every).await;
        }
    })
}

pub fn spawn(state: Weak<AppState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Some(s) = state.upgrade() else { return };
            let every = Duration::from_millis(s.config.sessions.sweep_interval_ms);
            match s.store.expire_sessions(s.clock.now_ms()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(expired = n, "private sessions expired"),
                Err(e) => tracing::warn!(code = e.code.as_str(), "session sweep failed"),
            }
            drop(s);
            tokio::time::sleep(every).await;
        }
    })
}
