//! Outbox-driven Qdrant projection worker (spec §16).
//!
//! Every committed `managed_payload` write adds a `RebuildProjection{target_revision}` outbox
//! row in the same transaction. The worker:
//!
//! 1. claims rows and coalesces them per collection to the latest target;
//! 2. pins the current head with a read lease (so the source generation cannot be collected)
//!    and skips if the active generation already reflects it;
//! 3. registers a new projection generation, scans every record at the pinned data
//!    generation and builds a new immutable Qdrant collection through `sec-qdrant-adapter`
//!    (which verifies the exact point count);
//! 4. marks it ready and activates it with a compare-and-set on the active generation;
//! 5. drops retired generations once no read lease holds them, then completes the rows. If a
//!    search still leases a retired generation, the rows stay claimed and the collection is
//!    retired again after the claim TTL (longer than a search's projection lease), so an idle
//!    collection does not keep a stale Qdrant collection until its next write.
//!
//! A lost compare-and-set (another pass or instance activated first) drops the losing build
//! and re-runs the collection at most twice within the same pass, so the rows complete as soon
//! as the winner covers their target. Other failures leave the rows claimed; they become
//! claimable again after the claim TTL. A generation built for a collection deleted meanwhile
//! is dropped. A never-activated generation keeps its `building`/`ready` state row (its Qdrant
//! collection is dropped); it can never be activated later, since activation only moves
//! forward.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use sec_protocol::ids::{CollectionId, TenantId};
use sec_protocol::profile::Profile;
use sec_protocol::{ErrorCode, SecError};
use sec_qdrant_adapter::{GenerationName, ProjectedRecord, ProjectionTarget};
use sec_state::{AcquireLeaseInput, LeasePurpose, OutboxKind, ProjectionStatus};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::app::AppState;

const PAGE: u32 = 1000;

/// Coalesced outbox rows of one collection: latest target revision and the claimed rows.
type Group = (u64, Vec<(u64, Uuid)>);

pub fn spawn(state: Weak<AppState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Some(s) = state.upgrade() else { return };
            let wake = s.projector_wake.clone();
            let poll = Duration::from_millis(s.config.projector.poll_interval_ms);
            match run_once(&s).await {
                Ok(_) => {}
                Err(e) => tracing::warn!(code = e.code.as_str(), "projection pass failed"),
            }
            drop(s);
            tokio::select! {
                _ = wake.notified() => {}
                _ = tokio::time::sleep(poll) => {}
            }
        }
    })
}

/// One pass over claimable outbox rows. Returns the number of rows completed.
pub async fn run_once(s: &Arc<AppState>) -> Result<usize, SecError> {
    let cfg = &s.config.projector;
    let items = s
        .store
        .claim_outbox(cfg.claim_batch, cfg.claim_ttl_ms, s.clock.now_ms())
        .await?;
    let mut groups: BTreeMap<(TenantId, CollectionId), Group> = BTreeMap::new();
    for it in items {
        let OutboxKind::RebuildProjection { target_revision } = it.kind;
        let g = groups
            .entry((it.tenant_id.clone(), it.collection_id))
            .or_insert((0, Vec::new()));
        g.0 = g.0.max(target_revision);
        g.1.push((it.id, it.claim_token));
    }
    let mut completed = 0;
    for ((tenant, coll), (target, rows)) in groups {
        let mut result = project(s, &tenant, &coll, target).await;
        // Another pass or instance activated a generation between this pass's read of the
        // active pointer and its compare-and-set. Re-read: the winner usually covers the target
        // already, so the rows complete now instead of after the claim TTL.
        for _ in 0..2 {
            match &result {
                Err(e) if e.code == ErrorCode::StaleRevision => {
                    result = project(s, &tenant, &coll, target).await;
                }
                _ => break,
            }
        }
        match result {
            // A retired generation is still leased by a search: keep the rows claimed so the
            // collection is retired again after the claim TTL (longer than a search lease), even
            // if no further write arrives.
            Ok(false) => {
                tracing::debug!(tenant = %tenant, "retired projection still leased; retrying later");
            }
            Ok(true) => {
                for (id, token) in rows {
                    if s.store
                        .complete_outbox(id, token, s.clock.now_ms())
                        .await
                        .is_ok()
                    {
                        completed += 1;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(tenant = %tenant, code = e.code.as_str(), "projection rebuild failed");
            }
        }
    }
    Ok(completed)
}

/// Brings the collection's projection to `target`. `Ok(false)`: done, but a retired generation
/// is still held by a lease and was not dropped.
async fn project(
    s: &AppState,
    tenant: &TenantId,
    coll: &CollectionId,
    target: u64,
) -> Result<bool, SecError> {
    let view = match s.store.get_collection(tenant, coll).await {
        Ok(v) => v,
        // Deleted: its projections were dropped by the delete; nothing to build.
        Err(e) if e.code == ErrorCode::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    let m = &view.manifest.manifest;
    if m.profile != Profile::ManagedPayload {
        return Ok(true);
    }
    let q = s.qdrant()?;
    let meta = s.store.get_collection_meta(tenant, coll).await?;
    let active = match meta.active_projection_generation {
        Some(a) => s.store.get_projection_generation(tenant, coll, a).await?,
        None => None,
    };
    if active.as_ref().is_some_and(|a| a.source_revision >= target) {
        return retire(s, tenant, coll).await;
    }
    let ttl = s.config.projector.claim_ttl_ms;
    let lease = s
        .store
        .acquire_read_lease(AcquireLeaseInput {
            tenant_id: tenant.clone(),
            collection_id: *coll,
            purpose: LeasePurpose::Scan,
            data_generation: None,
            ttl_ms: ttl,
            now_ms: s.clock.now_ms(),
        })
        .await?;
    let source = lease.data_generation;
    let result = if active.as_ref().is_some_and(|a| a.source_revision >= source) {
        Ok(())
    } else {
        build(
            s,
            &view,
            lease.lease_id,
            source,
            ttl,
            active.map(|a| a.generation),
        )
        .await
    };
    let _ = s
        .store
        .release_read_lease(tenant, coll, lease.lease_id)
        .await;
    result?;
    let _ = q;
    retire(s, tenant, coll).await
}

async fn build(
    s: &AppState,
    view: &sec_protocol::wire::CollectionView,
    lease_id: Uuid,
    source: u64,
    ttl: u64,
    expected_active: Option<u64>,
) -> Result<(), SecError> {
    let m = &view.manifest.manifest;
    let tenant = &m.tenant_id;
    let coll = &m.collection_id;
    let q = s.qdrant()?;
    let mut records = Vec::new();
    let mut cursor = None;
    loop {
        s.store
            .renew_read_lease(tenant, coll, lease_id, ttl, s.clock.now_ms())
            .await?;
        let page = s
            .store
            .scan_records(tenant, coll, source, cursor, PAGE)
            .await?;
        for r in page.records {
            let vector = r.content.vector.ok_or_else(|| {
                SecError::new(
                    ErrorCode::IntegrityViolation,
                    "managed record has no projection vector",
                )
            })?;
            records.push(ProjectedRecord {
                logical_id: r.logical_id,
                vector,
                public: r.content.public,
            });
        }
        match page.next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    let expected = records.len() as u64;
    let reg = s
        .store
        .register_projection_generation(tenant, coll, source, s.clock.now_ms())
        .await?;
    let target = ProjectionTarget {
        tenant_id: tenant.clone(),
        collection_id: *coll,
        incarnation_id: m.incarnation_id,
        profile: m.profile,
        generation: reg.generation,
        source_revision: source,
        dimension: m.dimension,
        distance: m.distance,
        public_fields: m.public_fields.clone(),
    };
    let report = q.build_generation(&target, records).await?;
    let name = GenerationName::new(tenant, *coll, reg.generation);
    let activated = async {
        if report.point_count != expected {
            return Err(SecError::new(
                ErrorCode::Internal,
                "projection point count mismatch",
            ));
        }
        s.store
            .mark_projection_ready(tenant, coll, reg.generation, report.point_count)
            .await?;
        s.store
            .activate_projection_generation(
                tenant,
                coll,
                reg.generation,
                expected_active,
                s.clock.now_ms(),
            )
            .await
    }
    .await;
    if let Err(e) = activated {
        // Never activated: safe to remove.
        let _ = q.drop_generation(&name).await;
        return Err(e);
    }
    Ok(())
}

/// Drop retired generations that no read lease holds any more. Each one is first claimed
/// (`dropping`, refused while a lease is live) so that a search can no longer lease it between
/// the check and the Qdrant delete; a claim left by a crash is finished on the next pass.
/// Returns `false` if a retired generation is still leased and stays.
async fn retire(s: &AppState, tenant: &TenantId, coll: &CollectionId) -> Result<bool, SecError> {
    let q = s.qdrant()?;
    let now = s.clock.now_ms();
    let listed = s.store.list_projection_generations(tenant, coll).await?;
    let mut held = listed
        .iter()
        .filter(|g| g.status == ProjectionStatus::Retired)
        .count();
    let mut claimed: Vec<u64> = listed
        .into_iter()
        .filter(|g| g.status == ProjectionStatus::Dropping)
        .map(|g| g.generation)
        .collect();
    for g in s
        .store
        .droppable_projection_generations(tenant, coll, now)
        .await?
    {
        match s
            .store
            .begin_drop_projection(tenant, coll, g.generation, now)
            .await
        {
            Ok(()) => {
                claimed.push(g.generation);
                // Losing builds (building/ready below the active generation) are dropped too
                // but never held the rebuild back.
                if g.status == ProjectionStatus::Retired {
                    held = held.saturating_sub(1);
                }
            }
            // Leased again since the listing: try on a later pass.
            Err(e) if e.code == ErrorCode::Unavailable => {}
            Err(e) => return Err(e),
        }
    }
    for g in claimed {
        q.drop_generation(&GenerationName::new(tenant, *coll, g))
            .await?;
        s.store
            .mark_projection_dropped(tenant, coll, g, now)
            .await?;
    }
    Ok(held == 0)
}
