//! Searches: managed (eventual, active Qdrant generation) and trusted CKKS (authoritative full
//! scan over a read-lease-pinned data generation).

use std::collections::{BTreeMap, VecDeque};

use async_trait::async_trait;
use sec_ckks::{RecordSource, ScanPlan, SourceRecord, full_scan_top_k, score_to_f32};
use sec_policy::{CkksQueryPlan, CollectionContext, SearchManagedPlan, SearchTrustedCkksPlan};
use sec_protocol::ids::{CollectionId, LogicalId, TenantId};
use sec_protocol::profile::Consistency;
use sec_protocol::wire::{PublicFields, PublicFilter, SearchHit, SearchResponse};
use sec_protocol::{Digest32, ErrorCode, SecError};
use sec_qdrant_adapter::{ProjectionQuery, ProjectionTarget};
use sec_state::{AcquireLeaseInput, LeasePurpose, ProjectionStatus, ScanCursor};
use uuid::Uuid;

use super::{CommandOutput, Exec, filter};
use crate::app::AppState;

/// Records fetched per state-store page during a full scan.
const SCAN_PAGE: u32 = 512;
/// Projection read lease while a Qdrant query runs.
const PROJECTION_LEASE_MS: u64 = 60_000;

pub(super) async fn managed(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plan: SearchManagedPlan,
) -> Result<CommandOutput, SecError> {
    let tenant = &x.principal.tenant_id;
    let coll = ctx.collection_id();
    let empty = |applied| {
        Ok(CommandOutput::Search(SearchResponse {
            hits: Vec::new(),
            consistency: Consistency::Eventual,
            applied_revision: applied,
            scanned: None,
        }))
    };
    let q = x.state.qdrant.as_ref();
    // Pin the active generation with a projection lease, then re-check it was not retired and
    // dropped in between (the projector drops retired generations that no lease holds).
    let mut pinned = None;
    for _ in 0..3 {
        let meta = x.state.store.get_collection_meta(tenant, &coll).await?;
        let Some(active) = meta.active_projection_generation else {
            return empty(0);
        };
        let q = q.ok_or_else(|| {
            SecError::new(
                ErrorCode::Unavailable,
                "vector projection is not configured on this service",
            )
        })?;
        let lease = match x
            .state
            .store
            .acquire_read_lease(AcquireLeaseInput {
                tenant_id: tenant.clone(),
                collection_id: coll,
                purpose: LeasePurpose::Projection { generation: active },
                data_generation: None,
                ttl_ms: PROJECTION_LEASE_MS,
                now_ms: x.state.clock.now_ms(),
            })
            .await
        {
            Ok(l) => l,
            // The generation read above was replaced and claimed for drop before the lease
            // was taken: read the new active generation again.
            Err(e) if e.code == ErrorCode::Unavailable => continue,
            Err(e) => return Err(e),
        };
        let gens = x
            .state
            .store
            .list_projection_generations(tenant, &coll)
            .await?;
        match gens.into_iter().find(|g| g.generation == active) {
            Some(g) if g.status != ProjectionStatus::Dropped => {
                pinned = Some((q, lease, g));
                break;
            }
            _ => {
                let _ = x
                    .state
                    .store
                    .release_read_lease(tenant, &coll, lease.lease_id)
                    .await;
            }
        }
    }
    let Some((q, lease, g)) = pinned else {
        return Err(SecError::new(
            ErrorCode::Unavailable,
            "projection generation changed during the search; retry",
        ));
    };
    let m = ctx.manifest();
    let target = ProjectionTarget {
        tenant_id: tenant.clone(),
        collection_id: coll,
        incarnation_id: m.incarnation_id,
        profile: m.profile,
        generation: g.generation,
        source_revision: g.source_revision,
        dimension: m.dimension,
        distance: m.distance,
        public_fields: m.public_fields.clone(),
    };
    let result = q
        .search_generation(
            &target,
            &ProjectionQuery {
                vector: plan.vector,
                filter: plan.filter,
                limit: plan.limit,
                with_public: plan.with_public,
            },
        )
        .await;
    let _ = x
        .state
        .store
        .release_read_lease(tenant, &coll, lease.lease_id)
        .await;
    let hits = result?
        .into_iter()
        .map(|h| SearchHit {
            logical_id: h.logical_id,
            score: h.score,
            public: h.public,
        })
        .collect();
    Ok(CommandOutput::Search(SearchResponse {
        hits,
        consistency: plan.consistency,
        applied_revision: g.source_revision,
        scanned: None,
    }))
}

/// Pages the records of one pinned data generation, renewing the read lease per page and
/// applying the public filter before any record reaches the scorer.
struct LeaseSource<'a> {
    state: &'a AppState,
    tenant: TenantId,
    collection: CollectionId,
    lease_id: Uuid,
    generation: u64,
    ttl_ms: u64,
    context_digest: Digest32,
    filter: Option<&'a PublicFilter>,
    cursor: Option<ScanCursor>,
    done: bool,
    buffer: VecDeque<SourceRecord>,
}

impl LeaseSource<'_> {
    async fn fill(&mut self, want: usize) -> Result<(), SecError> {
        while self.buffer.len() < want && !self.done {
            let now = self.state.clock.now_ms();
            self.state
                .store
                .renew_read_lease(
                    &self.tenant,
                    &self.collection,
                    self.lease_id,
                    self.ttl_ms,
                    now,
                )
                .await?;
            let page = self
                .state
                .store
                .scan_records(
                    &self.tenant,
                    &self.collection,
                    self.generation,
                    self.cursor.take(),
                    SCAN_PAGE,
                )
                .await?;
            if page.data_generation != self.generation {
                return Err(SecError::new(
                    ErrorCode::StaleRevision,
                    "scan page is not at the pinned generation",
                ));
            }
            for r in page.records {
                if let Some(f) = self.filter
                    && !filter::matches(f, &r.content.public)
                {
                    continue;
                }
                let Some(ct) = r.content.ckks else {
                    return Err(SecError::new(
                        ErrorCode::IntegrityViolation,
                        "stored record has no ciphertext",
                    ));
                };
                if ct.context_digest != self.context_digest {
                    return Err(SecError::new(
                        ErrorCode::IntegrityViolation,
                        "stored ciphertext is bound to another context",
                    ));
                }
                self.buffer.push_back(SourceRecord {
                    logical_id: r.logical_id,
                    ciphertext: ct.ciphertext,
                });
            }
            match page.next {
                Some(c) => self.cursor = Some(c),
                None => self.done = true,
            }
        }
        Ok(())
    }
}

#[async_trait]
impl RecordSource for LeaseSource<'_> {
    fn revision(&self) -> u64 {
        self.generation
    }

    async fn next_batch(&mut self, max: usize) -> Result<Vec<SourceRecord>, SecError> {
        self.fill(max).await?;
        let n = max.min(self.buffer.len());
        Ok(self.buffer.drain(..n).collect())
    }

    async fn finish(&mut self) -> Result<(), SecError> {
        let now = self.state.clock.now_ms();
        let lease = self
            .state
            .store
            .check_read_lease(&self.tenant, &self.collection, self.lease_id, now)
            .await?;
        if !lease.is_live(now) {
            return Err(SecError::new(
                ErrorCode::LeaseFenced,
                "scan lease expired before the scan finished",
            ));
        }
        Ok(())
    }
}

pub(super) async fn trusted(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plan: SearchTrustedCkksPlan,
) -> Result<CommandOutput, SecError> {
    let m = ctx.manifest();
    let ckks = m.ckks.as_ref().ok_or_else(|| {
        SecError::new(ErrorCode::PolicyMismatch, "collection has no CKKS profile")
    })?;
    let backend = x.state.ckks.backend(&plan.context_digest)?;
    let query_ct = match plan.query {
        CkksQueryPlan::Plain(v) => {
            let mut cts = backend.encrypt(&[v]).await?;
            if cts.len() != 1 {
                return Err(SecError::internal());
            }
            cts.remove(0)
        }
        CkksQueryPlan::Cipher {
            ciphertext,
            ciphertext_digest,
            expires_at_unix_ms,
            ..
        } => {
            // An owner-signed query is single-use until it expires (spec §12.3).
            let key = crate::app::ReplayKey::CkksQuery(
                x.principal.tenant_id.clone(),
                ctx.collection_id(),
                plan.request_id.clone(),
            );
            let until = expires_at_unix_ms.saturating_add(x.state.config.policy.max_clock_skew_ms);
            x.state
                .replay
                .lock()
                .map_err(|_| SecError::internal())?
                .reserve(key, ciphertext_digest, until, x.now_ms, false)?;
            ciphertext
        }
    };
    let tenant = x.principal.tenant_id.clone();
    let coll = ctx.collection_id();
    let ttl_ms = x
        .state
        .config
        .ckks
        .as_ref()
        .map_or(60_000, |c| c.scan_lease_ttl_ms);
    let lease = x
        .state
        .store
        .acquire_read_lease(AcquireLeaseInput {
            tenant_id: tenant.clone(),
            collection_id: coll,
            purpose: LeasePurpose::Scan,
            data_generation: plan.revision,
            ttl_ms,
            now_ms: x.state.clock.now_ms(),
        })
        .await?;
    let generation = lease.data_generation;
    let result = async {
        let mut source = LeaseSource {
            state: x.state,
            tenant: tenant.clone(),
            collection: coll,
            lease_id: lease.lease_id,
            generation,
            ttl_ms,
            context_digest: plan.context_digest,
            filter: plan.filter.as_ref(),
            cursor: None,
            done: false,
            buffer: VecDeque::new(),
        };
        let scan_plan = ScanPlan {
            operation_id: plan.request_id.as_str().to_owned(),
            context_digest: plan.context_digest,
            revision: generation,
            metric: m.distance,
            result_mask: ckks.result_mask,
        };
        let batch =
            (m.limits.ckks_scan_batch as usize).clamp(1, sec_ckks::protocol::MAX_BATCH as usize);
        let outcome = full_scan_top_k(
            &mut source,
            &*backend,
            &scan_plan,
            &query_ct,
            plan.limit as usize,
            batch,
        )
        .await?;
        let mut publics: BTreeMap<LogicalId, PublicFields> = BTreeMap::new();
        if plan.with_public && !outcome.hits.is_empty() {
            let ids: Vec<LogicalId> = outcome.hits.iter().map(|h| h.logical_id.clone()).collect();
            let lookup = x
                .state
                .store
                .get_records(&tenant, &coll, &ids, Some(generation))
                .await?;
            publics.extend(
                lookup
                    .found
                    .into_iter()
                    .map(|r| (r.logical_id, r.content.public)),
            );
        }
        let mut hits = Vec::with_capacity(outcome.hits.len());
        for h in outcome.hits {
            let public = if plan.with_public {
                Some(publics.remove(&h.logical_id).unwrap_or_default())
            } else {
                None
            };
            hits.push(SearchHit {
                score: score_to_f32(h.score)?,
                logical_id: h.logical_id,
                public,
            });
        }
        Ok::<_, SecError>(SearchResponse {
            hits,
            consistency: plan.consistency,
            applied_revision: generation,
            scanned: Some(outcome.scanned),
        })
    }
    .await;
    let _ = x
        .state
        .store
        .release_read_lease(&tenant, &coll, lease.lease_id)
        .await;
    Ok(CommandOutput::Search(result?))
}
