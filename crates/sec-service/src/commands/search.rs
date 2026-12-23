//! Searches: managed (eventual, active Qdrant generation) and trusted CKKS (authoritative full
//! scan over a read-lease-pinned data generation).

use std::collections::{BTreeMap, VecDeque};

use async_trait::async_trait;
use sec_ckks::{
    MultiRecordSource, ScanPlan, ScanQuery, SelectedRecord, SourceRecord, multi_scan_top_k,
    score_to_f32,
};
use sec_policy::{CkksQueryPlan, CollectionContext, SearchManagedPlan, SearchTrustedCkksPlan};
use sec_protocol::ids::{CollectionId, LogicalId, TenantId};
use sec_protocol::profile::Consistency;
use sec_protocol::wire::{
    PublicFields, PublicFilter, SearchBatchResponse, SearchHit, SearchResponse,
};
use sec_protocol::{Digest32, ErrorCode, SecError};
use sec_qdrant_adapter::{ProjectionQuery, ProjectionTarget};
use sec_state::{
    AcquireLeaseInput, LeasePurpose, ProjectionStatus, QueryBudget, ReadLease, ReserveQueriesInput,
    ScanCursor, SingleUseKey,
};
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
        let g = x
            .state
            .store
            .get_projection_generation(tenant, &coll, active)
            .await?;
        match g {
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
/// applying the public filter of every query before any record reaches the scorer.
struct LeaseSource<'a> {
    state: &'a AppState,
    tenant: TenantId,
    collection: CollectionId,
    lease_id: Uuid,
    generation: u64,
    ttl_ms: u64,
    context_digest: Digest32,
    /// Filter of each query of the scan, in query order.
    filters: Vec<Option<&'a PublicFilter>>,
    cursor: Option<ScanCursor>,
    done: bool,
    buffer: VecDeque<SelectedRecord>,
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
                let queries: Vec<bool> = self
                    .filters
                    .iter()
                    .map(|f| f.is_none_or(|f| filter::matches(f, &r.content.public)))
                    .collect();
                if !queries.contains(&true) {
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
                self.buffer.push_back(SelectedRecord {
                    record: SourceRecord {
                        logical_id: r.logical_id,
                        ciphertext: ct.ciphertext,
                    },
                    queries,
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
impl MultiRecordSource for LeaseSource<'_> {
    fn revision(&self) -> u64 {
        self.generation
    }

    async fn next_batch(&mut self, max: usize) -> Result<Vec<SelectedRecord>, SecError> {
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
    let mut results = scan(x, ctx, vec![plan]).await?;
    results
        .pop()
        .map(CommandOutput::Search)
        .ok_or_else(SecError::internal)
}

pub(super) async fn trusted_batch(
    x: &mut Exec<'_>,
    ctx: &CollectionContext,
    plans: Vec<SearchTrustedCkksPlan>,
) -> Result<CommandOutput, SecError> {
    let results = scan(x, ctx, plans).await?;
    Ok(CommandOutput::SearchBatch(SearchBatchResponse { results }))
}

/// Answer `plans` (one revision and context, see the policy) from one scan under one read
/// lease: one response per plan, in order.
async fn scan(
    x: &Exec<'_>,
    ctx: &CollectionContext,
    plans: Vec<SearchTrustedCkksPlan>,
) -> Result<Vec<SearchResponse>, SecError> {
    let first = plans.first().ok_or_else(SecError::internal)?;
    let tenant = &x.principal.tenant_id;
    let coll = ctx.collection_id();
    let ttl_ms = x
        .state
        .config
        .ckks
        .as_ref()
        .map_or(60_000, |c| c.scan_lease_ttl_ms);
    // Pinned before anything is consumed: a revision that is gone costs no authorization.
    let lease = x
        .state
        .store
        .acquire_read_lease(AcquireLeaseInput {
            tenant_id: tenant.clone(),
            collection_id: coll,
            purpose: LeasePurpose::Scan,
            data_generation: first.revision,
            ttl_ms,
            now_ms: x.state.clock.now_ms(),
        })
        .await?;
    // Scoring takes as long as the queries and records need: the lease is renewed meanwhile, not
    // only when a page is fetched.
    let result = tokio::select! {
        r = scan_pinned(x, ctx, plans, &lease, ttl_ms) => r,
        e = keep_alive(x, coll, &lease, ttl_ms) => Err(e),
    };
    let _ = x
        .state
        .store
        .release_read_lease(tenant, &coll, lease.lease_id)
        .await;
    result
}

/// Renew `lease` until it cannot be renewed any more. Another failure is tried again: the scan
/// itself checks the lease before it answers.
async fn keep_alive(x: &Exec<'_>, coll: CollectionId, lease: &ReadLease, ttl_ms: u64) -> SecError {
    loop {
        tokio::time::sleep(std::time::Duration::from_millis((ttl_ms / 3).max(1))).await;
        let renewed = x
            .state
            .store
            .renew_read_lease(
                &x.principal.tenant_id,
                &coll,
                lease.lease_id,
                ttl_ms,
                x.state.clock.now_ms(),
            )
            .await;
        if let Err(e) = renewed
            && e.code == ErrorCode::LeaseFenced
        {
            return e;
        }
    }
}

/// Consume the owner authorizations of `plans` and charge them to the query budget (spec
/// §12.3): a signed query is single-use until it expires, on every instance.
async fn reserve(
    x: &Exec<'_>,
    coll: CollectionId,
    plans: &[SearchTrustedCkksPlan],
) -> Result<(), SecError> {
    let skew = x.state.config.policy.max_clock_skew_ms;
    let signed: Vec<SingleUseKey> = plans
        .iter()
        .filter_map(|p| match &p.query {
            CkksQueryPlan::Plain(_) => None,
            CkksQueryPlan::Cipher {
                ciphertext_digest,
                expires_at_unix_ms,
                ..
            } => Some(SingleUseKey {
                key: p.request_id.as_str().as_bytes().to_vec(),
                digest: *ciphertext_digest,
                valid_until_ms: expires_at_unix_ms.saturating_add(skew),
            }),
        })
        .collect();
    let budget = x
        .state
        .config
        .ckks
        .as_ref()
        .and_then(|c| c.query_budget.as_ref())
        .map(|b| QueryBudget {
            max_queries: b.max_queries,
            window_ms: b.window_ms,
        });
    if signed.is_empty() && budget.is_none() {
        return Ok(());
    }
    x.state
        .store
        .reserve_queries(ReserveQueriesInput {
            tenant_id: x.principal.tenant_id.clone(),
            collection_id: coll,
            signed,
            queries: plans.len() as u32,
            budget,
            now_ms: x.now_ms,
        })
        .await
}

async fn scan_pinned(
    x: &Exec<'_>,
    ctx: &CollectionContext,
    mut plans: Vec<SearchTrustedCkksPlan>,
    lease: &ReadLease,
    ttl_ms: u64,
) -> Result<Vec<SearchResponse>, SecError> {
    let m = ctx.manifest();
    let ckks = m.ckks.as_ref().ok_or_else(|| {
        SecError::new(ErrorCode::PolicyMismatch, "collection has no CKKS profile")
    })?;
    let context_digest = plans
        .first()
        .map(|p| p.context_digest)
        .ok_or_else(SecError::internal)?;
    let backend = x.state.ckks.backend(&context_digest)?;
    let tenant = &x.principal.tenant_id;
    let coll = ctx.collection_id();
    let generation = lease.data_generation;
    reserve(x, coll, &plans).await?;

    // Query ciphertexts in plan order; trusted plaintext queries are encrypted together.
    let mut plain = Vec::new();
    let mut ciphertexts: Vec<Option<Vec<u8>>> = Vec::with_capacity(plans.len());
    for p in &mut plans {
        let empty = CkksQueryPlan::Plain(Vec::new());
        match std::mem::replace(&mut p.query, empty) {
            CkksQueryPlan::Plain(v) => {
                plain.push(v);
                ciphertexts.push(None);
            }
            CkksQueryPlan::Cipher { ciphertext, .. } => ciphertexts.push(Some(ciphertext)),
        }
    }
    if !plain.is_empty() {
        let encrypted = backend.encrypt(&plain).await?;
        if encrypted.len() != plain.len() {
            return Err(SecError::internal());
        }
        let mut encrypted = encrypted.into_iter();
        for c in ciphertexts.iter_mut().filter(|c| c.is_none()) {
            *c = encrypted.next();
        }
    }
    let scan_plans: Vec<ScanPlan> = plans
        .iter()
        .map(|p| ScanPlan {
            operation_id: p.request_id.as_str().to_owned(),
            context_digest,
            revision: generation,
            metric: m.distance,
            result_mask: ckks.result_mask,
        })
        .collect();
    let mut queries = Vec::with_capacity(plans.len());
    for ((p, plan), ct) in plans.iter().zip(&scan_plans).zip(&ciphertexts) {
        queries.push(ScanQuery {
            plan,
            query_ct: ct.as_deref().ok_or_else(SecError::internal)?,
            k: p.limit as usize,
        });
    }
    let mut source = LeaseSource {
        state: x.state,
        tenant: tenant.clone(),
        collection: coll,
        lease_id: lease.lease_id,
        generation,
        ttl_ms,
        context_digest,
        filters: plans.iter().map(|p| p.filter.as_ref()).collect(),
        cursor: None,
        done: false,
        buffer: VecDeque::new(),
    };
    let batch =
        (m.limits.ckks_scan_batch as usize).clamp(1, sec_ckks::protocol::MAX_BATCH as usize);
    let outcomes = multi_scan_top_k(&mut source, &*backend, &queries, batch).await?;
    let mut results = Vec::with_capacity(plans.len());
    for (plan, outcome) in plans.iter().zip(outcomes) {
        let mut publics: BTreeMap<LogicalId, PublicFields> = BTreeMap::new();
        if plan.with_public && !outcome.hits.is_empty() {
            let ids: Vec<LogicalId> = outcome.hits.iter().map(|h| h.logical_id.clone()).collect();
            let lookup = x
                .state
                .store
                .get_records(tenant, &coll, &ids, Some(generation))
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
        results.push(SearchResponse {
            hits,
            consistency: plan.consistency,
            applied_revision: generation,
            scanned: Some(outcome.scanned),
        });
    }
    Ok(results)
}
