//! Validation (spec §21.2 step 6): record counts, manifest/policy digests, key bindings, a
//! sample of decrypted payloads against the source, and a search-quality comparison for
//! searchable profiles. Every check is recorded with its outcome; a check that could not run
//! says why (never a silent skip).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use sec_client::{NonceBudgetStore, OwnerKeys, PayloadSealer, SecClient, new_request_id};
use sec_crypto::sign::verify_message;
use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::ids::LogicalId;
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::{Distance, Profile};
use sec_protocol::wire::{
    CollectionStatus, CollectionView, GetRecordsRequest, RecordView, SearchQuery, SearchRequest,
    record_signing_message_parts,
};
use sec_protocol::{Digest32, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::error::{Result, err, fail};
use crate::extract::{SourceDataset, SourceRecord};
use crate::import::Imported;
use crate::plan::ValidationPlan;
use crate::scroll::canonical_json;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SearchCheck {
    Ran {
        queries: u32,
        k: u32,
        mean_recall: f64,
        min_recall: f64,
        passed: bool,
    },
    NotApplicable {
        reason: String,
    },
    NotRun {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub source_records: u64,
    pub destination_records: u64,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
    pub data_generation: u64,
    /// Records whose key binding was checked (envelope key id/epoch, context digest,
    /// owner signature, AAD of the new collection identity).
    pub key_bindings_checked: u64,
    pub payloads_compared: u64,
    pub vectors_compared: u64,
    pub search: SearchCheck,
    /// Digest of the destination records as stored (ciphertext form), sorted by id.
    pub records_digest: Digest32,
    pub failures: Vec<String>,
}

impl ValidationReport {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }

    /// Canonical digest of the whole report (signed into the certificate).
    pub fn digest(&self) -> Digest32 {
        let v = serde_json::to_value(self).unwrap_or_default();
        let mut w = CanonicalWriter::nested();
        w.u8(4).bytes(&canonical_json(&v));
        w.digest_sha256()
    }
}

/// What validation needs on the owner side.
#[derive(Clone, Copy)]
pub struct ValidationContext<'a> {
    pub client: &'a SecClient,
    pub owner: Option<&'a OwnerKeys>,
}

/// Indices of the sample: evenly spaced over the source.
fn sample_indices(n: usize, sample: usize) -> Vec<usize> {
    if n == 0 || sample == 0 {
        return Vec::new();
    }
    let s = sample.min(n);
    (0..s).map(|i| i * n / s).collect()
}

fn normalize(v: &[f32]) -> Vec<f64> {
    let n = v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
    if n == 0.0 {
        return v.iter().map(|x| f64::from(*x)).collect();
    }
    v.iter().map(|x| f64::from(*x) / n).collect()
}

fn score(distance: Distance, a: &[f32], b: &[f32]) -> f64 {
    match distance {
        Distance::Cosine => normalize(a)
            .iter()
            .zip(normalize(b))
            .map(|(x, y)| x * y)
            .sum(),
        _ => a
            .iter()
            .zip(b)
            .map(|(x, y)| f64::from(*x) * f64::from(*y))
            .sum(),
    }
}

/// Brute-force top-`k` ids of the source.
pub fn oracle_top_k(ds: &SourceDataset, query: &[f32], k: usize) -> Vec<LogicalId> {
    let mut scored: Vec<(f64, &LogicalId)> = ds
        .records
        .iter()
        .filter_map(|r| {
            r.vector
                .as_ref()
                .map(|v| (score(ds.distance, query, v), &r.logical_id))
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    scored
        .into_iter()
        .take(k)
        .map(|(_, id)| id.clone())
        .collect()
}

/// Brute-force answer of one query over the source: every candidate's score and the k-th
/// best score. Records without a vector are not candidates.
struct OracleAnswer<'a> {
    scores: BTreeMap<&'a LogicalId, f64>,
    /// k-th best score, `None` when there is no candidate.
    kth: Option<f64>,
    /// `min(k, candidates)`.
    expected: usize,
}

impl<'a> OracleAnswer<'a> {
    fn new(
        records: impl IntoIterator<Item = (&'a LogicalId, &'a [f32])>,
        distance: Distance,
        query: &[f32],
        k: usize,
    ) -> Self {
        let scores: BTreeMap<&LogicalId, f64> = records
            .into_iter()
            .map(|(id, v)| (id, score(distance, query, v)))
            .collect();
        let mut sorted: Vec<f64> = scores.values().copied().collect();
        sorted.sort_by(|a, b| b.total_cmp(a));
        let expected = k.min(sorted.len());
        let kth = expected.checked_sub(1).map(|i| sorted[i]);
        OracleAnswer {
            scores,
            kth,
            expected,
        }
    }

    /// Score-based recall@k: a returned id counts when its true score reaches the k-th best
    /// score (within a small tolerance). Exact duplicates and other ties are interchangeable,
    /// so a correct engine that returns a different member of a tied group is not penalised,
    /// as id-overlap against a tie-broken oracle would. Each id counts once; at most
    /// `expected` hits count.
    fn recall(&self, got: &[LogicalId]) -> f64 {
        let Some(kth) = self.kth else {
            return 1.0;
        };
        let tol = 1e-6 * kth.abs().max(1.0);
        let distinct: BTreeSet<&LogicalId> = got.iter().collect();
        let hit = distinct
            .into_iter()
            .filter(|id| self.scores.get(id).is_some_and(|s| *s >= kth - tol))
            .count()
            .min(self.expected);
        hit as f64 / self.expected as f64
    }
}

fn oracle<'a>(ds: &'a SourceDataset, query: &[f32], k: usize) -> OracleAnswer<'a> {
    OracleAnswer::new(
        ds.records
            .iter()
            .filter_map(|r| r.vector.as_deref().map(|v| (&r.logical_id, v))),
        ds.distance,
        query,
        k,
    )
}

fn record_digest_update(w: &mut CanonicalWriter, r: &RecordView) {
    let v = serde_json::to_value(r).unwrap_or_default();
    w.str(r.logical_id.as_str()).bytes(&canonical_json(&v));
}

fn same_vector(a: &[f32], b: &[f32], distance: Distance) -> bool {
    if a.len() != b.len() {
        return false;
    }
    match distance {
        // The service may store the normalized vector for cosine.
        Distance::Cosine => {
            let (x, y) = (normalize(a), normalize(b));
            x.iter().zip(&y).all(|(p, q)| (p - q).abs() <= 1e-5)
        }
        _ => a
            .iter()
            .zip(b)
            .all(|(p, q)| (p - q).abs() <= 1e-6 * p.abs().max(1.0)),
    }
}

fn check_header(view: &CollectionView, manifest: &SecurityManifest, rep: &mut ValidationReport) {
    if view.manifest.manifest != *manifest {
        rep.failures
            .push("destination manifest differs from the imported manifest".into());
    }
    if view.manifest_digest != manifest.manifest_digest() {
        rep.failures.push("manifest digest mismatch".into());
    }
    if view.policy_digest != manifest.policy_digest() {
        rep.failures.push("policy digest mismatch".into());
    }
    if view.head.head.manifest_digest != view.manifest_digest {
        rep.failures
            .push("state head names another manifest digest".into());
    }
    if view.head.head.collection_id != manifest.collection_id
        || view.head.head.incarnation_id != manifest.incarnation_id
    {
        rep.failures
            .push("state head names another collection identity".into());
    }
    if view.status != CollectionStatus::Active {
        rep.failures
            .push(format!("destination status is {:?}", view.status));
    }
}

/// Validate the destination against the plaintext source.
///
/// Private destinations: the production collection gets header, head and checkpoint checks
/// only; the sampled searches run on `replica` (a validation replica with its own identity,
/// keys and checkpoint, [`crate::import::import_validation_replica`]) and are reported as not
/// run without one.
pub async fn validate(
    ctx: ValidationContext<'_>,
    ds: &SourceDataset,
    imported: &mut Imported,
    replica: Option<&mut Imported>,
    plan: &ValidationPlan,
) -> Result<ValidationReport> {
    let manifest = imported.manifest.manifest.clone();
    let cid = manifest.collection_id;
    let view = ctx.client.get_collection(&cid).await?;
    let mut rep = ValidationReport {
        source_records: ds.records.len() as u64,
        destination_records: 0,
        manifest_digest: view.manifest_digest,
        policy_digest: view.policy_digest,
        data_generation: view.head.head.data_generation,
        key_bindings_checked: 0,
        payloads_compared: 0,
        vectors_compared: 0,
        search: SearchCheck::NotRun {
            reason: "not reached".into(),
        },
        records_digest: Digest32::ZERO,
        failures: Vec::new(),
    };
    check_header(&view, &manifest, &mut rep);
    let last_gen = imported
        .receipts
        .last()
        .map(|r| r.receipt.data_generation)
        .unwrap_or(0);
    if view.head.head.data_generation != last_gen {
        rep.failures.push(format!(
            "destination data generation {} differs from the last import receipt {last_gen}",
            view.head.head.data_generation
        ));
    }
    if manifest.profile.is_private() {
        validate_private(ds, imported, replica, plan, &view, &mut rep).await?;
    } else {
        validate_records(ctx, ds, &manifest, plan, &mut rep).await?;
        rep.search = search_check(ctx.client, ds, &manifest, plan, last_gen).await;
    }
    if let SearchCheck::Ran { passed: false, .. } = rep.search {
        rep.failures
            .push("search quality is below the planned minimum recall".into());
    }
    if let SearchCheck::NotRun { reason } = &rep.search
        && plan.require_search_check
    {
        rep.failures
            .push(format!("search check required but not run: {reason}"));
    }
    Ok(rep)
}

async fn validate_records(
    ctx: ValidationContext<'_>,
    ds: &SourceDataset,
    m: &SecurityManifest,
    plan: &ValidationPlan,
    rep: &mut ValidationReport,
) -> Result<()> {
    let by_id: BTreeMap<&LogicalId, &SourceRecord> =
        ds.records.iter().map(|r| (&r.logical_id, r)).collect();
    let mut ids: Vec<LogicalId> = by_id.keys().map(|k| (*k).clone()).collect();
    ids.sort();
    let chunk = (m.limits.max_batch_records as usize).max(1);
    let mut digest = CanonicalWriter::nested();
    digest.u8(3);
    let mut views: Vec<RecordView> = Vec::with_capacity(ids.len());
    for c in ids.chunks(chunk) {
        let got = ctx
            .client
            .get_records(
                &m.collection_id,
                &GetRecordsRequest {
                    tenant_id: m.tenant_id.clone(),
                    ids: c.to_vec(),
                    revision: Some(rep.data_generation),
                    decrypt: false,
                },
            )
            .await?;
        if !got.missing.is_empty() {
            rep.failures.push(format!(
                "{} records are missing in the destination",
                got.missing.len()
            ));
        }
        views.extend(got.records);
    }
    views.sort_by(|a, b| a.logical_id.cmp(&b.logical_id));
    rep.destination_records = views.len() as u64;
    if rep.destination_records != rep.source_records {
        rep.failures.push(format!(
            "record count {} differs from the source {}",
            rep.destination_records, rep.source_records
        ));
    }
    for v in &views {
        record_digest_update(&mut digest, v);
    }
    rep.records_digest = digest.digest_sha256();

    // Owner-side opener for client payloads (binds the new collection identity).
    let budget;
    let sealer = match (m.profile, ctx.owner) {
        (Profile::ClientCkksStorage, Some(o)) => {
            let path = o.path().ok_or_else(|| {
                err(
                    ErrorCode::PermissionDenied,
                    "owner keys must be loaded from a key file",
                )
            })?;
            budget = NonceBudgetStore::next_to(path);
            Some(PayloadSealer::new(o, m, &budget)?)
        }
        (Profile::ClientCkksStorage, None) => {
            return fail(
                ErrorCode::PermissionDenied,
                "validating client payloads needs the owner keys",
            );
        }
        _ => None,
    };
    let owner_key = m.owner_signing_keys.first();
    for v in &views {
        let Some(src) = by_id.get(&v.logical_id) else {
            rep.failures
                .push(format!("record {} is not in the source", v.logical_id));
            continue;
        };
        if v.public != src.public {
            rep.failures
                .push(format!("record {}: public fields differ", v.logical_id));
        }
        match m.profile {
            Profile::ManagedPayload => {
                let fields: BTreeSet<_> = v.sealed.iter().flat_map(|s| s.keys()).collect();
                let expected: BTreeSet<_> = src.protected.keys().collect();
                if fields != expected {
                    rep.failures.push(format!(
                        "record {}: protected field set differs",
                        v.logical_id
                    ));
                }
                let bound = v
                    .sealed
                    .iter()
                    .flat_map(|s| s.values())
                    .all(|e| e.key_id == m.key_id && e.key_epoch == m.key_epoch);
                if !bound {
                    rep.failures
                        .push(format!("record {}: sealed with another key", v.logical_id));
                }
                rep.key_bindings_checked += 1;
                if v.protected.is_some() {
                    rep.failures.push(format!(
                        "record {}: plaintext returned without decrypt",
                        v.logical_id
                    ));
                }
                match (&v.vector, &src.vector) {
                    (Some(a), Some(b)) if same_vector(a, b, m.distance) => {
                        rep.vectors_compared += 1
                    }
                    (None, _) => {}
                    _ => rep
                        .failures
                        .push(format!("record {}: vector differs", v.logical_id)),
                }
            }
            Profile::TrustedCkks | Profile::ClientCkksStorage => {
                match &v.ckks {
                    Some(ct) if Some(ct.context_digest) == m.context_digest => {
                        rep.key_bindings_checked += 1
                    }
                    Some(_) => rep.failures.push(format!(
                        "record {}: ciphertext under another context",
                        v.logical_id
                    )),
                    None => rep
                        .failures
                        .push(format!("record {}: no ciphertext", v.logical_id)),
                }
                if m.profile == Profile::ClientCkksStorage {
                    check_client_record(v, src, m, owner_key, sealer.as_ref(), rep);
                }
            }
            Profile::PrivateAnnIdsVisible | Profile::PrivateAnnIdsHidden => {}
        }
    }
    // Managed: decrypt a sample through the service and compare with the source.
    if m.profile == Profile::ManagedPayload {
        let sample: Vec<LogicalId> = sample_indices(ds.records.len(), plan.sample)
            .into_iter()
            .map(|i| ds.records[i].logical_id.clone())
            .filter(|id| by_id.get(id).is_some_and(|r| !r.protected.is_empty()))
            .collect();
        if !sample.is_empty() {
            let got = ctx
                .client
                .get_records(
                    &m.collection_id,
                    &GetRecordsRequest {
                        tenant_id: m.tenant_id.clone(),
                        ids: sample,
                        revision: Some(rep.data_generation),
                        decrypt: true,
                    },
                )
                .await?;
            for v in &got.records {
                let Some(src) = by_id.get(&v.logical_id) else {
                    continue;
                };
                let plain = v.protected.clone().unwrap_or_default();
                let expected = src.protected_plain();
                if plain != expected {
                    rep.failures.push(format!(
                        "record {}: decrypted payload differs from the source",
                        v.logical_id
                    ));
                }
                rep.payloads_compared += 1;
            }
        }
    }
    Ok(())
}

fn check_client_record(
    v: &RecordView,
    src: &SourceRecord,
    m: &SecurityManifest,
    owner_key: Option<&sec_protocol::manifest::SigningKeyRef>,
    sealer: Option<&PayloadSealer<'_>>,
    rep: &mut ValidationReport,
) {
    // Owner signature (v2: with the owner record version) over the record in the new
    // collection identity.
    if v.owner_version.is_none() {
        rep.failures
            .push(format!("record {}: no owner record version", v.logical_id));
    }
    let msg = record_signing_message_parts(
        &m.tenant_id,
        &m.collection_id,
        &m.incarnation_id,
        &v.signed_parts(),
    );
    let sig_ok = match (owner_key, &v.signature) {
        (Some(k), Some(s)) => verify_message(k, &msg, s).is_ok(),
        _ => false,
    };
    if !sig_ok {
        rep.failures.push(format!(
            "record {}: owner signature does not verify for the new collection",
            v.logical_id
        ));
    }
    let expected = src.client_payload();
    match (&v.client_payload, expected, sealer) {
        (None, None, _) => {}
        (Some(env), Some(exp), Some(s)) => {
            if env.key_id != m.key_id || env.key_epoch != m.key_epoch {
                rep.failures.push(format!(
                    "record {}: payload sealed with another key",
                    v.logical_id
                ));
            }
            match s.open_wire(&v.logical_id, env) {
                Ok(pt) if pt.expose() == exp.as_slice() => rep.payloads_compared += 1,
                Ok(_) => rep.failures.push(format!(
                    "record {}: decrypted payload differs from the source",
                    v.logical_id
                )),
                Err(e) => rep.failures.push(format!(
                    "record {}: payload does not open for the new collection identity ({})",
                    v.logical_id, e.code
                )),
            }
        }
        _ => rep.failures.push(format!(
            "record {}: payload presence differs from the source",
            v.logical_id
        )),
    }
}

async fn search_check(
    client: &SecClient,
    ds: &SourceDataset,
    m: &SecurityManifest,
    plan: &ValidationPlan,
    revision: u64,
) -> SearchCheck {
    match m.profile {
        Profile::ClientCkksStorage => {
            return SearchCheck::NotApplicable {
                reason: "client_ckks_storage has no server-side search (spec §9)".into(),
            };
        }
        Profile::TrustedCkks if !m.ckks.as_ref().is_some_and(|c| c.trusted_plaintext_ingest) => {
            return SearchCheck::NotRun {
                reason: "plaintext queries need trusted plaintext ingest".into(),
            };
        }
        _ => {}
    }
    let k = plan.top_k.max(1);
    let queries: Vec<&[f32]> = sample_indices(ds.records.len(), plan.sample)
        .into_iter()
        .filter_map(|i| ds.records[i].vector.as_deref())
        .collect();
    if queries.is_empty() {
        return SearchCheck::NotRun {
            reason: "empty sample".into(),
        };
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(plan.search_wait_ms);
    let mut total = 0.0;
    for q in &queries {
        let expected = oracle(ds, q, k as usize);
        let got = loop {
            let req = match new_request_id("migrate-validate") {
                Ok(request_id) => SearchRequest {
                    tenant_id: m.tenant_id.clone(),
                    request_id,
                    query: SearchQuery::Vector(q.to_vec()),
                    filter: None,
                    limit: k,
                    with_public: false,
                    revision: (m.profile == Profile::TrustedCkks).then_some(revision),
                },
                Err(e) => return SearchCheck::NotRun { reason: e.message },
            };
            match client.search(&m.collection_id, &req).await {
                // The managed projection is eventually consistent: wait for the import.
                Ok(r) if r.applied_revision >= revision => {
                    break r.hits.into_iter().map(|h| h.logical_id).collect::<Vec<_>>();
                }
                Ok(_) => {}
                Err(e) if e.code == ErrorCode::Unavailable => {}
                Err(e) => {
                    return SearchCheck::NotRun {
                        reason: format!("search failed: {} {}", e.code, e.message),
                    };
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return SearchCheck::NotRun {
                    reason: "the destination search did not reach the imported revision in time"
                        .into(),
                };
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        total += expected.recall(&got);
    }
    let mean = total / queries.len() as f64;
    SearchCheck::Ran {
        queries: queries.len() as u32,
        k,
        mean_recall: mean,
        min_recall: plan.min_recall,
        passed: mean >= plan.min_recall,
    }
}

async fn validate_private(
    ds: &SourceDataset,
    imported: &mut Imported,
    replica: Option<&mut Imported>,
    plan: &ValidationPlan,
    view: &CollectionView,
    rep: &mut ValidationReport,
) -> Result<()> {
    let pc = imported
        .private
        .as_ref()
        .ok_or_else(|| err(ErrorCode::Internal, "private handle missing"))?;
    pc.check_head(Some(view.clone())).await?;
    let head = &view.head.head;
    if head.root_set.is_empty() {
        rep.failures.push("private head has no roots".into());
    }
    if head.client_checkpoint_commitment != pc.index().checkpoint_commitment() {
        rep.failures
            .push("checkpoint commitment differs from the local checkpoint".into());
    }
    rep.key_bindings_checked = 1;
    // The record count is fixed by the bulk build receipt; the ORAM hides per-record reads.
    rep.destination_records = ds.records.len() as u64;
    let mut digest = CanonicalWriter::nested();
    digest.u8(3);
    digest.list(head.root_set.iter(), |w, r| {
        w.str(r.index.as_str()).digest(&r.root);
    });
    digest.opt(head.client_checkpoint_commitment.as_ref(), |w, d| {
        w.digest(d);
    });
    rep.records_digest = digest.digest_sha256();
    let fixed_k = view
        .manifest
        .manifest
        .private_index
        .as_ref()
        .map(|p| p.budget.fixed_result_k)
        .unwrap_or(1);
    let k = plan.top_k.clamp(1, fixed_k.max(1));
    let by_id: BTreeMap<&LogicalId, &SourceRecord> =
        ds.records.iter().map(|r| (&r.logical_id, r)).collect();
    let idx = sample_indices(ds.records.len(), plan.sample);
    if idx.is_empty() {
        rep.search = SearchCheck::NotRun {
            reason: "empty sample".into(),
        };
        return Ok(());
    }
    // Searches run on the validation replica only: they would advance the production
    // collection's access revision, roots and checkpoint.
    let Some(replica) = replica else {
        rep.search = SearchCheck::NotRun {
            reason: "no validation replica".into(),
        };
        return Ok(());
    };
    if replica.manifest.manifest.collection_id == view.manifest.manifest.collection_id
        || replica.manifest.manifest.incarnation_id == view.manifest.manifest.incarnation_id
    {
        return fail(
            ErrorCode::Internal,
            "the validation replica must be a separate collection",
        );
    }
    let pc = replica
        .private
        .as_mut()
        .ok_or_else(|| err(ErrorCode::Internal, "replica handle missing"))?;
    let mut total = 0.0;
    // Sampled records without a vector are not queries: the mean is over the queries run.
    let mut ran = 0u32;
    for i in &idx {
        let Some(q) = ds.records[*i].vector.as_deref() else {
            continue;
        };
        ran += 1;
        let expected = oracle(ds, q, k as usize);
        let hits = pc.search(q, k as usize).await?;
        for h in &hits {
            match by_id.get(&h.logical_id) {
                Some(src) => {
                    let exp = src.client_payload();
                    if exp.as_deref().map(|v| v.as_slice()) != h.payload.as_deref() {
                        rep.failures.push(format!(
                            "record {}: decrypted payload differs from the source",
                            h.logical_id
                        ));
                    }
                    rep.payloads_compared += 1;
                }
                None => rep
                    .failures
                    .push(format!("search returned unknown id {}", h.logical_id)),
            }
        }
        let got: Vec<LogicalId> = hits.into_iter().map(|h| h.logical_id).collect();
        total += expected.recall(&got);
    }
    if ran == 0 {
        rep.search = SearchCheck::NotRun {
            reason: "no sampled record has a vector".into(),
        };
        return Ok(());
    }
    let mean = total / f64::from(ran);
    rep.search = SearchCheck::Ran {
        queries: ran,
        k,
        mean_recall: mean,
        min_recall: plan.min_recall,
        passed: mean >= plan.min_recall,
    };
    Ok(())
}

/// Refuse a failed validation with a short summary.
pub fn require_ok(rep: &ValidationReport) -> Result<()> {
    if rep.ok() {
        return Ok(());
    }
    fail(
        ErrorCode::IntegrityViolation,
        format!(
            "validation failed ({} problems; first: {})",
            rep.failures.len(),
            rep.failures.first().map(String::as_str).unwrap_or("")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> LogicalId {
        LogicalId::new(s).unwrap()
    }

    /// Regression: exact copies tie at the top; the old id-overlap recall against an oracle
    /// that broke ties by id scored a correct engine returning other copies below 1.
    #[test]
    fn recall_is_score_based_so_tied_copies_are_interchangeable() {
        let ids: Vec<LogicalId> = ["a", "b", "c", "d", "e"].into_iter().map(id).collect();
        let dup = [1.0f32, 0.0];
        let vectors: Vec<[f32; 2]> = vec![dup, dup, dup, [0.6, 0.8], [0.0, 1.0]];
        let recs = ids.iter().zip(vectors.iter().map(|v| v.as_slice()));
        let o = OracleAnswer::new(recs, Distance::Cosine, &dup, 2);
        // The tie-broken oracle would expect {a, b}; {c, b} is just as correct.
        assert_eq!(o.recall(&[id("c"), id("b")]), 1.0);
        assert_eq!(o.recall(&[id("c"), id("c")]), 0.5);
        assert_eq!(o.recall(&[id("c"), id("d")]), 0.5);
        assert_eq!(o.recall(&[id("d"), id("e")]), 0.0);
        assert_eq!(o.recall(&[id("zz"), id("a")]), 0.5);
        // More tied copies than k: any k of them is full recall, never above 1.
        assert_eq!(o.recall(&[id("a"), id("b"), id("c")]), 1.0);
        // k larger than the corpus: expected = number of candidates.
        let recs = ids.iter().zip(vectors.iter().map(|v| v.as_slice()));
        let o = OracleAnswer::new(recs, Distance::Cosine, &dup, 10);
        assert_eq!(o.expected, 5);
        assert_eq!(o.recall(&ids), 1.0);
        // No candidates at all.
        let o = OracleAnswer::new(std::iter::empty(), Distance::Dot, &dup, 3);
        assert_eq!(o.recall(&[]), 1.0);
    }
}
