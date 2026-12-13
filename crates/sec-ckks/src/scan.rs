//! Authoritative full-scan top-k for `trusted_ckks` (spec §12.4, design doc §6).
//!
//! Records are read from a [`RecordSource`] pinned to one revision, in fixed-size batches; each
//! batch is scored by the backend under a plan bound to the operation, query ciphertext,
//! context, revision and batch size; the top-k is taken over the scores of **all** batches.
//! Scores stay `f64` internally and are ordered by `f64::total_cmp` (desc) then logical id
//! (asc) — no epsilon comparator. NaN/Inf scores are an error, never ranked. [`score_to_f32`]
//! is the only place where scores are narrowed, at the API output boundary.

use std::collections::HashSet;
use std::fmt;

use async_trait::async_trait;
use sec_protocol::ids::LogicalId;
use sec_protocol::profile::Distance;
use sec_protocol::{Digest32, ErrorCode, SecError};

use crate::backend::CkksBackend;
use crate::profile::query_digest;
use crate::protocol::{EvalPlan, MAX_BATCH};
use crate::topk::{Scored, TopK};

/// One stored record ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct SourceRecord {
    pub logical_id: LogicalId,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SourceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SourceRecord {{ logical_id: {:?}, ciphertext: <{} bytes> }}",
            self.logical_id.as_str(),
            self.ciphertext.len()
        )
    }
}

/// Records visible at one pinned revision (latest version <= revision, tombstones applied).
#[async_trait]
pub trait RecordSource: Send {
    /// Revision this source is pinned to (held by a scan lease).
    fn revision(&self) -> u64;

    /// Next batch of at most `max` records; an empty batch ends the scan. Every logical id
    /// appears at most once over the whole scan.
    async fn next_batch(&mut self, max: usize) -> Result<Vec<SourceRecord>, SecError>;

    /// Called after the last batch. Must fail if the pinned revision is no longer guaranteed
    /// (e.g. the scan lease expired); the scan then produces no result.
    async fn finish(&mut self) -> Result<(), SecError> {
        Ok(())
    }
}

/// In-memory source (tests, small fixtures).
#[derive(Debug, Clone)]
pub struct VecSource {
    revision: u64,
    records: Vec<SourceRecord>,
    pos: usize,
}

impl VecSource {
    pub fn new(revision: u64, records: Vec<SourceRecord>) -> Self {
        VecSource {
            revision,
            records,
            pos: 0,
        }
    }
}

#[async_trait]
impl RecordSource for VecSource {
    fn revision(&self) -> u64 {
        self.revision
    }

    async fn next_batch(&mut self, max: usize) -> Result<Vec<SourceRecord>, SecError> {
        let end = (self.pos + max).min(self.records.len());
        let out = self.records[self.pos..end].to_vec();
        self.pos = end;
        Ok(out)
    }
}

/// Plan fields shared by every batch of one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanPlan {
    pub operation_id: String,
    pub context_digest: Digest32,
    pub revision: u64,
    pub metric: Distance,
    pub result_mask: bool,
}

impl ScanPlan {
    /// Per-batch evaluation plan.
    pub fn eval_plan(&self, query_ct: &[u8], expected_count: u32) -> EvalPlan {
        EvalPlan {
            operation_id: self.operation_id.clone(),
            query_digest: query_digest(query_ct),
            context_digest: self.context_digest,
            revision: self.revision,
            metric: self.metric,
            expected_count,
            result_mask: self.result_mask,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanHit {
    pub logical_id: LogicalId,
    pub score: f64,
}

impl ScanHit {
    pub fn score_f32(&self) -> Result<f32, SecError> {
        score_to_f32(self.score)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanOutcome {
    /// Best first: score desc (`total_cmp`), logical id asc.
    pub hits: Vec<ScanHit>,
    /// Number of records scored.
    pub scanned: u64,
    pub batches: u64,
    pub revision: u64,
}

/// Narrows a score for the f32 API surface. Fails for non-finite values and values outside
/// the f32 range instead of producing `inf`.
pub fn score_to_f32(score: f64) -> Result<f32, SecError> {
    if !score.is_finite() || score.abs() > f32::MAX as f64 {
        return Err(SecError::new(
            ErrorCode::Internal,
            "score outside the f32 range",
        ));
    }
    let v = score as f32;
    if !v.is_finite() {
        return Err(SecError::new(
            ErrorCode::Internal,
            "score outside the f32 range",
        ));
    }
    Ok(v)
}

/// Scores every record of `source` against `query_ct` and returns the exact top `k`.
pub async fn full_scan_top_k<S, B>(
    source: &mut S,
    backend: &B,
    plan: &ScanPlan,
    query_ct: &[u8],
    k: usize,
    batch_size: usize,
) -> Result<ScanOutcome, SecError>
where
    S: RecordSource + ?Sized,
    B: CkksBackend + ?Sized,
{
    if k == 0 {
        return Err(SecError::invalid("top-k limit must be positive"));
    }
    if batch_size == 0 || batch_size > MAX_BATCH as usize {
        return Err(SecError::invalid("ckks scan batch size out of range"));
    }
    if source.revision() != plan.revision {
        return Err(SecError::new(
            ErrorCode::StaleRevision,
            "record source is not pinned to the plan revision",
        ));
    }
    let mut top: TopK<LogicalId> = TopK::new(k);
    let mut seen: HashSet<LogicalId> = HashSet::new();
    let mut scanned: u64 = 0;
    let mut batches: u64 = 0;
    loop {
        let batch = source.next_batch(batch_size).await?;
        if batch.is_empty() {
            break;
        }
        if batch.len() > batch_size {
            return Err(SecError::new(
                ErrorCode::Internal,
                "record source returned an oversized batch",
            ));
        }
        for r in &batch {
            if !seen.insert(r.logical_id.clone()) {
                return Err(SecError::new(
                    ErrorCode::IntegrityViolation,
                    "record source returned a logical id twice",
                ));
            }
        }
        let eval = plan.eval_plan(query_ct, batch.len() as u32);
        let scores = {
            let cts: Vec<&[u8]> = batch.iter().map(|r| r.ciphertext.as_slice()).collect();
            backend.score_batch(&eval, query_ct, &cts).await?
        };
        let n = batch.len() as u64;
        if scores.len() != batch.len() {
            return Err(SecError::new(
                ErrorCode::Internal,
                "backend returned a wrong number of scores",
            ));
        }
        for (r, s) in batch.into_iter().zip(scores) {
            top.push(Scored {
                id: r.logical_id,
                score: s,
            })
            .map_err(|_| {
                SecError::new(
                    ErrorCode::Internal,
                    "ckks evaluation produced a non-finite score",
                )
            })?;
        }
        scanned += n;
        batches += 1;
    }
    // A scan whose lease expired must not produce a successful result (spec §12.4).
    source.finish().await?;
    Ok(ScanOutcome {
        hits: top
            .into_sorted_vec()
            .into_iter()
            .map(|s| ScanHit {
                logical_id: s.id,
                score: s.score,
            })
            .collect(),
        scanned,
        batches,
        revision: plan.revision,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use proptest::prelude::*;

    use super::*;
    use crate::backend::ContextInfo;
    use crate::fake::{FakeBackend, encode_fake_ciphertext};
    use crate::protocol::PublicMaterial;

    fn id(s: &str) -> LogicalId {
        LogicalId::new(s).unwrap()
    }

    fn plan_for(b: &FakeBackend, revision: u64) -> ScanPlan {
        ScanPlan {
            operation_id: "op-scan".into(),
            context_digest: b.info().context_digest,
            revision,
            metric: Distance::Dot,
            result_mask: true,
        }
    }

    fn corpus(scores: &[f64]) -> Vec<SourceRecord> {
        // Record i is [s_i, 0] and the query is [1, 0], so its score is exactly s_i.
        scores
            .iter()
            .enumerate()
            .map(|(i, s)| SourceRecord {
                logical_id: id(&format!("r{i:03}")),
                ciphertext: encode_fake_ciphertext(&[*s, 0.0]),
            })
            .collect()
    }

    #[tokio::test]
    async fn scans_every_batch_and_ranks_exactly() {
        let b = FakeBackend::new(8);
        let q = encode_fake_ciphertext(&[1.0, 0.0]);
        // Best candidates sit in the last, partial batch (the §4.1 failure mode for scans).
        let scores = [0.1, 0.2, 0.0, 0.3, -0.5, 0.25, 0.9, 0.95];
        for batch in [1, 3, 5, 8, 64] {
            let mut src = VecSource::new(7, corpus(&scores));
            let out = full_scan_top_k(&mut src, &b, &plan_for(&b, 7), &q, 3, batch)
                .await
                .unwrap();
            let got: Vec<&str> = out.hits.iter().map(|h| h.logical_id.as_str()).collect();
            assert_eq!(got, vec!["r007", "r006", "r003"], "batch {batch}");
            assert_eq!(out.scanned, 8);
            assert_eq!(out.batches, 8usize.div_ceil(batch) as u64);
            assert_eq!(out.revision, 7);
        }
    }

    #[tokio::test]
    async fn ties_break_by_logical_id() {
        let b = FakeBackend::new(8);
        let q = encode_fake_ciphertext(&[1.0, 0.0]);
        let mut src = VecSource::new(1, corpus(&[0.5, 0.5, 0.7, 0.5]));
        let out = full_scan_top_k(&mut src, &b, &plan_for(&b, 1), &q, 3, 2)
            .await
            .unwrap();
        let got: Vec<&str> = out.hits.iter().map(|h| h.logical_id.as_str()).collect();
        assert_eq!(got, vec!["r002", "r000", "r001"]);
    }

    #[tokio::test]
    async fn rejects_bad_arguments_and_stale_sources() {
        let b = FakeBackend::new(8);
        let q = encode_fake_ciphertext(&[1.0, 0.0]);
        let mut src = VecSource::new(2, corpus(&[0.1]));
        let p = plan_for(&b, 2);
        assert_eq!(
            full_scan_top_k(&mut src, &b, &p, &q, 0, 4)
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert!(full_scan_top_k(&mut src, &b, &p, &q, 1, 0).await.is_err());
        assert!(
            full_scan_top_k(&mut src, &b, &p, &q, 1, MAX_BATCH as usize + 1)
                .await
                .is_err()
        );
        let mut stale = VecSource::new(1, corpus(&[0.1]));
        assert_eq!(
            full_scan_top_k(&mut stale, &b, &p, &q, 1, 4)
                .await
                .unwrap_err()
                .code,
            ErrorCode::StaleRevision
        );
        let mut dup = VecSource::new(2, [corpus(&[0.1]), corpus(&[0.2])].concat());
        assert_eq!(
            full_scan_top_k(&mut dup, &b, &p, &q, 1, 4)
                .await
                .unwrap_err()
                .code,
            ErrorCode::IntegrityViolation
        );
        // Wrong context digest in the plan: the backend refuses.
        let mut src = VecSource::new(2, corpus(&[0.1]));
        let mut wrong = p.clone();
        wrong.context_digest = sec_protocol::sha256(b"x");
        assert_eq!(
            full_scan_top_k(&mut src, &b, &wrong, &q, 1, 4)
                .await
                .unwrap_err()
                .code,
            ErrorCode::ContextMismatch
        );
    }

    #[tokio::test]
    async fn empty_source_yields_no_hits() {
        let b = FakeBackend::new(8);
        let q = encode_fake_ciphertext(&[1.0, 0.0]);
        let mut src = VecSource::new(0, vec![]);
        let out = full_scan_top_k(&mut src, &b, &plan_for(&b, 0), &q, 5, 4)
            .await
            .unwrap();
        assert!(out.hits.is_empty());
        assert_eq!(out.scanned, 0);
    }

    struct ExpiringSource(VecSource);

    #[async_trait]
    impl RecordSource for ExpiringSource {
        fn revision(&self) -> u64 {
            self.0.revision()
        }
        async fn next_batch(&mut self, max: usize) -> Result<Vec<SourceRecord>, SecError> {
            self.0.next_batch(max).await
        }
        async fn finish(&mut self) -> Result<(), SecError> {
            Err(SecError::new(
                ErrorCode::StaleRevision,
                "scan lease expired",
            ))
        }
    }

    #[tokio::test]
    async fn expired_lease_yields_no_result() {
        let b = FakeBackend::new(8);
        let q = encode_fake_ciphertext(&[1.0, 0.0]);
        let mut src = ExpiringSource(VecSource::new(4, corpus(&[0.3, 0.4])));
        let e = full_scan_top_k(&mut src, &b, &plan_for(&b, 4), &q, 1, 1)
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::StaleRevision);
    }

    /// Backend returning a fixed score sequence (to inject NaN/Inf or wrong counts).
    struct Scripted {
        info: ContextInfo,
        scores: Mutex<Vec<Vec<f64>>>,
    }

    #[async_trait]
    impl CkksBackend for Scripted {
        async fn context_info(&self) -> Result<ContextInfo, SecError> {
            Ok(self.info.clone())
        }
        async fn export_public(&self) -> Result<PublicMaterial, SecError> {
            Err(SecError::internal())
        }
        async fn encrypt(&self, _: &[Vec<f64>]) -> Result<Vec<Vec<u8>>, SecError> {
            Err(SecError::internal())
        }
        async fn score_batch(
            &self,
            _: &EvalPlan,
            _: &[u8],
            _: &[&[u8]],
        ) -> Result<Vec<f64>, SecError> {
            Ok(self.scores.lock().unwrap().remove(0))
        }
    }

    #[tokio::test]
    async fn non_finite_or_miscounted_scores_are_errors() {
        let fake = FakeBackend::new(8);
        let q = encode_fake_ciphertext(&[1.0, 0.0]);
        for bad in [
            vec![vec![0.1, f64::NAN]],
            vec![vec![f64::INFINITY, 0.0]],
            vec![vec![0.1]],
        ] {
            let backend = Scripted {
                info: fake.info().clone(),
                scores: Mutex::new(bad),
            };
            let mut src = VecSource::new(1, corpus(&[0.1, 0.2]));
            let e = full_scan_top_k(&mut src, &backend, &plan_for(&fake, 1), &q, 2, 2)
                .await
                .unwrap_err();
            assert_eq!(e.code, ErrorCode::Internal);
        }
    }

    #[test]
    fn f32_boundary() {
        assert_eq!(score_to_f32(0.5).unwrap(), 0.5f32);
        assert_eq!(score_to_f32(-1.25).unwrap(), -1.25f32);
        assert!(score_to_f32(f64::NAN).is_err());
        assert!(score_to_f32(f64::INFINITY).is_err());
        assert!(score_to_f32(1e300).is_err());
        assert!(score_to_f32(f32::MAX as f64).is_ok());
        let hit = ScanHit {
            logical_id: id("a"),
            score: 0.25,
        };
        assert_eq!(hit.score_f32().unwrap(), 0.25);
        // Debug of a source record never shows ciphertext bytes.
        let r = SourceRecord {
            logical_id: id("a"),
            ciphertext: b"SECRET".to_vec(),
        };
        assert!(!format!("{r:?}").contains("SECRET"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn scan_matches_sort_oracle_for_any_batch_size(
            scores in proptest::collection::vec(-8i32..8, 0..60),
            k in 1usize..20,
            batch in 1usize..17,
        ) {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let b = FakeBackend::new(8);
            let q = encode_fake_ciphertext(&[1.0, 0.0]);
            let vals: Vec<f64> = scores.iter().map(|s| *s as f64 / 8.0).collect();
            let mut src = VecSource::new(9, corpus(&vals));
            let out = rt.block_on(full_scan_top_k(&mut src, &b, &plan_for(&b, 9), &q, k, batch)).unwrap();
            let mut oracle: Vec<(f64, String)> = vals.iter().enumerate()
                .map(|(i, s)| (*s, format!("r{i:03}"))).collect();
            oracle.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(&b.1)));
            oracle.truncate(k);
            let got: Vec<(f64, String)> = out.hits.iter()
                .map(|h| (h.score, h.logical_id.as_str().to_owned())).collect();
            prop_assert_eq!(got, oracle);
            prop_assert_eq!(out.scanned, vals.len() as u64);
        }
    }
}
