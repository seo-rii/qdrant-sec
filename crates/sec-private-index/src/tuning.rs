//! Recommended HNSW and search-budget parameters (PRIVATE_INDEX §13.2).
//!
//! Recall of the fixed-budget search is set almost entirely by how many layer-0 nodes it
//! evaluates. The HNSW graph itself is not the limit: with an unbounded budget the planner
//! matches a textbook HNSW search (recall@10 ≥ 0.988 on every measured N = 1k corpus at
//! `ef = 128`; both reach 0.988–0.989 on uniform d = 768). What the budget must cover depends
//! on the data. At N = 10k the measured structured corpora (the grid's clustered, duplicate,
//! near-tie and outlier corpora at d = 128; clustered at d ≥ 768) reach the spec §22 target
//! (mean ≥ 0.95, p10 ≥ 0.90) after evaluating ≤ 20 % of N; unstructured data (uniform in
//! `[-1, 1]^d`, with half the queries fresh random directions) has no near neighbours and
//! needs ≈ 40 % of N at d = 128 and ≈ 80–90 % at d ≥ 768 (measured with
//! `tests/quality_grid.rs`, see PRIVATE_INDEX §13.2).
//!
//! [`recommended`] sizes the budget for the worst grid corpus with a margin, so its defaults
//! meet the target on every grid corpus for N ≤ 10k. Everything it returns is a public
//! manifest parameter: the transcript shape stays a function of the manifest only.
//!
//! `ef_search` is set to the layer-0 fetch capacity (`paths_per_round × base_rounds`). The
//! planner's beam then never terminates before the budget is spent, so every padded round
//! fetches a real node instead of a dummy (the transcript is identical either way). A smaller
//! `ef_search` only stops the search earlier inside the same transcript and never raises
//! recall.

use sec_protocol::manifest::{HnswParams, SearchBudget, hard_limits};

/// `m` of the recommended graph (level-0 slots are `2m`).
pub const RECOMMENDED_M: u32 = 16;
/// `ef_construction` of the recommended graph.
pub const RECOMMENDED_EF_CONSTRUCTION: u32 = 200;
/// Upper-layer rounds of the recommended budget (recall depends on total fetches, not on how
/// many of them go to the upper layers).
pub const RECOMMENDED_UPPER_ROUNDS: u32 = 2;

/// Fraction of the capacity the layer-0 budget should be able to fetch so that the worst
/// grid corpus (uniform) meets spec §22 at this capacity and dimension.
///
/// Measured needs (fraction of N evaluated for mean ≥ 0.95 and p10 ≥ 0.90 on uniform data):
/// d = 128: 0.73 at N = 1k, 0.40 at N = 10k; d = 768: 0.93 / 0.80; d = 1536: 0.86 / 0.90.
/// With a margin of ≈ 0.1: d ≤ 128 gets 0.85 at N ≤ 1k falling log-linearly to 0.5 at 10k;
/// d ≥ 512 gets 1.0 (an exhaustive graph traversal); in between, log-linear in d. Beyond 10k
/// the d ≤ 128 line is extrapolated with a floor of 0.25; that range is not measured.
pub fn worst_case_fetch_fraction(capacity: u32, dimension: u32) -> f64 {
    let n = f64::from(capacity.max(1));
    let decades = (n.log10() - 3.0).max(0.0);
    let low_d = (0.85 - 0.35 * decades).max(0.25);
    let t = ((f64::from(dimension.max(1)).log2() - 7.0) / 2.0).clamp(0.0, 1.0);
    (low_d + (1.0 - low_d) * t).min(1.0)
}

/// Recommended parameters for `capacity` nodes of dimension `dimension`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    pub hnsw: HnswParams,
    pub upper_rounds: u32,
    pub base_rounds: u32,
    pub paths_per_round: u32,
}

impl Recommendation {
    /// Layer-0 nodes the budget can fetch.
    pub fn base_fetches(&self) -> u64 {
        u64::from(self.base_rounds) * u64::from(self.paths_per_round)
    }

    /// The search budget with the given result phase.
    pub fn budget(
        &self,
        result_rounds: u32,
        result_paths_per_round: u32,
        fixed_result_k: u32,
    ) -> SearchBudget {
        SearchBudget {
            upper_rounds: self.upper_rounds,
            base_rounds: self.base_rounds,
            paths_per_round: self.paths_per_round,
            result_rounds,
            result_paths_per_round,
            fixed_result_k,
        }
    }
}

/// HNSW layers for `capacity` nodes: `ceil(log_m N)`, at least 2.
pub fn recommended_layers(capacity: u32, m: u32) -> u32 {
    let n = f64::from(capacity.max(2));
    ((n.ln() / f64::from(m.max(2)).ln()).ceil() as u32).clamp(2, 8)
}

/// Layer-0 rounds that fetch `fetches` nodes at `paths` per round, plus one round of slack
/// (the first base rounds are not full: their frontier is still small).
pub fn base_rounds_for(fetches: u64, paths: u32) -> u32 {
    u32::try_from(fetches.div_ceil(u64::from(paths.max(1))) + 1).unwrap_or(u32::MAX)
}

/// Recommended parameters, sized by [`worst_case_fetch_fraction`] (or by `fetch_fraction`
/// when given), within `max_paths` paths per round and `max_hnsw_rounds` HNSW rounds
/// (`upper_rounds + base_rounds`). When the limits cannot hold the recommended budget the
/// largest budget that fits is returned; compare [`Recommendation::base_fetches`] with the
/// capacity to see what was given up.
pub fn recommended(
    capacity: u32,
    dimension: u32,
    fetch_fraction: Option<f64>,
    max_paths: u32,
    max_hnsw_rounds: u32,
) -> Recommendation {
    let fraction = fetch_fraction
        .unwrap_or_else(|| worst_case_fetch_fraction(capacity, dimension))
        .clamp(0.0, 1.0);
    let fetches = ((f64::from(capacity) * fraction).ceil() as u64).max(1);
    let paths = max_paths.clamp(1, hard_limits::MAX_PATHS_PER_ROUND);
    let upper_rounds = RECOMMENDED_UPPER_ROUNDS.min(max_hnsw_rounds.saturating_sub(1));
    let base_rounds = base_rounds_for(fetches, paths)
        .min(max_hnsw_rounds.saturating_sub(upper_rounds))
        .max(1);
    let ef_search = u32::try_from(u64::from(base_rounds) * u64::from(paths)).unwrap_or(u32::MAX);
    Recommendation {
        hnsw: HnswParams {
            m: RECOMMENDED_M,
            ef_construction: RECOMMENDED_EF_CONSTRUCTION,
            ef_search,
            max_layers: recommended_layers(capacity, RECOMMENDED_M),
            fixed_neighbor_slots: 2 * RECOMMENDED_M,
        },
        upper_rounds,
        base_rounds,
        paths_per_round: paths,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fraction_follows_the_measured_anchors() {
        let f = worst_case_fetch_fraction;
        assert!((f(1000, 128) - 0.85).abs() < 1e-9);
        assert!((f(500, 64) - 0.85).abs() < 1e-9);
        assert!((f(10_000, 128) - 0.5).abs() < 1e-9);
        assert_eq!(f(1000, 768), 1.0);
        assert_eq!(f(10_000, 1536), 1.0);
        assert!(f(10_000, 256) > 0.5 && f(10_000, 256) < 1.0);
        assert!((f(1_000_000, 128) - 0.25).abs() < 1e-9);
    }

    #[test]
    fn recommendation_fits_the_limits_and_fills_the_budget() {
        let r = recommended(10_000, 128, None, 64, 4096);
        assert_eq!(r.paths_per_round, 64);
        assert_eq!(r.upper_rounds, 2);
        assert!(r.base_fetches() >= 5000);
        assert_eq!(u64::from(r.hnsw.ef_search), r.base_fetches());
        assert_eq!(r.hnsw.max_layers, 4);
        assert_eq!(r.hnsw.fixed_neighbor_slots, 32);
        // Tight limits: the budget shrinks to fit.
        let r = recommended(10_000, 768, None, 16, 100);
        assert_eq!(r.upper_rounds + r.base_rounds, 100);
        assert_eq!(r.paths_per_round, 16);
        // An explicit fraction wins.
        let r = recommended(10_000, 768, Some(0.2), 64, 4096);
        assert_eq!(r.base_rounds, base_rounds_for(2000, 64));
        assert_eq!(recommended_layers(1000, 16), 3);
        assert_eq!(recommended_layers(64, 16), 2);
    }

    /// Root cause of the low grid recall: with `ef_search` below the fetch capacity the beam
    /// ended (or was cut) long before the budget, so most padded rounds fetched dummies. With
    /// the recommended `ef_search` every round after the first few fetches real nodes.
    #[test]
    fn recommended_ef_search_spends_the_whole_budget() {
        use crate::hnsw::{HnswGraph, prepare_vector};
        use crate::search::{SearchConfig, run_plain};
        use sec_protocol::profile::Distance;
        let (n, d) = (600usize, 16u32);
        let mut r = crate::rng::seeded([4; 32]);
        let mut vec = || {
            let v: Vec<f32> = (0..d)
                .map(|_| (crate::rng::unit_open(&mut r) * 2.0 - 1.0) as f32)
                .collect();
            prepare_vector(Distance::Cosine, d, &v).unwrap()
        };
        let data: Vec<Vec<f32>> = (0..n).map(|_| vec()).collect();
        let q = vec();
        let rec = recommended(n as u32, d, Some(0.5), 16, 4096);
        let g = HnswGraph::build(&rec.hnsw, data, [9; 32]).unwrap();
        let cfg = |ef: usize| SearchConfig {
            paths_per_round: rec.paths_per_round as usize,
            upper_rounds: rec.upper_rounds,
            base_rounds: rec.base_rounds,
            ef,
            k: 10,
        };
        let full = run_plain(&g, cfg(rec.hnsw.ef_search as usize), q.clone()).unwrap();
        let narrow = run_plain(&g, cfg(16), q).unwrap();
        let cap = rec.base_fetches() as usize;
        let p = rec.paths_per_round as usize;
        assert!(
            full.evaluated.len() * 10 >= cap * 9,
            "{} of {cap}",
            full.evaluated.len()
        );
        assert!(full.rounds[3..].iter().all(|r| r.len() == p));
        assert!(narrow.evaluated.len() < full.evaluated.len());
        assert!(narrow.rounds.last().unwrap().is_empty());
        // Same expansion order until the narrow beam stops, so the best hit is no worse.
        assert!(full.top[0].score >= narrow.top[0].score);
    }
}
