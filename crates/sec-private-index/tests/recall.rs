//! Recall@k of the private (encrypted, fixed-budget) search against an exact brute-force
//! oracle. The small test always runs; the large one is `#[ignore]` (run with
//! `cargo test --release -p sec-private-index --test recall -- --ignored`).

mod common;

use common::*;
use sec_protocol::manifest::{HnswParams, SearchBudget};

struct Report {
    mean: f64,
    p10: f64,
    /// Mean fraction of the collection fetched as real node blocks per query.
    real_fraction: f64,
    /// Fraction of the collection covered by the padded fixed budget (paths fetched / n).
    budget_fraction: f64,
}

fn measure(p: &Params, clusters: usize, queries: usize, k: usize) -> Report {
    let data = clustered(p.n, p.dim as usize, clusters, 0.3, 31);
    let qs = clustered(queries, p.dim as usize, clusters, 0.3, 32);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(p, &data, dir.path());
    let rt = rt();
    let mut recalls = Vec::with_capacity(queries);
    let mut real = 0usize;
    for q in &qs {
        let hits = rt.block_on(c.search(q, k)).unwrap();
        assert_eq!(hits.len(), k);
        let truth = brute_force(&data, q, k, true);
        let got: Vec<usize> = hits.iter().map(|h| doc_index(&h.logical_id)).collect();
        recalls.push(truth.iter().filter(|t| got.contains(t)).count() as f64 / k as f64);
        real += c
            .last_search_trace()
            .unwrap()
            .rounds
            .iter()
            .map(Vec::len)
            .sum::<usize>();
    }
    audit(p, &c, &s);
    recalls.sort_by(f64::total_cmp);
    let b = &p.budget;
    let r = Report {
        mean: recalls.iter().sum::<f64>() / queries as f64,
        p10: recalls[queries / 10],
        real_fraction: real as f64 / (queries * p.n) as f64,
        budget_fraction: f64::from((b.upper_rounds + b.base_rounds) * b.paths_per_round)
            / p.n as f64,
    };
    println!(
        "n={} d={} k={k} queries={queries}: recall mean={:.3} p10={:.3}; real nodes fetched \
         {:.1}% of n; padded path budget {:.1}% of n",
        p.n,
        p.dim,
        r.mean,
        r.p10,
        100.0 * r.real_fraction,
        100.0 * r.budget_fraction
    );
    r
}

/// Cosine score of `v` against `q` (both raw, unnormalized).
fn cosine(q: &[f32], v: &[f32]) -> f64 {
    let dot: f64 = q
        .iter()
        .zip(v)
        .map(|(a, b)| f64::from(*a) * f64::from(*b))
        .sum();
    let n = |x: &[f32]| x.iter().map(|y| f64::from(*y).powi(2)).sum::<f64>().sqrt();
    dot / (n(q) * n(v))
}

/// Score-based recall@k: a hit counts when its true score reaches the oracle's k-th score
/// (ids of tied copies are interchangeable, so id-overlap would punish a correct answer).
fn measure_scores(p: &Params, data: &[Vec<f32>], qs: &[Vec<f32>], k: usize) -> (f64, f64) {
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(p, data, dir.path());
    let rt = rt();
    let mut recalls = Vec::with_capacity(qs.len());
    for q in qs {
        let hits = rt.block_on(c.search(q, k)).unwrap();
        assert_eq!(hits.len(), k);
        let truth = brute_force(data, q, k, true);
        let kth = cosine(q, &data[truth[k - 1]]);
        let ok = hits
            .iter()
            .filter(|h| cosine(q, &data[doc_index(&h.logical_id)]) >= kth - 1e-6)
            .count();
        recalls.push(ok as f64 / k as f64);
    }
    audit(p, &c, &s);
    recalls.sort_by(f64::total_cmp);
    let mean = recalls.iter().sum::<f64>() / recalls.len() as f64;
    (mean, recalls[recalls.len() / 10])
}

/// Regression for the HNSW duplicate collapse: with exact copies the neighbour heuristic used
/// to leave copies with a single out-link and most of level 0 unreachable, so encrypted search
/// returned far-off results (top-1 score around -0.05 on random data).
#[test]
fn recall_at_10_with_exact_duplicates() {
    let p = Params::recall_1000();
    // 200 distinct clustered values, five interleaved copies each.
    let values = clustered(200, p.dim as usize, 20, 0.3, 41);
    let data: Vec<Vec<f32>> = (0..p.n).map(|i| values[i % values.len()].clone()).collect();
    let mut qs = clustered(15, p.dim as usize, 20, 0.3, 42);
    qs.extend((0..15).map(|i| data[(i * 67) % p.n].clone()));
    let (mean, p10) = measure_scores(&p, &data, &qs, 10);
    println!(
        "duplicates: n={} distinct=200 recall mean={mean:.3} p10={p10:.3}",
        p.n
    );
    assert!(mean >= 0.90, "mean recall {mean:.3}");
    assert!(p10 >= 0.70, "p10 recall {p10:.3}");
}

#[test]
fn recall_at_10_on_1000_points() {
    let p = Params::recall_1000();
    let r = measure(&p, 20, 30, 10);
    assert!(r.mean >= 0.90, "mean recall {:.3}", r.mean);
    assert!(r.p10 >= 0.70, "p10 recall {:.3}", r.p10);
    assert!(r.budget_fraction < 0.3, "budget is not sub-linear");
}

#[test]
#[ignore = "large: run in release with --ignored"]
fn recall_at_10_on_4096_points_meets_targets() {
    let p = Params::recall(
        4096,
        HnswParams {
            m: 16,
            ef_construction: 200,
            ef_search: 128,
            max_layers: 4,
            fixed_neighbor_slots: 32,
        },
        SearchBudget {
            upper_rounds: 4,
            base_rounds: 40,
            paths_per_round: 16,
            result_rounds: 2,
            result_paths_per_round: 5,
            fixed_result_k: 10,
        },
    );
    let r = measure(&p, 32, 100, 10);
    assert!(r.mean >= 0.95, "mean recall {:.3}", r.mean);
    assert!(r.p10 >= 0.90, "p10 recall {:.3}", r.p10);
    assert!(
        r.budget_fraction <= 0.2,
        "budget must stay well below brute force"
    );
}
