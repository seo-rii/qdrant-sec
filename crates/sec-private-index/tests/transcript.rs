//! Transcript privacy regression: what the server observes has one fixed shape for every
//! query, every k and every early-terminating search. Leaves are the only per-query values
//! and every bucket/frontier count is a function of the leaves alone.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use sec_private_index::geometry;
use sec_private_index::testing::TranscriptEvent;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Shape {
    Open(&'static str),
    Read {
        seq: u32,
        index: String,
        leaves: usize,
    },
    Stage {
        index: String,
        lens: BTreeSet<usize>,
    },
    Commit {
        indexes: Vec<String>,
        lens: BTreeSet<usize>,
        applied: bool,
    },
    Abort,
    Ack,
}

/// Shape of one operation's transcript; also checks that sizes depend on leaves only.
fn shape(p: &Params, events: &[TranscriptEvent], leaf_log: &mut Vec<u64>) -> Vec<Shape> {
    let height = |index: &str| {
        if index == "hnsw" {
            p.hnsw_oram.tree_height
        } else {
            p.result_oram.tree_height
        }
    };
    let mut union_per_index: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    // Per index: union of the paths of each window seq of the current session (a recovery
    // session replays from seq 0, so a lower seq restarts the elision set).
    let mut served: BTreeMap<String, BTreeMap<u32, BTreeSet<u64>>> = BTreeMap::new();
    let mut read_lens: BTreeSet<usize> = BTreeSet::new();
    let mut out = Vec::new();
    for e in events {
        out.push(match e {
            TranscriptEvent::Open { kind } => Shape::Open(kind),
            TranscriptEvent::Read {
                seq,
                index,
                leaves,
                buckets,
                elided,
                frontier,
                ciphertext_lens,
            } => {
                let h = height(index);
                let u = geometry::union(leaves, h).unwrap();
                let per_seq = served.entry(index.clone()).or_default();
                per_seq.retain(|s, _| s < seq);
                let earlier: BTreeSet<u64> = per_seq.values().flatten().copied().collect();
                let fresh = u.iter().filter(|b| !earlier.contains(b)).count();
                assert_eq!(
                    (*buckets, *elided),
                    (fresh, u.len() - fresh),
                    "bucket count is not a function of the leaves"
                );
                per_seq.insert(*seq, u.iter().copied().collect());
                assert_eq!(*frontier, geometry::frontier(&u, h).len());
                union_per_index.entry(index.clone()).or_default().extend(&u);
                leaf_log.extend(leaves);
                read_lens.extend(ciphertext_lens);
                assert!(read_lens.len() <= 2, "more than one bucket size per index");
                Shape::Read {
                    seq: *seq,
                    index: index.clone(),
                    leaves: leaves.len(),
                }
            }
            TranscriptEvent::Stage {
                index,
                ciphertext_lens,
                ..
            } => Shape::Stage {
                index: index.clone(),
                lens: ciphertext_lens.clone(),
            },
            TranscriptEvent::Commit {
                writeback,
                ciphertext_lens,
                applied,
                ..
            } => {
                // Write set = union of everything read in that index; genesis (no reads)
                // writes every bucket of the tree.
                for (index, n) in writeback {
                    let expected = match union_per_index.get(index) {
                        Some(u) => u.len(),
                        None => ((2u64 << height(index)) - 1) as usize,
                    };
                    assert_eq!(*n, expected);
                }
                Shape::Commit {
                    indexes: writeback.iter().map(|(i, _)| i.clone()).collect(),
                    lens: ciphertext_lens.clone(),
                    applied: *applied,
                }
            }
            TranscriptEvent::Abort => Shape::Abort,
            TranscriptEvent::Ack => Shape::Ack,
        });
    }
    out
}

#[test]
fn every_search_has_the_same_transcript_shape() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 41);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    // Very different queries: data points (often terminate early), far-away points, a
    // negated vector, and different k.
    let mut queries: Vec<(Vec<f32>, usize)> = Vec::new();
    for i in 0..12 {
        queries.push((data[i * 5].clone(), 1 + i % 5));
    }
    for q in clustered(8, p.dim as usize, 2, 2.0, 42) {
        queries.push((q, 5));
    }
    queries.push((data[0].iter().map(|x| -x).collect(), 3));
    let mut reference: Option<Vec<Shape>> = None;
    let mut early = 0;
    let mut full = 0;
    let mut leaves = Vec::new();
    for (q, k) in &queries {
        s.clear_transcript();
        let hits = rt.block_on(c.search(q, *k)).unwrap();
        assert_eq!(hits.len(), *k);
        let trace = c.last_search_trace().unwrap();
        assert_eq!(
            trace.rounds.len() as u32,
            p.budget.upper_rounds + p.budget.base_rounds
        );
        if trace.rounds.last().unwrap().is_empty() {
            early += 1;
        } else {
            full += 1;
        }
        let sh = shape(&p, &s.transcript(), &mut leaves);
        assert_eq!(
            sh.iter()
                .filter(|x| matches!(x, Shape::Read { .. }))
                .count() as u32,
            p.total_windows()
        );
        match &reference {
            None => reference = Some(sh),
            Some(r) => assert_eq!(&sh, r, "transcript shape depends on the query"),
        }
    }
    assert!(early > 0, "no early-terminating query was exercised");
    assert!(full > 0, "no full-budget query was exercised");
    // Every read path is a fresh uniform leaf: a coarse uniformity check over all windows.
    let leaf_count = 1u64 << p.hnsw_oram.tree_height;
    let mut hist = vec![0usize; leaf_count as usize];
    for l in &leaves {
        hist[*l as usize] += 1;
    }
    let expected = leaves.len() as f64 / leaf_count as f64;
    let chi2: f64 = hist
        .iter()
        .map(|h| (*h as f64 - expected).powi(2) / expected)
        .sum();
    // 31 degrees of freedom: p < 1e-6 above ~80.
    assert!(
        chi2 < 80.0,
        "leaf distribution is not uniform: chi2={chi2:.1}"
    );
    audit(&p, &c, &s);
}

#[test]
fn genesis_has_a_fixed_shape() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 43);
    let mut shapes = Vec::new();
    for seed in [1u64, 2] {
        let dir = tempfile::tempdir().unwrap();
        let s = server(&p);
        let mut c = client(&p, dir.path(), &s);
        let other = clustered(p.n, p.dim as usize, 3, 0.5, seed);
        let input = if seed == 1 { &data } else { &other };
        rt().block_on(c.bulk_load(records(input), None)).unwrap();
        let mut leaves = Vec::new();
        shapes.push(shape(&p, &s.transcript(), &mut leaves));
        assert!(leaves.is_empty());
    }
    assert_eq!(shapes[0], shapes[1]);
}

/// Conditional (joint) transcript test, end to end. The marginal check above only sees the
/// histogram of all leaves; this one asks what the server can infer from the *order* of the
/// leaves of one session: a leaf that repeats a leaf already read earlier in the same session.
/// With deferred eviction, real and dummy slots must repeat earlier leaves at the same rate,
/// and the number of repeats a session shows must not predict how many real nodes it fetched
/// (an early-termination classifier: below/above the median real-fetch count).
#[test]
fn real_and_dummy_slots_are_jointly_indistinguishable() {
    let p = Params::recall_1000();
    let data = clustered(p.n, p.dim as usize, 8, 0.3, 61);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let leaf_count = (1u64 << p.hnsw_oram.tree_height) as f64;
    let hnsw_windows = (p.budget.upper_rounds + p.budget.base_rounds) as usize;
    // Data points (early termination) and far-away points (full budget).
    let mut queries: Vec<Vec<f32>> = (0..24).map(|i| data[i * 13].clone()).collect();
    queries.extend(clustered(24, p.dim as usize, 3, 2.0, 62));
    let (mut real_obs, mut real_exp, mut dummy_obs, mut dummy_exp) = (0f64, 0f64, 0f64, 0f64);
    // Per session: (real fetches, server-visible repeat count).
    let mut sessions: Vec<(usize, usize)> = Vec::new();
    for (i, q) in queries.iter().enumerate() {
        s.clear_transcript();
        // Fixed operation seeds: the statistic is deterministic.
        let mut seed = [0x5e; 32];
        seed[0] = i as u8;
        c.set_next_op_seed(seed);
        rt.block_on(c.search(q, 10)).unwrap();
        let rounds = c.last_search_trace().unwrap().rounds.clone();
        let reads: Vec<Vec<u64>> = s
            .transcript()
            .iter()
            .filter_map(|e| match e {
                TranscriptEvent::Read { index, leaves, .. } if index == "hnsw" => {
                    Some(leaves.clone())
                }
                _ => None,
            })
            .collect();
        assert_eq!(reads.len(), hnsw_windows);
        let mut seen: BTreeSet<u64> = BTreeSet::new();
        let mut repeats = 0usize;
        for (w, leaves) in reads.iter().enumerate() {
            let reals = rounds[w].len();
            for (i, l) in leaves.iter().enumerate() {
                let expected = seen.len() as f64 / leaf_count;
                let hit = seen.contains(l);
                repeats += usize::from(hit);
                if i < reals {
                    real_obs += f64::from(u8::from(hit));
                    real_exp += expected;
                } else {
                    dummy_obs += f64::from(u8::from(hit));
                    dummy_exp += expected;
                }
            }
            seen.extend(leaves.iter().copied());
        }
        sessions.push((rounds.iter().map(Vec::len).sum(), repeats));
    }
    let real_ratio = real_obs / real_exp;
    let dummy_ratio = dummy_obs / dummy_exp;
    // Classifier: fewer repeats than the median predicts "many real fetches".
    let median = |mut v: Vec<usize>| {
        v.sort_unstable();
        v[v.len() / 2]
    };
    let real_median = median(sessions.iter().map(|x| x.0).collect());
    let repeat_median = median(sessions.iter().map(|x| x.1).collect());
    let spread =
        sessions.iter().map(|x| x.0).max().unwrap() - sessions.iter().map(|x| x.0).min().unwrap();
    assert!(
        spread > 40,
        "queries did not vary the number of real fetches"
    );
    let correct = sessions
        .iter()
        .filter(|(real, rep)| (*real >= real_median) == (*rep < repeat_median))
        .count();
    let accuracy = correct as f64 / sessions.len() as f64;
    println!(
        "same-session repeat rate: real {real_ratio:.3}x, dummy {dummy_ratio:.3}x uniform; \
         repeat-count classifier accuracy {accuracy:.2}"
    );
    assert!(
        (0.85..1.15).contains(&real_ratio) && (0.85..1.15).contains(&dummy_ratio),
        "same-session repeat rate: real {real_ratio:.3}x, dummy {dummy_ratio:.3}x uniform"
    );
    assert!(
        accuracy < 0.68,
        "repeat count predicts the real-fetch count: accuracy {accuracy:.2}"
    );
    audit(&p, &c, &s);
}
