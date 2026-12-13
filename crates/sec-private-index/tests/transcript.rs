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
        lens: BTreeSet<usize>,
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
    let mut out = Vec::new();
    for e in events {
        out.push(match e {
            TranscriptEvent::Open { kind } => Shape::Open(kind),
            TranscriptEvent::Read {
                seq,
                index,
                leaves,
                buckets,
                frontier,
                ciphertext_lens,
            } => {
                let h = height(index);
                let u = geometry::union(leaves, h).unwrap();
                assert_eq!(
                    *buckets,
                    u.len(),
                    "bucket count is not a function of the leaves"
                );
                assert_eq!(*frontier, geometry::frontier(&u, h).len());
                union_per_index.entry(index.clone()).or_default().extend(&u);
                leaf_log.extend(leaves);
                Shape::Read {
                    seq: *seq,
                    index: index.clone(),
                    leaves: leaves.len(),
                    lens: ciphertext_lens.clone(),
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
