//! Encrypted vs plaintext: with the same graph seed, the oblivious client visits exactly the
//! nodes the plaintext fixed-budget planner visits, round by round, and returns the same
//! ranked results.

mod common;

use common::*;
use sec_private_index::hnsw::{HnswGraph, prepare_vector};
use sec_private_index::search::{SearchConfig, run_plain};

fn compare(p: &Params, data: &[Vec<f32>], queries: &[Vec<f32>], k: usize) {
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(p, data, dir.path());
    let prepared: Vec<Vec<f32>> = data
        .iter()
        .map(|v| prepare_vector(p.distance, p.dim, v).unwrap())
        .collect();
    let graph = HnswGraph::build(&p.hnsw, prepared, [7; 32]).unwrap();
    let st = c.state().unwrap();
    assert_eq!(st.entry_node, graph.entry);
    assert_eq!(st.entry_level, graph.entry_level());
    let pi = manifest(p).manifest.private_index.unwrap();
    let rt = rt();
    for q in queries {
        let hits = rt.block_on(c.search(q, k)).unwrap();
        let plain = run_plain(
            &graph,
            SearchConfig::from_params(&pi, k),
            prepare_vector(p.distance, p.dim, q).unwrap(),
        )
        .unwrap();
        let trace = c.last_search_trace().unwrap();
        assert_eq!(trace.rounds, plain.rounds, "visited sets differ per round");
        assert_eq!(trace.evaluated, plain.evaluated);
        let plain_top: Vec<(u32, f64)> = plain.top.iter().map(|s| (s.id, s.score)).collect();
        assert_eq!(trace.top, plain_top);
        let hit_ids: Vec<usize> = hits.iter().map(|h| doc_index(&h.logical_id)).collect();
        let plain_ids: Vec<usize> = plain.top.iter().map(|s| s.id as usize).collect();
        assert_eq!(hit_ids, plain_ids);
        for (h, s) in hits.iter().zip(&plain.top) {
            assert_eq!(h.score, s.score as f32);
        }
    }
    audit(p, &c, &s);
    // Superseded bucket versions are collected: the current one plus the one before it (read
    // by the `StaleRoot` tamper) at most, however many searches ran.
    assert!(s.max_versions_per_bucket() <= 2);
}

#[test]
fn encrypted_search_equals_plaintext_planner_small() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 21);
    let queries = clustered(25, p.dim as usize, 6, 0.3, 22);
    compare(&p, &data, &queries, 5);
    compare(&p, &data, &queries[..5], 1);
}

#[test]
fn encrypted_search_equals_plaintext_planner_dot_product() {
    let mut p = Params::small();
    p.distance = sec_protocol::profile::Distance::Dot;
    let data = clustered(p.n, p.dim as usize, 3, 0.4, 23);
    let queries = clustered(10, p.dim as usize, 3, 0.4, 24);
    compare(&p, &data, &queries, 3);
}

#[test]
fn encrypted_search_equals_plaintext_planner_1000() {
    let p = Params::recall_1000();
    let data = clustered(p.n, p.dim as usize, 20, 0.3, 25);
    let queries = clustered(6, p.dim as usize, 20, 0.3, 26);
    compare(&p, &data, &queries, 10);
}
