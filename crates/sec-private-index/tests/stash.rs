//! Stash bound: with a small bucket size the stash stays within `max_stash_blocks` over
//! thousands of searches (client level) and tens of thousands of accesses (ORAM level), and
//! the Path ORAM invariant holds throughout.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use sec_private_index::oram::{OramGeometry, OramSession, OramState};
use sec_private_index::{geometry, hnsw_index, result_index};
use sec_protocol::manifest::SearchBudget;

fn small_z() -> Params {
    let mut p = Params::small();
    p.n = 48;
    p.hnsw_oram.bucket_size = 2;
    p.result_oram.bucket_size = 2;
    p.max_stash = 16;
    p.budget = SearchBudget {
        upper_rounds: 1,
        base_rounds: 3,
        paths_per_round: 2,
        result_rounds: 1,
        result_paths_per_round: 2,
        fixed_result_k: 2,
    };
    p
}

#[test]
fn stash_stays_bounded_over_thousands_of_searches_with_z2() {
    let p = small_z();
    let data = clustered(p.n, p.dim as usize, 4, 0.3, 61);
    let queries = clustered(64, p.dim as usize, 4, 0.5, 62);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let mut max_hnsw = 0;
    let mut max_result = 0;
    let searches = 2000;
    for i in 0..searches {
        let hits = rt
            .block_on(c.search(&queries[i % queries.len()], 2))
            .unwrap();
        assert_eq!(hits.len(), 2);
        let st = c.state().unwrap();
        max_hnsw = max_hnsw.max(st.hnsw.stash.len());
        max_result = max_result.max(st.result.stash.len());
        assert!(st.hnsw.stash.len() as u32 <= p.max_stash);
        assert!(st.result.stash.len() as u32 <= p.max_stash);
        if i % 250 == 0 {
            audit(&p, &c, &s);
        }
    }
    audit(&p, &c, &s);
    assert_eq!(s.committed_operations(), searches + 1);
    println!("Z=2, {searches} searches: max stash hnsw={max_hnsw} result={max_result}");
}

/// Direct ORAM run: a full tree (one block per leaf, Z=2 and Z=3), 20 000 windows.
#[test]
fn oram_stash_bound_over_many_accesses() {
    for (z, bound) in [(2u32, 20usize), (3, 12)] {
        let geom = OramGeometry {
            height: 7,
            bucket_size: z,
            block_size: 4,
        };
        let n = geom.leaf_count() as u32;
        let blocks: Vec<Vec<u8>> = (0..n).map(|i| i.to_be_bytes().to_vec()).collect();
        let mut rng = ChaCha20Rng::seed_from_u64(u64::from(z));
        let (mut state, mut tree) = OramState::genesis(&geom, blocks, &mut rng, bound).unwrap();
        let mut max_stash = 0;
        let mut accesses = 0u64;
        for op in 0..2500u64 {
            let mut session =
                OramSession::new(geom, state.clone(), ChaCha20Rng::seed_from_u64(1000 + op));
            for _ in 0..8 {
                let real: Vec<u32> = (0..4)
                    .map(|_| rng.next_u32() % n)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let leaves = session.plan(&real, 4).unwrap();
                for b in geometry::union(&leaves, geom.height).unwrap() {
                    if session.needs_bucket(b) {
                        session.absorb_bucket(b, tree[&b].clone()).unwrap();
                    }
                }
                session.record_window(&leaves, &[]);
                for (id, d) in real.iter().zip(session.finish_access(&real).unwrap()) {
                    assert_eq!(d, id.to_be_bytes().to_vec());
                }
                accesses += real.len() as u64;
            }
            let wb = session.finish().unwrap();
            let written: BTreeMap<_, _> = wb.buckets;
            for (b, slots) in written {
                tree.insert(b, slots);
            }
            state = wb.state;
            max_stash = max_stash.max(state.stash.len());
            assert!(
                state.stash.len() <= bound,
                "Z={z}: stash {}",
                state.stash.len()
            );
            if op % 500 == 0 {
                state.check_tree(&geom, &tree).unwrap();
            }
        }
        state.check_tree(&geom, &tree).unwrap();
        println!("Z={z}: {accesses} accesses, max stash {max_stash} (bound {bound})");
    }
}

/// Regression: a stash that outgrew `max_stash_blocks` after a search used to fail the
/// operation with `BUDGET_EXCEEDED` after the reads were on the server. Recovery replays the
/// same seed and hit the same overflow, so the collection stayed `recovery_required` until an
/// owner rebuild. Now the bound is soft after reads: the search commits, the checkpoint stores
/// the whole stash, reopening from disk works, and later searches keep working.
#[test]
fn stash_overflow_after_reads_commits_and_survives_a_reopen() {
    let mut p = small_z();
    // Z = 1 (one block per bucket, 64 leaves for 48 blocks) puts real pressure on the stash.
    p.hnsw_oram.bucket_size = 1;
    p.result_oram.bucket_size = 1;
    p.hnsw_oram.tree_height = 6;
    p.result_oram.tree_height = 6;
    let data = clustered(p.n, p.dim as usize, 4, 0.3, 71);
    let queries = clustered(64, p.dim as usize, 4, 0.5, 72);
    // The smallest bound the genesis build accepts (genesis still refuses an overflow: it has
    // read nothing, so failing there is safe).
    let mut bound = 1;
    let (s, mut c, dir) = loop {
        p.max_stash = bound;
        let dir = tempfile::tempdir().unwrap();
        let s = server(&p);
        let mut c = client(&p, dir.path(), &s);
        if rt()
            .block_on(c.bulk_load(records(&data), Some([7; 32])))
            .is_ok()
        {
            break (s, c, dir);
        }
        bound += 1;
    };
    let rt = rt();
    let mut overflowed = 0;
    for i in 0..200 {
        let hits = rt
            .block_on(c.search(&queries[i % queries.len()], 2))
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert!(!c.needs_recovery());
        if c.stash_over_bound() {
            overflowed += 1;
        }
    }
    assert!(
        overflowed > 0,
        "the configuration never overflowed (bound {bound})"
    );
    let st = c.state().unwrap();
    c.audit(
        &s.bucket_versions(&hnsw_index()),
        &s.bucket_versions(&result_index()),
    )
    .expect("audit");
    assert_eq!(st.access_revision, s.head().access_revision);
    // Reopen from the on-disk checkpoint (possibly holding an overflowed stash) and continue.
    let commitment = c.checkpoint_commitment();
    drop(c);
    let mut c = client(&p, dir.path(), &s);
    assert_eq!(c.checkpoint_commitment(), commitment);
    for q in queries.iter().take(20) {
        assert_eq!(rt.block_on(c.search(q, 2)).unwrap().len(), 2);
    }
    assert_eq!(s.committed_operations(), 1 + 200 + 20);
    println!("bound {bound}: {overflowed}/200 searches ended over the bound");
}
