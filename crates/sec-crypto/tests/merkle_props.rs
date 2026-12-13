//! Property tests for the ORAM-tree Merkle verification (design doc §12.1, §12.2, §12.5):
//! random trees, random leaf sets (with duplicates), and every kind of tampering.

use std::collections::HashMap;

use proptest::prelude::*;
use sec_crypto::merkle::{
    self, IntegrityViolation, bucket_count, frontier, full_tree, recompute_root_with_updates,
    union_of_paths, verify_window,
};
use sec_protocol::Digest32;
use sec_protocol::ids::IndexName;
use sec_protocol::wire::{BucketWire, FrontierHash};

fn idx() -> IndexName {
    IndexName::new("hnsw").unwrap()
}

#[derive(Debug, Clone)]
struct Tree {
    height: u32,
    buckets: Vec<BucketWire>,
}

fn tree_strategy() -> impl Strategy<Value = Tree> {
    (1u32..=6).prop_flat_map(|h| {
        let n = bucket_count(h) as usize;
        (
            Just(h),
            proptest::collection::vec(
                (any::<u64>(), proptest::collection::vec(any::<u8>(), 0..24)),
                n,
            ),
        )
            .prop_map(|(height, contents)| Tree {
                height,
                buckets: contents
                    .into_iter()
                    .enumerate()
                    .map(|(i, (rev, ct))| BucketWire {
                        bucket_id: i as u64,
                        write_revision: rev,
                        ciphertext: ct,
                    })
                    .collect(),
            })
    })
}

struct Window {
    leaves: Vec<u64>,
    buckets: Vec<BucketWire>,
    frontier: Vec<FrontierHash>,
    root: Digest32,
}

fn window(t: &Tree, raw_leaves: &[u64]) -> Window {
    let full = full_tree(&idx(), t.height, &t.buckets).unwrap();
    let hashes: HashMap<u64, Digest32> = full.node_hashes.into_iter().collect();
    let leaves: Vec<u64> = raw_leaves
        .iter()
        .map(|l| l % merkle::leaf_count(t.height))
        .collect();
    let union = union_of_paths(&leaves, t.height).unwrap();
    Window {
        buckets: union
            .iter()
            .map(|i| t.buckets[*i as usize].clone())
            .collect(),
        frontier: frontier(&union, t.height)
            .into_iter()
            .map(|id| FrontierHash {
                bucket_id: id,
                hash: hashes[&id],
            })
            .collect(),
        leaves,
        root: full.root,
    }
}

fn check(t: &Tree, w: &Window) -> Result<(), IntegrityViolation> {
    verify_window(
        &idx(),
        t.height,
        &w.leaves,
        &w.buckets,
        &w.frontier,
        &w.root,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn honest_windows_verify(t in tree_strategy(), raw in proptest::collection::vec(any::<u64>(), 1..10)) {
        let w = window(&t, &raw);
        prop_assert!(check(&t, &w).is_ok());
        // Duplicated leaves give the same union and still verify.
        let mut dup = w.leaves.clone();
        dup.extend_from_slice(&w.leaves);
        let w2 = Window { leaves: dup, ..window(&t, &raw) };
        prop_assert!(check(&t, &w2).is_ok());
    }

    #[test]
    fn any_ciphertext_byte_flip_is_detected(
        t in tree_strategy(),
        raw in proptest::collection::vec(any::<u64>(), 1..6),
        which in any::<prop::sample::Index>(),
        bit in 0u8..8,
        extend in any::<bool>(),
    ) {
        let mut w = window(&t, &raw);
        let i = which.index(w.buckets.len());
        let ct = &mut w.buckets[i].ciphertext;
        if ct.is_empty() || extend {
            ct.push(1 << bit);
        } else {
            let j = which.index(ct.len());
            ct[j] ^= 1 << bit;
        }
        prop_assert!(check(&t, &w).is_err());
    }

    #[test]
    fn write_revision_change_is_detected(
        t in tree_strategy(),
        raw in proptest::collection::vec(any::<u64>(), 1..6),
        which in any::<prop::sample::Index>(),
        delta in 1u64..u64::MAX,
    ) {
        let mut w = window(&t, &raw);
        let i = which.index(w.buckets.len());
        w.buckets[i].write_revision = w.buckets[i].write_revision.wrapping_add(delta);
        prop_assert!(check(&t, &w).is_err());
    }

    #[test]
    fn frontier_hash_change_is_detected(
        t in tree_strategy(),
        raw in proptest::collection::vec(any::<u64>(), 1..4),
        which in any::<prop::sample::Index>(),
        byte in any::<prop::sample::Index>(),
    ) {
        let mut w = window(&t, &raw);
        prop_assume!(!w.frontier.is_empty());
        let i = which.index(w.frontier.len());
        w.frontier[i].hash.0[byte.index(32)] ^= 0x80;
        prop_assert!(check(&t, &w).is_err());
    }

    #[test]
    fn order_and_set_changes_are_detected(
        t in tree_strategy(),
        raw in proptest::collection::vec(any::<u64>(), 1..6),
        a in any::<prop::sample::Index>(),
        b in any::<prop::sample::Index>(),
        mode in 0u8..6,
    ) {
        let mut w = window(&t, &raw);
        match mode {
            0 => {
                // Swap two buckets.
                let (i, j) = (a.index(w.buckets.len()), b.index(w.buckets.len()));
                prop_assume!(i != j);
                w.buckets.swap(i, j);
            }
            1 => {
                // Drop a bucket.
                let i = a.index(w.buckets.len());
                w.buckets.remove(i);
            }
            2 => {
                // Duplicate a bucket.
                let i = a.index(w.buckets.len());
                let c = w.buckets[i].clone();
                w.buckets.insert(i, c);
            }
            3 => {
                // Swap two frontier entries.
                prop_assume!(w.frontier.len() >= 2);
                let (i, j) = (a.index(w.frontier.len()), b.index(w.frontier.len()));
                prop_assume!(i != j);
                w.frontier.swap(i, j);
            }
            4 => {
                // Drop a frontier entry.
                prop_assume!(!w.frontier.is_empty());
                let i = a.index(w.frontier.len());
                w.frontier.remove(i);
            }
            _ => {
                // Substitute another bucket's content under this id (stale/foreign bucket).
                let i = a.index(w.buckets.len());
                let other = b.index(t.buckets.len());
                prop_assume!(t.buckets[other].bucket_id != w.buckets[i].bucket_id);
                prop_assume!(t.buckets[other].ciphertext != w.buckets[i].ciphertext
                    || t.buckets[other].write_revision != w.buckets[i].write_revision);
                w.buckets[i].ciphertext = t.buckets[other].ciphertext.clone();
                w.buckets[i].write_revision = t.buckets[other].write_revision;
            }
        }
        prop_assert!(check(&t, &w).is_err());
    }

    #[test]
    fn stale_root_is_detected(t in tree_strategy(), raw in proptest::collection::vec(any::<u64>(), 1..6), byte in 0usize..32) {
        let mut w = window(&t, &raw);
        w.root.0[byte] ^= 1;
        prop_assert!(check(&t, &w).is_err());
    }

    #[test]
    fn server_update_matches_full_recompute_and_client_verifies(
        t in tree_strategy(),
        raw in proptest::collection::vec(any::<u64>(), 1..6),
        new_rev in any::<u64>(),
        fill in any::<u8>(),
    ) {
        let old = full_tree(&idx(), t.height, &t.buckets).unwrap();
        let stored: HashMap<u64, Digest32> = old.node_hashes.iter().copied().collect();
        let leaves: Vec<u64> = raw.iter().map(|l| l % merkle::leaf_count(t.height)).collect();
        let union = union_of_paths(&leaves, t.height).unwrap();
        let updates: Vec<BucketWire> = union
            .iter()
            .map(|id| BucketWire { bucket_id: *id, write_revision: new_rev, ciphertext: vec![fill; (*id as usize % 7) + 1] })
            .collect();
        let got = recompute_root_with_updates(&idx(), t.height, &updates, |id| stored.get(&id).copied()).unwrap();

        let mut t2 = t.clone();
        for u in &updates {
            t2.buckets[u.bucket_id as usize] = u.clone();
        }
        let expected = full_tree(&idx(), t2.height, &t2.buckets).unwrap();
        prop_assert_eq!(got.root, expected.root);
        let exp: HashMap<u64, Digest32> = expected.node_hashes.iter().copied().collect();
        for (id, h) in &got.node_hashes {
            prop_assert_eq!(exp[id], *h);
        }
        // A client reading the new tree with any window verifies against the new root.
        let w = window(&t2, &raw);
        prop_assert_eq!(w.root, got.root);
        prop_assert!(check(&t2, &w).is_ok());
        // Stored hashes of untouched siblings are required: drop one if any is consulted.
        let fr = frontier(&union, t.height);
        if let Some(missing) = fr.first() {
            let r = recompute_root_with_updates(&idx(), t.height, &updates, |id| {
                if id == *missing { None } else { stored.get(&id).copied() }
            });
            prop_assert!(r.is_err());
        }
    }
}
