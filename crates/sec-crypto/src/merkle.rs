//! ORAM-tree Merkle hashing (design doc §3, §12.1, §12.2, §12.5).
//!
//! Every ORAM bucket is a Merkle node. Buckets use heap numbering (root = 0, children of `p`
//! are `2p+1`, `2p+2`); a tree of height `h` has `2^h` leaves and `2^(h+1) - 1` buckets.
//!
//! ```text
//! node_hash(b) = SHA256(canonical(ORAM_NODE; str index, u64 bucket_id, u64 write_revision,
//!                                 digest32 SHA256(ciphertext), digest32 left, digest32 right))
//! ```
//! Children of leaf-level buckets hash as 32 zero bytes. `root = node_hash(0)`.
//!
//! A read window response carries every bucket on the union of the requested paths
//! (ascending id) plus the *frontier*: hashes of children of union buckets that are not in the
//! union themselves (ascending id). [`verify_window`] checks the exact id sets/order and
//! recomputes the root. [`recompute_root_with_updates`] is the server/commit side: new bucket
//! contents covering whole root paths plus the stored hashes of untouched siblings give the
//! new root and the node hash of every written bucket.

use std::collections::{BTreeSet, HashMap};

use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::ids::IndexName;
use sec_protocol::wire::{BucketWire, FrontierHash};
use sec_protocol::{Digest32, SecError, domains, sha256};

use crate::CryptoError;

/// Largest supported tree height (bucket ids must fit `u64` with headroom).
pub const MAX_HEIGHT: u32 = 48;

/// A Merkle/ORAM integrity failure. The reason is static and never contains bucket ids,
/// hashes or ciphertext (spec §11, §17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("integrity violation: {0}")]
pub struct IntegrityViolation(pub &'static str);

impl From<IntegrityViolation> for CryptoError {
    fn from(e: IntegrityViolation) -> Self {
        CryptoError::IntegrityViolation(e.0)
    }
}

impl From<IntegrityViolation> for SecError {
    fn from(e: IntegrityViolation) -> Self {
        CryptoError::from(e).into()
    }
}

type MResult<T> = Result<T, IntegrityViolation>;

/// Anything that looks like one bucket version: wire DTOs, storage rows, test tuples.
pub trait MerkleBucket {
    fn bucket_id(&self) -> u64;
    fn write_revision(&self) -> u64;
    fn ciphertext(&self) -> &[u8];
}

impl MerkleBucket for BucketWire {
    fn bucket_id(&self) -> u64 {
        self.bucket_id
    }
    fn write_revision(&self) -> u64 {
        self.write_revision
    }
    fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

impl<T: AsRef<[u8]>> MerkleBucket for (u64, u64, T) {
    fn bucket_id(&self) -> u64 {
        self.0
    }
    fn write_revision(&self) -> u64 {
        self.1
    }
    fn ciphertext(&self) -> &[u8] {
        self.2.as_ref()
    }
}

impl<B: MerkleBucket + ?Sized> MerkleBucket for &B {
    fn bucket_id(&self) -> u64 {
        (**self).bucket_id()
    }
    fn write_revision(&self) -> u64 {
        (**self).write_revision()
    }
    fn ciphertext(&self) -> &[u8] {
        (**self).ciphertext()
    }
}

pub fn node_hash(
    index: &IndexName,
    bucket_id: u64,
    write_revision: u64,
    ciphertext_sha256: &Digest32,
    left: &Digest32,
    right: &Digest32,
) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::ORAM_NODE);
    w.str(index.as_str())
        .u64(bucket_id)
        .u64(write_revision)
        .digest(ciphertext_sha256)
        .digest(left)
        .digest(right);
    w.digest_sha256()
}

fn check_height(height: u32) -> MResult<()> {
    if height > MAX_HEIGHT {
        return Err(IntegrityViolation("tree height out of range"));
    }
    Ok(())
}

/// Number of leaves, `2^height`.
pub fn leaf_count(height: u32) -> u64 {
    1u64 << height
}

/// Number of buckets, `2^(height+1) - 1`.
pub fn bucket_count(height: u32) -> u64 {
    (1u64 << (height + 1)) - 1
}

/// True when `bucket_id` is on the leaf level.
pub fn is_leaf_level(bucket_id: u64, height: u32) -> bool {
    bucket_id >= (1u64 << height) - 1
}

/// Children of an inner bucket; `None` for leaf-level buckets.
pub fn children(bucket_id: u64, height: u32) -> Option<(u64, u64)> {
    if is_leaf_level(bucket_id, height) {
        None
    } else {
        Some((2 * bucket_id + 1, 2 * bucket_id + 2))
    }
}

/// Bucket ids of the path from the root to `leaf`, root first: `(2^l − 1) + (leaf >> (h − l))`.
pub fn path(leaf: u64, height: u32) -> MResult<Vec<u64>> {
    check_height(height)?;
    if leaf >= leaf_count(height) {
        return Err(IntegrityViolation("leaf out of range"));
    }
    Ok((0..=height)
        .map(|l| ((1u64 << l) - 1) + (leaf >> (height - l)))
        .collect())
}

/// Union of the paths of `leaves` (duplicates allowed), ascending.
pub fn union_of_paths(leaves: &[u64], height: u32) -> MResult<Vec<u64>> {
    let mut set = BTreeSet::new();
    for &leaf in leaves {
        set.extend(path(leaf, height)?);
    }
    Ok(set.into_iter().collect())
}

/// Children of union buckets that are not in the union, ascending. `union` must be a union
/// of root paths (ascending).
pub fn frontier(union: &[u64], height: u32) -> Vec<u64> {
    let set: BTreeSet<u64> = union.iter().copied().collect();
    let mut out = BTreeSet::new();
    for &b in union {
        if let Some((l, r)) = children(b, height) {
            if !set.contains(&l) {
                out.insert(l);
            }
            if !set.contains(&r) {
                out.insert(r);
            }
        }
    }
    out.into_iter().collect()
}

/// Client-side verification of one read window against a trusted root.
///
/// Checks, in order: height and leaves are valid; the returned buckets are exactly the union
/// of the leaves' paths in ascending order (no extra, missing, duplicate or reordered ids); the
/// frontier is exactly the expected frontier in ascending order; recomputing the Merkle root
/// from bucket contents and frontier hashes gives `expected_root`.
pub fn verify_window<B: MerkleBucket>(
    index: &IndexName,
    height: u32,
    leaves: &[u64],
    buckets: &[B],
    frontier_hashes: &[FrontierHash],
    expected_root: &Digest32,
) -> MResult<()> {
    if leaves.is_empty() {
        return Err(IntegrityViolation("empty read window"));
    }
    let union = union_of_paths(leaves, height)?;
    if buckets.len() != union.len()
        || buckets
            .iter()
            .zip(&union)
            .any(|(b, id)| b.bucket_id() != *id)
    {
        return Err(IntegrityViolation(
            "window bucket set does not match requested paths",
        ));
    }
    let expected_frontier = frontier(&union, height);
    if frontier_hashes.len() != expected_frontier.len()
        || frontier_hashes
            .iter()
            .zip(&expected_frontier)
            .any(|(f, id)| f.bucket_id != *id)
    {
        return Err(IntegrityViolation(
            "window frontier does not match requested paths",
        ));
    }
    let mut hashes: HashMap<u64, Digest32> = frontier_hashes
        .iter()
        .map(|f| (f.bucket_id, f.hash))
        .collect();
    // Descending ids: children (larger ids) are always computed before their parent.
    for b in buckets.iter().rev() {
        let id = b.bucket_id();
        let (left, right) = match children(id, height) {
            None => (Digest32::ZERO, Digest32::ZERO),
            Some((l, r)) => (
                *hashes
                    .get(&l)
                    .ok_or(IntegrityViolation("missing child hash"))?,
                *hashes
                    .get(&r)
                    .ok_or(IntegrityViolation("missing child hash"))?,
            ),
        };
        let h = node_hash(
            index,
            id,
            b.write_revision(),
            &sha256(b.ciphertext()),
            &left,
            &right,
        );
        hashes.insert(id, h);
    }
    let root = hashes.get(&0).ok_or(IntegrityViolation("missing root"))?;
    if root != expected_root {
        return Err(IntegrityViolation("window does not match trusted root"));
    }
    Ok(())
}

/// Result of [`recompute_root_with_updates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootUpdate {
    pub root: Digest32,
    /// Node hash of every updated bucket, ascending bucket id (stored per bucket version).
    pub node_hashes: Vec<(u64, Digest32)>,
}

/// Server/commit side: compute the new root after writing `updated` buckets.
///
/// `updated` must be non-empty, have unique in-range ids, contain the root and be closed
/// under parents (it covers whole root paths, design doc §12.1). Children of updated buckets
/// that were not updated are looked up with `stored` (node hash of the current head);
/// a missing stored hash is an integrity violation. For a genesis write (all buckets)
/// `stored` is never called.
pub fn recompute_root_with_updates<B, F>(
    index: &IndexName,
    height: u32,
    updated: &[B],
    mut stored: F,
) -> MResult<RootUpdate>
where
    B: MerkleBucket,
    F: FnMut(u64) -> Option<Digest32>,
{
    check_height(height)?;
    if updated.is_empty() {
        return Err(IntegrityViolation("empty writeback"));
    }
    let total = bucket_count(height);
    let mut by_id: std::collections::BTreeMap<u64, &B> = std::collections::BTreeMap::new();
    for b in updated {
        if b.bucket_id() >= total {
            return Err(IntegrityViolation("bucket id out of range"));
        }
        if by_id.insert(b.bucket_id(), b).is_some() {
            return Err(IntegrityViolation("duplicate bucket in writeback"));
        }
    }
    if !by_id.contains_key(&0) {
        return Err(IntegrityViolation("writeback does not include the root"));
    }
    for &id in by_id.keys() {
        if id != 0 && !by_id.contains_key(&((id - 1) / 2)) {
            return Err(IntegrityViolation("writeback is not closed under parents"));
        }
    }
    let mut computed: HashMap<u64, Digest32> = HashMap::with_capacity(by_id.len());
    for (&id, b) in by_id.iter().rev() {
        let (left, right) = match children(id, height) {
            None => (Digest32::ZERO, Digest32::ZERO),
            Some((l, r)) => {
                let mut child = |c: u64| -> MResult<Digest32> {
                    match computed.get(&c) {
                        Some(h) => Ok(*h),
                        None => stored(c).ok_or(IntegrityViolation("missing stored node hash")),
                    }
                };
                (child(l)?, child(r)?)
            }
        };
        let h = node_hash(
            index,
            id,
            b.write_revision(),
            &sha256(b.ciphertext()),
            &left,
            &right,
        );
        computed.insert(id, h);
    }
    let root = computed[&0];
    let node_hashes = by_id.keys().map(|id| (*id, computed[id])).collect();
    Ok(RootUpdate { root, node_hashes })
}

/// Root and node hashes of a complete tree (every bucket present, e.g. genesis).
pub fn full_tree<B: MerkleBucket>(
    index: &IndexName,
    height: u32,
    buckets: &[B],
) -> MResult<RootUpdate> {
    check_height(height)?;
    if buckets.len() as u64 != bucket_count(height) {
        return Err(IntegrityViolation("incomplete tree"));
    }
    recompute_root_with_updates(index, height, buckets, |_| None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idx() -> IndexName {
        IndexName::new("hnsw").unwrap()
    }

    #[test]
    fn paths_and_unions() {
        assert_eq!(path(0, 2).unwrap(), vec![0, 1, 3]);
        assert_eq!(path(1, 2).unwrap(), vec![0, 1, 4]);
        assert_eq!(path(3, 2).unwrap(), vec![0, 2, 6]);
        assert_eq!(path(0, 0).unwrap(), vec![0]);
        assert!(path(4, 2).is_err());
        assert!(path(0, MAX_HEIGHT + 1).is_err());
        assert_eq!(union_of_paths(&[1, 0, 1], 2).unwrap(), vec![0, 1, 3, 4]);
        assert_eq!(frontier(&[0, 1, 3, 4], 2), vec![2]);
        assert_eq!(frontier(&[0, 2, 6], 2), vec![1, 5]);
        assert_eq!(bucket_count(2), 7);
        assert_eq!(leaf_count(2), 4);
        assert!(is_leaf_level(3, 2) && !is_leaf_level(2, 2));
        assert_eq!(children(2, 2), Some((5, 6)));
        assert_eq!(children(5, 2), None);
    }

    fn tree(height: u32) -> Vec<(u64, u64, Vec<u8>)> {
        (0..bucket_count(height))
            .map(|i| (i, 10 + i, vec![i as u8; 5]))
            .collect()
    }

    #[test]
    fn node_hash_matches_manual_root_for_height_1() {
        let t = tree(1);
        let leaf = |i: usize| {
            node_hash(
                &idx(),
                t[i].0,
                t[i].1,
                &sha256(&t[i].2),
                &Digest32::ZERO,
                &Digest32::ZERO,
            )
        };
        let root = node_hash(&idx(), 0, t[0].1, &sha256(&t[0].2), &leaf(1), &leaf(2));
        assert_eq!(full_tree(&idx(), 1, &t).unwrap().root, root);
    }

    #[test]
    fn window_verifies_and_detects_tampering() {
        let h = 3;
        let t = tree(h);
        let full = full_tree(&idx(), h, &t).unwrap();
        let hash_of: HashMap<u64, Digest32> = full.node_hashes.iter().copied().collect();
        let leaves = [5u64, 2, 5];
        let union = union_of_paths(&leaves, h).unwrap();
        let buckets: Vec<_> = union.iter().map(|i| t[*i as usize].clone()).collect();
        let fr: Vec<FrontierHash> = frontier(&union, h)
            .into_iter()
            .map(|id| FrontierHash {
                bucket_id: id,
                hash: hash_of[&id],
            })
            .collect();
        verify_window(&idx(), h, &leaves, &buckets, &fr, &full.root).unwrap();
        // Other index name → different hashes.
        assert!(
            verify_window(
                &IndexName::new("result").unwrap(),
                h,
                &leaves,
                &buckets,
                &fr,
                &full.root
            )
            .is_err()
        );
        // Wrong leaves (window shape).
        assert!(verify_window(&idx(), h, &[5, 3], &buckets, &fr, &full.root).is_err());
        assert!(verify_window(&idx(), h, &[], &buckets, &fr, &full.root).is_err());
        assert!(verify_window(&idx(), h, &[8], &buckets, &fr, &full.root).is_err());
        // Missing frontier entry.
        assert!(verify_window(&idx(), h, &leaves, &buckets, &fr[1..], &full.root).is_err());
        // Wrong root.
        assert!(verify_window(&idx(), h, &leaves, &buckets, &fr, &Digest32([1; 32])).is_err());
    }

    #[test]
    fn server_recompute_matches_full_tree() {
        let h = 3;
        let mut t = tree(h);
        let old = full_tree(&idx(), h, &t).unwrap();
        let stored: HashMap<u64, Digest32> = old.node_hashes.iter().copied().collect();
        let union = union_of_paths(&[1, 6], h).unwrap();
        let updates: Vec<_> = union.iter().map(|i| (*i, 99, vec![0xEE; 7])).collect();
        for u in &updates {
            t[u.0 as usize] = u.clone();
        }
        let expected = full_tree(&idx(), h, &t).unwrap();
        let got = recompute_root_with_updates(&idx(), h, &updates, |id| stored.get(&id).copied())
            .unwrap();
        assert_eq!(got.root, expected.root);
        let exp_map: HashMap<u64, Digest32> = expected.node_hashes.into_iter().collect();
        for (id, hsh) in &got.node_hashes {
            assert_eq!(exp_map[id], *hsh);
        }
        assert_eq!(got.node_hashes.len(), union.len());
    }

    #[test]
    fn server_recompute_rejects_bad_writebacks() {
        let h = 2;
        let none = |_| None;
        let some = |_| Some(Digest32::ZERO);
        let empty: Vec<(u64, u64, Vec<u8>)> = vec![];
        assert!(recompute_root_with_updates(&idx(), h, &empty, none).is_err());
        // No root.
        assert!(recompute_root_with_updates(&idx(), h, &[(1u64, 1u64, vec![])], some).is_err());
        // Not closed under parents (3 without 1).
        assert!(
            recompute_root_with_updates(&idx(), h, &[(0u64, 1u64, vec![]), (3, 1, vec![])], some)
                .is_err()
        );
        // Duplicate.
        assert!(
            recompute_root_with_updates(&idx(), h, &[(0u64, 1u64, vec![]), (0, 1, vec![])], some)
                .is_err()
        );
        // Out of range.
        assert!(
            recompute_root_with_updates(&idx(), h, &[(0u64, 1u64, vec![]), (7, 1, vec![])], some)
                .is_err()
        );
        // Missing stored sibling.
        assert!(recompute_root_with_updates(&idx(), h, &[(0u64, 1u64, vec![])], none).is_err());
        // Incomplete genesis.
        assert!(full_tree(&idx(), h, &[(0u64, 1u64, vec![])]).is_err());
    }
}
