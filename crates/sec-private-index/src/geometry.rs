//! ORAM tree geometry (design doc §12.1). Heap numbering: root = 0, children of `p` are
//! `2p+1`, `2p+2`; a tree of height `h` has `2^h` leaves. Path, union and frontier come from
//! `sec_crypto::merkle` so that the client and the server share one definition.

use sec_crypto::merkle;

use crate::error::{Result, integrity};

pub use sec_crypto::merkle::{bucket_count, children, is_leaf_level, leaf_count};

/// Buckets of the path root → `leaf`: `(2^l − 1) + (leaf >> (h − l))` for `l in 0..=h`.
pub fn path(leaf: u64, height: u32) -> Result<Vec<u64>> {
    merkle::path(leaf, height).map_err(|_| integrity("leaf out of range"))
}

/// Union of the paths of `leaves` (duplicates allowed), ascending bucket id.
pub fn union(leaves: &[u64], height: u32) -> Result<Vec<u64>> {
    merkle::union_of_paths(leaves, height).map_err(|_| integrity("leaf out of range"))
}

/// Children of union buckets that are not in the union, ascending.
pub fn frontier(union: &[u64], height: u32) -> Vec<u64> {
    merkle::frontier(union, height)
}

/// Level of a bucket (root = 0).
pub fn level_of(bucket: u64) -> u32 {
    63 - (bucket + 1).leading_zeros()
}

/// Half-open range of leaves whose path passes through `bucket`.
pub fn leaf_range(bucket: u64, height: u32) -> (u64, u64) {
    let level = level_of(bucket);
    let offset = bucket - ((1u64 << level) - 1);
    let span = 1u64 << (height - level);
    (offset * span, (offset + 1) * span)
}

/// True when the path to `leaf` passes through `bucket`.
pub fn on_path(bucket: u64, leaf: u64, height: u32) -> bool {
    let level = level_of(bucket);
    level <= height && ((1u64 << level) - 1) + (leaf >> (height - level)) == bucket
}

/// Buckets ordered for deterministic eviction: deepest level first, ascending id within a
/// level. With heap numbering this is "descending level, ascending id".
pub fn deepest_first(buckets: &[u64]) -> Vec<u64> {
    let mut out = buckets.to_vec();
    out.sort_by(|a, b| level_of(*b).cmp(&level_of(*a)).then(a.cmp(b)));
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_and_ranges() {
        assert_eq!(level_of(0), 0);
        assert_eq!(level_of(1), 1);
        assert_eq!(level_of(2), 1);
        assert_eq!(level_of(3), 2);
        assert_eq!(level_of(6), 2);
        assert_eq!(level_of(7), 3);
        assert_eq!(leaf_range(0, 3), (0, 8));
        assert_eq!(leaf_range(2, 3), (4, 8));
        assert_eq!(leaf_range(9, 3), (2, 3));
        for leaf in 0..8 {
            let p = path(leaf, 3).unwrap();
            for b in 0..bucket_count(3) {
                assert_eq!(on_path(b, leaf, 3), p.contains(&b));
                let (lo, hi) = leaf_range(b, 3);
                assert_eq!(on_path(b, leaf, 3), (lo..hi).contains(&leaf));
            }
        }
        assert_eq!(deepest_first(&[0, 1, 4, 3, 2, 6]), vec![3, 4, 6, 1, 2, 0]);
        assert!(path(8, 3).is_err());
    }
}
