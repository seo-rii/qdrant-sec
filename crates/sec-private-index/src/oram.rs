//! Path ORAM client state and session semantics (design doc §12.1, §12.2).
//!
//! - Position map: `pos[block_id] = leaf`. Stash: `block_id → (leaf, data)`; the stash entry's
//!   leaf always mirrors the position map.
//! - Session overlay: the server serves the fixed baseline revision. The first time a bucket
//!   is read in a session its baseline blocks move to the stash ("drained"); later windows
//!   that cover the same bucket use the local overlay (the bucket is locally empty until
//!   eviction), so baseline blocks are never resurrected or duplicated.
//! - Access: a real block is read on `pos[block]`; a block already in the stash or already
//!   accessed in this session, and every dummy, reads a uniformly random leaf. After the read
//!   the block is remapped to a fresh uniform leaf.
//! - Eviction at session end writes back exactly the union of all read paths (write set =
//!   read set): deepest bucket first, each bucket filled with up to `Z` fitting stash blocks
//!   in ascending block id order.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rand_chacha::ChaCha20Rng;
use sec_protocol::manifest::OramParams;
use sec_protocol::{Digest32, ErrorCode};

use crate::codec::Slot;
use crate::error::{Result, code, integrity, internal, invalid};
use crate::geometry::{bucket_count, deepest_first, leaf_range, on_path, union};
use crate::rng::uniform_leaf;

/// Shape of one ORAM tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OramGeometry {
    pub height: u32,
    pub bucket_size: u32,
    pub block_size: u32,
}

impl OramGeometry {
    pub fn from_params(p: &OramParams) -> Result<Self> {
        if p.tree_height == 0 || p.tree_height > 24 || p.bucket_size == 0 {
            return Err(invalid("invalid ORAM parameters"));
        }
        Ok(OramGeometry {
            height: p.tree_height,
            bucket_size: p.bucket_size,
            block_size: p.block_size_bytes,
        })
    }

    pub fn leaf_count(&self) -> u64 {
        1u64 << self.height
    }

    pub fn bucket_count(&self) -> u64 {
        bucket_count(self.height)
    }
}

/// A block held in the stash.
#[derive(Clone, PartialEq, Eq)]
pub struct StashEntry {
    pub leaf: u32,
    pub data: Vec<u8>,
}

/// Persistent Path ORAM client state of one index (stored in the checkpoint).
#[derive(Clone, PartialEq, Eq)]
pub struct OramState {
    pub pos: Vec<u32>,
    pub stash: BTreeMap<u32, StashEntry>,
}

impl fmt::Debug for OramState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OramState")
            .field("blocks", &self.pos.len())
            .finish_non_exhaustive()
    }
}

impl OramState {
    pub fn block_count(&self) -> u32 {
        self.pos.len() as u32
    }

    /// Genesis placement: uniform leaves, then deterministic deepest-first eviction over the
    /// whole tree. Returns the state (overflow stays in the stash) and the content of every
    /// bucket. Fails with `BUDGET_EXCEEDED` when the overflow exceeds `max_stash`.
    pub fn genesis(
        geom: &OramGeometry,
        blocks: Vec<Vec<u8>>,
        rng: &mut ChaCha20Rng,
        max_stash: usize,
    ) -> Result<(OramState, BTreeMap<u64, Vec<Slot>>)> {
        if blocks.len() as u64 > geom.leaf_count() * u64::from(geom.bucket_size) {
            return Err(invalid("more blocks than ORAM capacity"));
        }
        let mut state = OramState {
            pos: Vec::with_capacity(blocks.len()),
            stash: BTreeMap::new(),
        };
        for (i, data) in blocks.into_iter().enumerate() {
            if data.len() != geom.block_size as usize {
                return Err(invalid("block has wrong size"));
            }
            let leaf = uniform_leaf(rng, geom.height) as u32;
            state.pos.push(leaf);
            state.stash.insert(i as u32, StashEntry { leaf, data });
        }
        let all: Vec<u64> = (0..geom.bucket_count()).collect();
        let buckets = evict(geom, &mut state, &all);
        if state.stash.len() > max_stash {
            return Err(code(
                ErrorCode::BudgetExceeded,
                "ORAM stash bound exceeded at build",
            ));
        }
        Ok((state, buckets))
    }

    /// Check the Path ORAM invariant against a full tree (test/diagnostic helper): every block
    /// is exactly once either in the stash or in a bucket on the path to its leaf.
    pub fn check_tree(&self, geom: &OramGeometry, tree: &BTreeMap<u64, Vec<Slot>>) -> Result<()> {
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        for (b, slots) in tree {
            if slots.len() > geom.bucket_size as usize {
                return Err(integrity("bucket overfull"));
            }
            for s in slots {
                let leaf = *self
                    .pos
                    .get(s.block_id as usize)
                    .ok_or(integrity("block id out of range"))?;
                if s.leaf != leaf
                    || !on_path(*b, u64::from(leaf), geom.height)
                    || !seen.insert(s.block_id)
                {
                    return Err(integrity("ORAM invariant violated"));
                }
            }
        }
        for (id, e) in &self.stash {
            if self.pos.get(*id as usize) != Some(&e.leaf) || !seen.insert(*id) {
                return Err(integrity("ORAM invariant violated"));
            }
        }
        if seen.len() != self.pos.len() {
            return Err(integrity("ORAM block lost"));
        }
        Ok(())
    }
}

/// Deterministic deepest-first greedy eviction of `state.stash` into `buckets`. Every listed
/// bucket gets an entry (possibly empty); placed blocks leave the stash.
pub fn evict(
    geom: &OramGeometry,
    state: &mut OramState,
    buckets: &[u64],
) -> BTreeMap<u64, Vec<Slot>> {
    let mut by_leaf: BTreeSet<(u32, u32)> =
        state.stash.iter().map(|(id, e)| (e.leaf, *id)).collect();
    let mut out = BTreeMap::new();
    for b in deepest_first(buckets) {
        let (lo, hi) = leaf_range(b, geom.height);
        let mut fit: Vec<(u32, u32)> = by_leaf
            .range((lo as u32, 0)..(hi as u32, 0))
            .copied()
            .collect();
        fit.sort_by_key(|(_, id)| *id);
        fit.truncate(geom.bucket_size as usize);
        let mut slots = Vec::with_capacity(fit.len());
        for (leaf, id) in fit {
            by_leaf.remove(&(leaf, id));
            if let Some(e) = state.stash.remove(&id) {
                slots.push(Slot {
                    block_id: id,
                    leaf,
                    data: e.data,
                });
            }
        }
        out.insert(b, slots);
    }
    out
}

/// One session's work on one index: overlay, accesses and the final eviction.
pub struct OramSession {
    geom: OramGeometry,
    state: OramState,
    rng: ChaCha20Rng,
    drained: BTreeSet<u64>,
    leaves_read: Vec<u64>,
    accessed: BTreeSet<u32>,
    frontier: BTreeMap<u64, Digest32>,
}

impl fmt::Debug for OramSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OramSession")
            .field("geom", &self.geom)
            .finish_non_exhaustive()
    }
}

impl OramSession {
    /// Start a session on a working copy of the state; `rng` is the operation's access
    /// stream for this index.
    pub fn new(geom: OramGeometry, state: OramState, rng: ChaCha20Rng) -> Self {
        OramSession {
            geom,
            state,
            rng,
            drained: BTreeSet::new(),
            leaves_read: Vec::new(),
            accessed: BTreeSet::new(),
            frontier: BTreeMap::new(),
        }
    }

    pub fn geometry(&self) -> &OramGeometry {
        &self.geom
    }

    pub fn state(&self) -> &OramState {
        &self.state
    }

    /// Leaves of one window: one per real block (in order), padded with uniform dummies to
    /// exactly `width`.
    pub fn plan(&mut self, real: &[u32], width: usize) -> Result<Vec<u64>> {
        if real.len() > width {
            return Err(internal("window over budget"));
        }
        let mut leaves = Vec::with_capacity(width);
        for id in real {
            let leaf = *self
                .state
                .pos
                .get(*id as usize)
                .ok_or(integrity("block id out of range"))?;
            if self.state.stash.contains_key(id) || self.accessed.contains(id) {
                leaves.push(uniform_leaf(&mut self.rng, self.geom.height));
            } else {
                leaves.push(u64::from(leaf));
            }
        }
        while leaves.len() < width {
            leaves.push(uniform_leaf(&mut self.rng, self.geom.height));
        }
        Ok(leaves)
    }

    /// True when `bucket` still holds baseline content that must be decrypted.
    pub fn needs_bucket(&self, bucket: u64) -> bool {
        !self.drained.contains(&bucket)
    }

    /// Record a verified window: its leaves and frontier hashes (baseline node hashes).
    pub fn record_window(&mut self, leaves: &[u64], frontier: &[(u64, Digest32)]) {
        self.leaves_read.extend_from_slice(leaves);
        for (b, h) in frontier {
            self.frontier.insert(*b, *h);
        }
    }

    /// Move a verified, decrypted baseline bucket into the stash (first read only).
    pub fn absorb_bucket(&mut self, bucket: u64, slots: Vec<Slot>) -> Result<()> {
        if !self.drained.insert(bucket) {
            return Err(internal("bucket absorbed twice"));
        }
        if slots.len() > self.geom.bucket_size as usize {
            return Err(integrity("bucket overfull"));
        }
        for s in slots {
            let pos = *self
                .state
                .pos
                .get(s.block_id as usize)
                .ok_or(integrity("block id out of range"))?;
            if s.leaf != pos
                || !on_path(bucket, u64::from(s.leaf), self.geom.height)
                || s.data.len() != self.geom.block_size as usize
                || self.state.stash.contains_key(&s.block_id)
            {
                return Err(integrity("bucket content inconsistent with client state"));
            }
            self.state.stash.insert(
                s.block_id,
                StashEntry {
                    leaf: s.leaf,
                    data: s.data,
                },
            );
        }
        Ok(())
    }

    /// Complete the accesses of a window: every real block must now be in the stash; it is
    /// remapped to a fresh uniform leaf. Returns the block data in order.
    pub fn finish_access(&mut self, real: &[u32]) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(real.len());
        for id in real {
            let leaf = uniform_leaf(&mut self.rng, self.geom.height) as u32;
            let e = self
                .state
                .stash
                .get_mut(id)
                .ok_or(integrity("accessed block missing from its path"))?;
            e.leaf = leaf;
            out.push(e.data.clone());
            self.state.pos[*id as usize] = leaf;
            self.accessed.insert(*id);
        }
        Ok(out)
    }

    /// Union of every path read in the session (the exact writeback set).
    pub fn write_set(&self) -> Result<Vec<u64>> {
        union(&self.leaves_read, self.geom.height)
    }

    /// End of session: evict over the union of read paths. Returns the new state, the new
    /// content of every bucket of the write set, and the frontier hashes collected from the
    /// verified windows (needed to recompute the root).
    pub fn finish(mut self) -> Result<SessionWriteback> {
        let write_set = self.write_set()?;
        if write_set.iter().any(|b| !self.drained.contains(b)) {
            return Err(internal("write set bucket was never read"));
        }
        let buckets = evict(&self.geom, &mut self.state, &write_set);
        Ok(SessionWriteback {
            state: self.state,
            buckets,
            frontier: self.frontier,
        })
    }
}

/// Output of [`OramSession::finish`].
pub struct SessionWriteback {
    pub state: OramState,
    pub buckets: BTreeMap<u64, Vec<Slot>>,
    pub frontier: BTreeMap<u64, Digest32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::seeded;

    fn geom() -> OramGeometry {
        OramGeometry {
            height: 4,
            bucket_size: 3,
            block_size: 8,
        }
    }

    #[test]
    fn genesis_places_every_block_once() {
        let g = geom();
        let blocks: Vec<Vec<u8>> = (0..30u8).map(|i| vec![i; 8]).collect();
        let (state, tree) = OramState::genesis(&g, blocks, &mut seeded([1; 32]), 16).unwrap();
        assert_eq!(tree.len() as u64, g.bucket_count());
        state.check_tree(&g, &tree).unwrap();
        // Same seed, same placement.
        let blocks: Vec<Vec<u8>> = (0..30u8).map(|i| vec![i; 8]).collect();
        let (s2, t2) = OramState::genesis(&g, blocks, &mut seeded([1; 32]), 16).unwrap();
        assert_eq!(state, s2);
        assert_eq!(tree, t2);
    }

    #[test]
    fn sessions_keep_the_invariant() {
        let g = geom();
        let blocks: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i; 8]).collect();
        let (mut state, mut tree) =
            OramState::genesis(&g, blocks, &mut seeded([2; 32]), 32).unwrap();
        let mut picker = seeded([3; 32]);
        let mut max_stash = 0;
        for round in 0..300u32 {
            let mut s = OramSession::new(g, state.clone(), seeded([round as u8; 32]));
            for _w in 0..3 {
                let real: Vec<u32> = (0..2)
                    .map(|_| (uniform_leaf(&mut picker, 5) % 40) as u32)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let leaves = s.plan(&real, 3).unwrap();
                assert_eq!(leaves.len(), 3);
                let u = union(&leaves, g.height).unwrap();
                for b in &u {
                    if s.needs_bucket(*b) {
                        s.absorb_bucket(*b, tree[b].clone()).unwrap();
                    }
                }
                s.record_window(&leaves, &[]);
                let data = s.finish_access(&real).unwrap();
                for (id, d) in real.iter().zip(data) {
                    assert_eq!(d, vec![*id as u8; 8]);
                }
            }
            let wb = s.finish().unwrap();
            for (b, slots) in wb.buckets {
                tree.insert(b, slots);
            }
            state = wb.state;
            state.check_tree(&g, &tree).unwrap();
            max_stash = max_stash.max(state.stash.len());
        }
        assert!(max_stash <= 32);
    }

    #[test]
    fn duplicate_or_misplaced_blocks_are_rejected() {
        let g = geom();
        let blocks: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i; 8]).collect();
        let (state, tree) = OramState::genesis(&g, blocks, &mut seeded([4; 32]), 16).unwrap();
        let (b, slots) = tree.iter().find(|(_, s)| !s.is_empty()).unwrap();
        let mut s = OramSession::new(g, state.clone(), seeded([0; 32]));
        s.absorb_bucket(*b, slots.clone()).unwrap();
        // The same block appearing in another bucket is a duplicate.
        let other = tree.keys().find(|x| *x != b).unwrap();
        assert!(s.absorb_bucket(*other, slots.clone()).is_err());
        let mut s = OramSession::new(g, state, seeded([0; 32]));
        let mut wrong = slots.clone();
        wrong[0].leaf ^= 1;
        assert!(s.absorb_bucket(*b, wrong).is_err());
    }
}
