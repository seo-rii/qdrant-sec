//! Path ORAM client state and session semantics (design doc §12.1, §12.2).
//!
//! - Position map: `pos[block_id] = leaf`. Stash: `block_id → (leaf, data)`; the stash entry's
//!   leaf always mirrors the position map.
//! - Session overlay: the server serves the fixed baseline revision. The first time a bucket
//!   is read in a session its baseline blocks move to the stash ("drained"); later windows
//!   that cover the same bucket use the local overlay (the bucket is locally empty until
//!   eviction), so baseline blocks are never resurrected or duplicated.
//! - Access: a real block is always read on its current `pos[block]` (standard Path ORAM),
//!   also when it is already in the stash or was already accessed in this session; every
//!   dummy reads a uniformly random leaf. After the read the block is remapped to a fresh
//!   uniform leaf that is not revealed until its next access. Every revealed leaf is
//!   therefore a fresh uniform value independent of all leaves revealed before, in this
//!   session and in earlier ones, so real and dummy slots have the same joint distribution
//!   (not only the same marginal histogram). An earlier rule read a random leaf for blocks
//!   already in the stash; with eviction deferred to the session end a real slot then never
//!   repeated a leaf of the same session while dummies did, which let the server estimate the
//!   number of real fetches per window.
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
    frontier: BTreeMap<u64, Digest32>,
    /// Buckets whose baseline ciphertext was received (and verified) in this session:
    /// `(write_revision, sha256(ciphertext))`. Later windows of the session do not carry them
    /// again (spec §14.1: the server elides buckets already served in the transcript).
    served: BTreeMap<u64, (u64, Digest32)>,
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
            frontier: BTreeMap::new(),
            served: BTreeMap::new(),
        }
    }

    /// `(write_revision, sha256(ciphertext))` of a bucket already received in this session.
    pub fn served(&self, bucket: u64) -> Option<(u64, Digest32)> {
        self.served.get(&bucket).copied()
    }

    /// Remember a verified baseline bucket received in this session (see [`Self::served`]).
    pub fn record_served(&mut self, bucket: u64, write_revision: u64, ciphertext_hash: Digest32) {
        self.served
            .insert(bucket, (write_revision, ciphertext_hash));
    }

    pub fn geometry(&self) -> &OramGeometry {
        &self.geom
    }

    pub fn state(&self) -> &OramState {
        &self.state
    }

    /// Leaves of one window: `pos[x]` of each real block (in order), padded with uniform
    /// dummies to exactly `width`. Each entry is an independent uniform leaf, so the order of
    /// real and dummy slots carries no information.
    pub fn plan(&mut self, real: &[u32], width: usize) -> Result<Vec<u64>> {
        if real.len() > width {
            return Err(internal("window over budget"));
        }
        let mut leaves = Vec::with_capacity(width);
        for (i, id) in real.iter().enumerate() {
            if real[..i].contains(id) {
                return Err(internal("block requested twice in one window"));
            }
            // Always the block's current position, wherever the block physically is (a
            // bucket, the stash, or a path already drained in this session): `pos[x]` was
            // drawn uniformly at the block's last access and has never been revealed since,
            // so it is independent of every leaf revealed before, exactly like a dummy.
            let leaf = *self
                .state
                .pos
                .get(*id as usize)
                .ok_or(integrity("block id out of range"))?;
            leaves.push(u64::from(leaf));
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
        }
        Ok(out)
    }

    /// Refresh after an abandoned operation (RECOVERY §7.2): every block whose position is one
    /// of the `revealed` leaves (the leaves an abandoned transcript showed the server) gets a
    /// fresh uniform leaf that was never revealed. All of `revealed` must have been read in
    /// this session, so each such block is in the stash (its path was drained). Returns the
    /// number of remapped blocks.
    pub fn remap_revealed(&mut self, revealed: &BTreeSet<u64>) -> Result<usize> {
        let read: BTreeSet<u64> = self.leaves_read.iter().copied().collect();
        if !revealed.is_subset(&read) {
            return Err(internal("refresh did not read every revealed leaf"));
        }
        let mut n = 0;
        for (block, pos) in self.state.pos.iter_mut().enumerate() {
            if !revealed.contains(&u64::from(*pos)) {
                continue;
            }
            let e = self
                .state
                .stash
                .get_mut(&(block as u32))
                .ok_or(integrity("revealed block missing from its path"))?;
            let leaf = uniform_leaf(&mut self.rng, self.geom.height) as u32;
            e.leaf = leaf;
            *pos = leaf;
            n += 1;
        }
        Ok(n)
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
    use rand_chacha::rand_core::RngCore;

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

    /// Conditional obliviousness (PRIVATE_INDEX §8): with eviction deferred to the end of the
    /// session, a real slot must repeat a leaf already read in the same session exactly as
    /// often as a dummy slot does (both are fresh uniform leaves independent of everything
    /// revealed before). The marginal leaf histogram cannot see a difference here; the
    /// same-session repeat rate can. Requested blocks repeat within a session so that blocks
    /// already in the stash and already accessed are exercised.
    #[test]
    fn real_and_dummy_slots_repeat_earlier_leaves_at_the_same_rate() {
        let g = OramGeometry {
            height: 7,
            bucket_size: 4,
            block_size: 8,
        };
        let n_blocks = 300u32;
        let blocks: Vec<Vec<u8>> = (0..n_blocks).map(|i| vec![i as u8; 8]).collect();
        let (mut state, mut tree) =
            OramState::genesis(&g, blocks, &mut seeded([9; 32]), 256).unwrap();
        let mut picker = seeded([10; 32]);
        // (observed repeats, expected repeats) for real and dummy slots.
        let (mut real_obs, mut real_exp) = (0f64, 0f64);
        let (mut dummy_obs, mut dummy_exp) = (0f64, 0f64);
        let leaves_total = g.leaf_count() as f64;
        for session in 0..400u32 {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&session.to_le_bytes());
            seed[31] = 0xA5;
            let mut s = OramSession::new(g, state.clone(), seeded(seed));
            let mut seen: BTreeSet<u64> = BTreeSet::new();
            let mut touched: Vec<u32> = Vec::new();
            for _w in 0..8 {
                // Four distinct real blocks per window; half of them re-request a block of
                // an earlier window of this session (stash / already-accessed path).
                let mut real: Vec<u32> = Vec::new();
                while real.len() < 4 {
                    let reuse = !touched.is_empty() && picker.next_u64().is_multiple_of(2);
                    let id = if reuse {
                        touched[(picker.next_u64() % touched.len() as u64) as usize]
                    } else {
                        (picker.next_u64() % u64::from(n_blocks)) as u32
                    };
                    if !real.contains(&id) {
                        real.push(id);
                    }
                }
                let leaves = s.plan(&real, 8).unwrap();
                for (i, l) in leaves.iter().enumerate() {
                    let p = seen.len() as f64 / leaves_total;
                    let hit = f64::from(u8::from(seen.contains(l)));
                    if i < real.len() {
                        real_obs += hit;
                        real_exp += p;
                    } else {
                        dummy_obs += hit;
                        dummy_exp += p;
                    }
                }
                seen.extend(leaves.iter().copied());
                for b in union(&leaves, g.height).unwrap() {
                    if s.needs_bucket(b) {
                        s.absorb_bucket(b, tree[&b].clone()).unwrap();
                    }
                }
                s.record_window(&leaves, &[]);
                let data = s.finish_access(&real).unwrap();
                for (id, d) in real.iter().zip(data) {
                    assert_eq!(d, vec![*id as u8; 8]);
                }
                touched.extend(real);
            }
            let wb = s.finish().unwrap();
            for (b, slots) in wb.buckets {
                tree.insert(b, slots);
            }
            state = wb.state;
            state.check_tree(&g, &tree).unwrap();
        }
        let real_ratio = real_obs / real_exp;
        let dummy_ratio = dummy_obs / dummy_exp;
        assert!(
            (0.9..1.1).contains(&real_ratio) && (0.9..1.1).contains(&dummy_ratio),
            "real slots repeat earlier leaves at {real_ratio:.3}x and dummies at \
             {dummy_ratio:.3}x the uniform rate"
        );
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
