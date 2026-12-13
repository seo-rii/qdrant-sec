//! Deterministic bulk HNSW build (design doc §7, §12.1).
//!
//! Standard HNSW (Malkov & Yashunin): levels drawn from a seeded RNG with `mL = 1/ln(M)`
//! (capped at `max_layers − 1`), greedy descent through upper layers, `ef_construction` beam
//! search per layer, the neighbour-selection heuristic, bidirectional links, and heuristic
//! shrinking when a list exceeds its capacity (`fixed_neighbor_slots` at level 0, `m` above).
//! The entry point is the first inserted node that reached the top level.
//!
//! Scores are inner products in `f64` (larger is better); cosine vectors are L2-normalized
//! first. Every tie is broken by node id, so the graph is a pure function of
//! `(params, vectors, seed)`.

use std::cmp::Reverse;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{Hash, Hasher};

use sec_protocol::manifest::HnswParams;
use sec_protocol::profile::Distance;

use crate::codec::NodeBlock;
use crate::error::{Result, invalid};
use crate::rng;
use crate::search::Scored;

/// How many neighbours [`HnswGraph::select_heuristic`] may keep.
#[derive(Clone, Copy)]
struct Limits {
    /// Neighbours overall (the list's slot capacity).
    total: usize,
    /// Neighbours that are not copies of the base.
    others: usize,
    /// Copies of the base (duplicate chain): two at level 0 (previous and next copy), one
    /// above (upper layers only route; level 0 alone must reach every node).
    copy_slots: usize,
}

impl Limits {
    fn new(level: usize, others: usize, total: usize) -> Self {
        Limits {
            total,
            others,
            copy_slots: if level == 0 { 2 } else { 1 },
        }
    }
}

/// Inner product in `f64`.
pub fn dot(a: &[f32], b: &[f32]) -> f64 {
    a.iter()
        .zip(b)
        .map(|(x, y)| f64::from(*x) * f64::from(*y))
        .sum()
}

/// Validate a vector and normalize it for `distance` (cosine: unit L2 norm). Zero, NaN and
/// infinite inputs are rejected.
pub fn prepare_vector(distance: Distance, dim: u32, v: &[f32]) -> Result<Vec<f32>> {
    if v.len() != dim as usize {
        return Err(invalid("vector dimension mismatch"));
    }
    if v.iter().any(|x| !x.is_finite()) {
        return Err(invalid("vector has non-finite components"));
    }
    match distance {
        Distance::Dot => Ok(v.to_vec()),
        Distance::Cosine => {
            let norm = dot(v, v).sqrt();
            if !norm.is_finite() || norm == 0.0 {
                return Err(invalid("vector cannot be normalized"));
            }
            let out: Vec<f32> = v.iter().map(|x| (f64::from(*x) / norm) as f32).collect();
            if out.iter().any(|x| !x.is_finite()) {
                return Err(invalid("vector cannot be normalized"));
            }
            Ok(out)
        }
    }
}

/// A built HNSW graph (plaintext, client-side only).
#[derive(Clone)]
pub struct HnswGraph {
    pub params: HnswParams,
    /// Prepared (normalized for cosine) vectors, indexed by node id.
    pub vectors: Vec<Vec<f32>>,
    /// Top level of each node.
    pub levels: Vec<u8>,
    /// `links[node][level]` for `level <= levels[node]`.
    pub links: Vec<Vec<Vec<u32>>>,
    pub entry: u32,
}

impl std::fmt::Debug for HnswGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HnswGraph")
            .field("nodes", &self.vectors.len())
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

struct Visited {
    stamp: Vec<u32>,
    cur: u32,
}

impl Visited {
    fn new(n: usize) -> Self {
        Visited {
            stamp: vec![0; n],
            cur: 0,
        }
    }

    fn reset(&mut self) {
        self.cur += 1;
    }

    /// True when newly visited.
    fn insert(&mut self, id: u32) -> bool {
        let s = &mut self.stamp[id as usize];
        if *s == self.cur {
            false
        } else {
            *s = self.cur;
            true
        }
    }
}

/// Index of the last inserted node per distinct vector value (bit-identical vectors), used to
/// chain duplicates during the build.
#[derive(Default)]
struct Copies {
    by_hash: HashMap<u64, Vec<u32>>,
}

impl Copies {
    fn key(v: &[f32]) -> u64 {
        let mut h = DefaultHasher::new();
        for x in v {
            // `0.0 == -0.0` for the equality used by the heuristic; hash them alike.
            let bits = if *x == 0.0 { 0 } else { x.to_bits() };
            bits.hash(&mut h);
        }
        h.finish()
    }

    /// Record `id` as the last copy of its value and return the previous last copy, if any.
    fn last_copy(&mut self, vectors: &[Vec<f32>], id: u32) -> Option<u32> {
        let v = &vectors[id as usize];
        let slot = self.by_hash.entry(Self::key(v)).or_default();
        match slot.iter_mut().find(|o| vectors[**o as usize] == *v) {
            Some(o) => Some(std::mem::replace(o, id)),
            None => {
                slot.push(id);
                None
            }
        }
    }
}

impl HnswGraph {
    /// Build from prepared vectors (see [`prepare_vector`]). `vectors.len()` must be ≥ 1.
    pub fn build(params: &HnswParams, vectors: Vec<Vec<f32>>, seed: [u8; 32]) -> Result<Self> {
        let n = vectors.len();
        if n == 0 || n >= u32::MAX as usize {
            return Err(invalid("invalid number of vectors"));
        }
        if params.m < 2
            || params.max_layers == 0
            || params.max_layers > 255
            || params.fixed_neighbor_slots < params.m
            || params.ef_construction == 0
        {
            return Err(invalid("invalid HNSW parameters"));
        }
        let mut rng = rng::seeded(seed);
        let ml = 1.0 / f64::from(params.m).ln();
        let max_level = (params.max_layers - 1) as usize;
        let levels: Vec<u8> = (0..n)
            .map(|_| {
                let u = rng::unit_open(&mut rng);
                ((-u.ln() * ml).floor() as usize).min(max_level) as u8
            })
            .collect();
        let mut g = HnswGraph {
            params: params.clone(),
            links: levels
                .iter()
                .map(|l| vec![Vec::new(); usize::from(*l) + 1])
                .collect(),
            vectors,
            levels,
            entry: 0,
        };
        let mut visited = Visited::new(n);
        let mut copies = Copies::default();
        copies.last_copy(&g.vectors, 0);
        let mut top = usize::from(g.levels[0]);
        for i in 1..n as u32 {
            let prev_copy = copies.last_copy(&g.vectors, i);
            g.insert(i, top, prev_copy, &mut visited);
            let li = usize::from(g.levels[i as usize]);
            if li > top {
                top = li;
                g.entry = i;
            }
        }
        Ok(g)
    }

    pub fn len(&self) -> usize {
        self.vectors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vectors.is_empty()
    }

    pub fn entry_level(&self) -> u8 {
        self.levels[self.entry as usize]
    }

    fn score(&self, q: &[f32], id: u32) -> Scored {
        Scored {
            score: dot(q, &self.vectors[id as usize]),
            id,
        }
    }

    /// Insert `id`. `prev_copy` is the most recently inserted node whose vector is bit-identical
    /// to `id`'s; at level 0 it is always offered as a candidate so that every copy of a value
    /// is chained to the previous one even when the beam is saturated by copies.
    fn insert(&mut self, id: u32, top: usize, prev_copy: Option<u32>, visited: &mut Visited) {
        let q = self.vectors[id as usize].clone();
        let level = usize::from(self.levels[id as usize]);
        let mut ep = vec![self.score(&q, self.entry)];
        for l in (level + 1..=top).rev() {
            ep = self.search_layer(&q, &ep, 1, l, visited);
        }
        let m = self.params.m as usize;
        for l in (0..=level.min(top)).rev() {
            let mut w =
                self.search_layer(&q, &ep, self.params.ef_construction as usize, l, visited);
            if l == 0
                && let Some(p) = prev_copy
                && !w.iter().any(|s| s.id == p)
            {
                w.push(self.score(&q, p));
                w.sort_by(|a, b| b.cmp(a));
            }
            let cap = if l == 0 {
                self.params.fixed_neighbor_slots as usize
            } else {
                m
            };
            let selected = self.select_heuristic(id, &w, Limits::new(l, m, cap));
            self.links[id as usize][l] = selected.clone();
            for e in selected {
                let list = &mut self.links[e as usize][l];
                list.push(id);
                if list.len() > cap {
                    let base = self.vectors[e as usize].clone();
                    let mut cands: Vec<Scored> = self.links[e as usize][l]
                        .iter()
                        .map(|c| self.score(&base, *c))
                        .collect();
                    cands.sort_by(|a, b| b.cmp(a));
                    self.links[e as usize][l] =
                        self.select_heuristic(e, &cands, Limits::new(l, cap, cap));
                }
            }
            ep = w;
        }
    }

    /// Beam search on one layer; returns up to `ef` results, best first.
    fn search_layer(
        &self,
        q: &[f32],
        eps: &[Scored],
        ef: usize,
        level: usize,
        visited: &mut Visited,
    ) -> Vec<Scored> {
        visited.reset();
        let mut cand: BinaryHeap<Scored> = BinaryHeap::new();
        let mut res: BinaryHeap<Reverse<Scored>> = BinaryHeap::new();
        for e in eps {
            if visited.insert(e.id) {
                cand.push(*e);
                res.push(Reverse(*e));
                if res.len() > ef {
                    res.pop();
                }
            }
        }
        while let Some(c) = cand.pop() {
            let worst = res.peek().map(|r| r.0);
            if res.len() >= ef && worst.is_some_and(|w| c < w) {
                break;
            }
            for &e in &self.links[c.id as usize][level] {
                if !visited.insert(e) {
                    continue;
                }
                let s = self.score(q, e);
                let worst = res.peek().map(|r| r.0);
                if res.len() < ef || worst.is_some_and(|w| s > w) {
                    cand.push(s);
                    res.push(Reverse(s));
                    if res.len() > ef {
                        res.pop();
                    }
                }
            }
        }
        let mut out: Vec<Scored> = res.into_iter().map(|r| r.0).collect();
        out.sort_by(|a, b| b.cmp(a));
        out
    }

    /// HNSW neighbour-selection heuristic over candidates sorted best-first: keep `c` when it
    /// is at least as similar to the base as to every already selected neighbour (ties count as
    /// diverse, as in hnswlib) and is not bit-identical to one of them. At most `others`
    /// non-copies and `total` neighbours overall are kept.
    ///
    /// Exact duplicates need care. With a strict `<` a selected copy `r` of the base makes
    /// `dot(c, r) == c.score` for every later candidate, so a node kept a single out-link and
    /// duplicate groups became isolated islands (search got stuck in whichever group it
    /// entered). Without the bit-identity rule a group fills every slot with copies of itself.
    /// So copies of the base itself get at most `copy_slots` extra slots — the nearest copy
    /// below the base's id and (with two slots) the nearest copy above it. Together with the
    /// `prev_copy` candidate of [`Self::insert`] this chains every copy of a value to its
    /// id-neighbours at level 0, which keeps each duplicate group connected and every copy
    /// reachable. Any other value appears at most once per list.
    fn select_heuristic(&self, base: u32, cands: &[Scored], limits: Limits) -> Vec<u32> {
        let bv = &self.vectors[base as usize];
        let copies = cands
            .iter()
            .map(|c| c.id)
            .filter(|id| *id != base && self.vectors[*id as usize] == *bv);
        let below = copies.clone().filter(|id| *id < base).max();
        let above = copies.filter(|id| *id > base).min();
        let mut out: Vec<u32> = Vec::with_capacity(limits.total);
        let mut chain = [below, above].into_iter().flatten();
        out.extend(chain.by_ref().take(limits.copy_slots.min(limits.total)));
        let others_cap = limits.others.min(limits.total - out.len());
        let mut others = 0usize;
        for c in cands {
            if others >= others_cap {
                break;
            }
            if c.id == base || out.contains(&c.id) {
                continue;
            }
            let cv = &self.vectors[c.id as usize];
            if cv == bv {
                // A copy of the base that did not get one of the copy slots.
                continue;
            }
            if out.iter().all(|r| {
                let rv = &self.vectors[*r as usize];
                cv != rv && dot(cv, rv) <= c.score
            }) {
                out.push(c.id);
                others += 1;
            }
        }
        // keepPrunedConnections: fill the remaining slots with pruned candidates of values not
        // yet present (best first), so few-distinct-value data keeps its degree.
        for c in cands {
            if others >= others_cap {
                break;
            }
            if c.id == base || out.contains(&c.id) {
                continue;
            }
            let cv = &self.vectors[c.id as usize];
            if cv != bv && out.iter().all(|r| cv != &self.vectors[*r as usize]) {
                out.push(c.id);
                others += 1;
            }
        }
        out
    }

    /// The node block of `id` (block id = node id).
    pub fn node_block(&self, id: u32) -> NodeBlock {
        NodeBlock {
            node_id: id,
            top_level: self.levels[id as usize],
            vector: self.vectors[id as usize].clone(),
            neighbors: self.links[id as usize].clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> HnswParams {
        HnswParams {
            m: 4,
            ef_construction: 16,
            ef_search: 8,
            max_layers: 4,
            fixed_neighbor_slots: 8,
        }
    }

    fn data(n: usize, d: usize, seed: u8) -> Vec<Vec<f32>> {
        let mut r = rng::seeded([seed; 32]);
        (0..n)
            .map(|_| {
                let v: Vec<f32> = (0..d)
                    .map(|_| (rng::unit_open(&mut r) * 2.0 - 1.0) as f32)
                    .collect();
                prepare_vector(Distance::Cosine, d as u32, &v).unwrap()
            })
            .collect()
    }

    #[test]
    fn build_is_deterministic_and_well_formed() {
        let v = data(200, 8, 1);
        let a = HnswGraph::build(&params(), v.clone(), [5; 32]).unwrap();
        let b = HnswGraph::build(&params(), v.clone(), [5; 32]).unwrap();
        assert_eq!(a.links, b.links);
        assert_eq!(a.levels, b.levels);
        assert_eq!(a.entry, b.entry);
        let c = HnswGraph::build(&params(), v, [6; 32]).unwrap();
        assert!(a.levels != c.levels || a.links != c.links);
        let top = *a.levels.iter().max().unwrap();
        assert_eq!(a.entry_level(), top);
        for (i, ls) in a.links.iter().enumerate() {
            assert_eq!(ls.len(), usize::from(a.levels[i]) + 1);
            for (l, list) in ls.iter().enumerate() {
                let cap = if l == 0 { 8 } else { 4 };
                assert!(list.len() <= cap);
                for &e in list {
                    assert_ne!(e as usize, i);
                    assert!(usize::from(a.levels[e as usize]) >= l);
                }
            }
            // Every node except a lone first one has at least one level-0 link.
            assert!(!ls[0].is_empty());
        }
    }

    /// `n` vectors of which only `distinct` values are distinct: node `i` copies value
    /// `i % distinct` (copies are interleaved, as in real data).
    fn with_copies(n: usize, distinct: usize, d: usize, seed: u8) -> Vec<Vec<f32>> {
        let values = data(distinct, d, seed);
        (0..n).map(|i| values[i % distinct].clone()).collect()
    }

    fn reachable_at_level0(g: &HnswGraph) -> Vec<bool> {
        let mut seen = vec![false; g.len()];
        let mut stack = vec![g.entry];
        seen[g.entry as usize] = true;
        while let Some(x) = stack.pop() {
            for &y in &g.links[x as usize][0] {
                if !seen[y as usize] {
                    seen[y as usize] = true;
                    stack.push(y);
                }
            }
        }
        seen
    }

    /// Regression: with a strict `<` in the heuristic a selected copy of the base rejected
    /// every later candidate, so copies got one out-link, level 0 fell apart (3/500 nodes
    /// reachable with 10 groups) and plain top-1 search was right for ~55% of queries.
    #[test]
    fn exact_duplicates_keep_the_graph_connected_and_searchable() {
        let p = HnswParams {
            m: 4,
            ef_construction: 64,
            ef_search: 32,
            max_layers: 4,
            fixed_neighbor_slots: 8,
        };
        let d = 16;
        for (n, distinct) in [(500, 10), (500, 50), (2000, 3)] {
            let v = with_copies(n, distinct, d, 7);
            let g = HnswGraph::build(&p, v.clone(), [3; 32]).unwrap();
            // Every node (so every copy of every value) is reachable from the entry at level 0.
            let seen = reachable_at_level0(&g);
            assert!(
                seen.iter().all(|s| *s),
                "n={n} distinct={distinct}: unreachable nodes"
            );
            for (i, ls) in g.links.iter().enumerate() {
                for (l, list) in ls.iter().enumerate() {
                    let cap = if l == 0 { 8 } else { 4 };
                    assert!(list.len() <= cap);
                    assert!(!list.contains(&(i as u32)));
                }
            }
            // Each value's copies link out to some other value at level 0 (a node whose whole
            // beam was copies may only hold its chain links; its group still links out).
            for value in 0..distinct {
                assert!(
                    (value..n).step_by(distinct).any(|i| g.links[i][0]
                        .iter()
                        .any(|e| g.vectors[*e as usize] != g.vectors[i])),
                    "n={n} distinct={distinct}: value {value} is an island"
                );
            }
            // Top-1 of plain search is exact for random queries.
            let qs = data(100, d, 9);
            let cfg = crate::search::SearchConfig {
                paths_per_round: 4,
                upper_rounds: 8,
                base_rounds: 64,
                ef: 32,
                k: 1,
            };
            let mut exact = 0;
            for q in qs {
                let best = v.iter().map(|x| dot(&q, x)).fold(f64::MIN, f64::max);
                let out = crate::search::run_plain(&g, cfg, q).unwrap();
                if (out.top[0].score - best).abs() < 1e-9 {
                    exact += 1;
                }
            }
            assert!(
                exact >= 95,
                "n={n} distinct={distinct}: top-1 exact {exact}/100"
            );
        }
    }

    #[test]
    fn prepare_rejects_bad_vectors() {
        assert!(prepare_vector(Distance::Cosine, 2, &[0.0, 0.0]).is_err());
        assert!(prepare_vector(Distance::Cosine, 2, &[f32::NAN, 1.0]).is_err());
        assert!(prepare_vector(Distance::Dot, 2, &[f32::INFINITY, 1.0]).is_err());
        assert!(prepare_vector(Distance::Dot, 3, &[1.0, 1.0]).is_err());
        let v = prepare_vector(Distance::Cosine, 2, &[3.0, 4.0]).unwrap();
        assert!((dot(&v, &v) - 1.0).abs() < 1e-6);
        assert_eq!(
            prepare_vector(Distance::Dot, 2, &[3.0, 4.0]).unwrap(),
            vec![3.0, 4.0]
        );
    }
}
