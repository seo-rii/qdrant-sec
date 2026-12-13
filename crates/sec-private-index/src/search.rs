//! Fixed-budget search planner (design doc §12.3).
//!
//! The planner decides, round by round, which HNSW nodes to fetch (at most
//! `paths_per_round` real nodes per round; the caller pads every round with dummies to exactly
//! `paths_per_round` paths). It never returns early: after the beam search terminates, every
//! remaining round fetches nothing real. The same planner drives the encrypted runner (ORAM
//! windows) and the plaintext runner ([`run_plain`]), so both evaluate the same nodes.
//!
//! - Round 0 fetches the entry node.
//! - Upper layers: greedy descent. While the current node has unfetched neighbours on the
//!   current layer, fetch up to `P` of them; once all are fetched, move to the best neighbour
//!   if it is better, otherwise descend. Reaching layer 0 switches to the base phase (remaining
//!   upper rounds use base logic); when the upper rounds run out the descent is finished over
//!   the nodes already fetched (no new fetch) and the base phase starts at the best of them.
//! - Base layer: `ef = max(ef_search, k)` beam search. Expanding a candidate queues its
//!   unvisited layer-0 neighbours with priority = parent score (already evaluated nodes are
//!   inserted directly); every round fetches the `P` best queued nodes. Expansion stops with
//!   the standard condition (best candidate worse than the worst result while the result set
//!   holds `ef` nodes).
//! - The final top-k is chosen from **every evaluated node** (spec §4.1 invariant).
//!
//! Ordering everywhere is `(score desc via total_cmp, node id asc)`; no epsilon comparisons.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use sec_protocol::manifest::PrivateIndexParams;

use crate::codec::{EMPTY, NodeBlock};
use crate::error::{Result, integrity, internal, invalid};
use crate::hnsw::{HnswGraph, dot};

/// A node with its score. `a > b` means `a` ranks better: larger score, then smaller id.
#[derive(Clone, Copy)]
pub struct Scored {
    pub score: f64,
    pub id: u32,
}

impl std::fmt::Debug for Scored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scored")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Ord for Scored {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| other.id.cmp(&self.id))
    }
}

impl PartialOrd for Scored {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Scored {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Scored {}

/// Budget and beam parameters of one search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchConfig {
    pub paths_per_round: usize,
    pub upper_rounds: u32,
    pub base_rounds: u32,
    pub ef: usize,
    pub k: usize,
}

impl SearchConfig {
    pub fn from_params(pi: &PrivateIndexParams, k: usize) -> Self {
        SearchConfig {
            paths_per_round: pi.budget.paths_per_round as usize,
            upper_rounds: pi.budget.upper_rounds,
            base_rounds: pi.budget.base_rounds,
            ef: (pi.hnsw.ef_search as usize).max(k),
            k,
        }
    }

    pub fn total_rounds(&self) -> u32 {
        self.upper_rounds + self.base_rounds
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Upper { cur: u32, level: usize },
    Base,
}

/// Result of a finished search.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchOutcome {
    /// Best `k` of all evaluated nodes, best first.
    pub top: Vec<Scored>,
    /// Real node ids fetched in each round (dummies not included).
    pub rounds: Vec<Vec<u32>>,
    /// Every evaluated node.
    pub evaluated: BTreeSet<u32>,
}

/// Round-by-round planner. Call [`SearchPlanner::next_round`] exactly `total_rounds` times,
/// delivering every requested node before the next call, then [`SearchPlanner::finish`].
pub struct SearchPlanner {
    cfg: SearchConfig,
    query: Vec<f32>,
    entry: u32,
    round: u32,
    phase: Phase,
    nodes: BTreeMap<u32, (f64, NodeBlock)>,
    in_flight: Vec<u32>,
    base_visited: BTreeSet<u32>,
    cand: BTreeSet<Scored>,
    results: BTreeSet<Scored>,
    pending: BTreeSet<Scored>,
    log: Vec<Vec<u32>>,
}

impl SearchPlanner {
    /// `query` must already be prepared (normalized for cosine); `entry_level` is the entry
    /// node's top level.
    pub fn new(cfg: SearchConfig, query: Vec<f32>, entry: u32, entry_level: u8) -> Result<Self> {
        if cfg.paths_per_round == 0 || cfg.total_rounds() == 0 || cfg.k == 0 || cfg.ef == 0 {
            return Err(invalid("invalid search budget"));
        }
        Ok(SearchPlanner {
            cfg,
            query,
            entry,
            round: 0,
            phase: Phase::Upper {
                cur: entry,
                level: usize::from(entry_level),
            },
            nodes: BTreeMap::new(),
            in_flight: Vec::new(),
            base_visited: BTreeSet::new(),
            cand: BTreeSet::new(),
            results: BTreeSet::new(),
            pending: BTreeSet::new(),
            log: Vec::new(),
        })
    }

    pub fn config(&self) -> &SearchConfig {
        &self.cfg
    }

    pub fn rounds_done(&self) -> u32 {
        self.round
    }

    /// Hand over a fetched node block (one of the ids of the current round).
    pub fn deliver(&mut self, block: NodeBlock) -> Result<()> {
        if !self.in_flight.contains(&block.node_id) || self.nodes.contains_key(&block.node_id) {
            return Err(integrity("unexpected node block"));
        }
        if block.vector.len() != self.query.len() {
            return Err(integrity("node block dimension mismatch"));
        }
        let score = dot(&self.query, &block.vector);
        if !score.is_finite() {
            return Err(integrity("non-finite score"));
        }
        self.nodes.insert(block.node_id, (score, block));
        Ok(())
    }

    fn scored(&self, id: u32) -> Option<Scored> {
        self.nodes.get(&id).map(|(s, _)| Scored { score: *s, id })
    }

    fn links(&self, id: u32, level: usize) -> Vec<u32> {
        self.nodes
            .get(&id)
            .map(|(_, b)| {
                b.links(level)
                    .iter()
                    .copied()
                    .filter(|x| *x != EMPTY)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Absorb the previous round's deliveries in fetch order.
    fn absorb(&mut self) -> Result<()> {
        let fetched = std::mem::take(&mut self.in_flight);
        for id in fetched {
            let s = self
                .scored(id)
                .ok_or(integrity("requested node was not delivered"))?;
            if self.phase == Phase::Base {
                self.insert_eval(s);
            }
        }
        Ok(())
    }

    fn insert_eval(&mut self, s: Scored) {
        let improves = self.results.len() < self.cfg.ef
            || self.results.first().is_some_and(|worst| s > *worst);
        if improves {
            self.cand.insert(s);
            self.results.insert(s);
            if self.results.len() > self.cfg.ef {
                self.results.pop_first();
            }
        }
    }

    fn enter_base(&mut self, cur: u32) -> Result<()> {
        let s = self
            .scored(cur)
            .ok_or(internal("current node was not evaluated"))?;
        self.phase = Phase::Base;
        self.base_visited.insert(cur);
        self.insert_eval(s);
        Ok(())
    }

    /// Greedy upper-layer descent from `cur` at `level` using only fetched nodes.
    fn descend_fetched(&self, mut cur: u32, mut level: usize) -> Result<u32> {
        let mut best = self
            .scored(cur)
            .ok_or(internal("current node was not evaluated"))?;
        while level > 0 {
            let mut next = best;
            for l in self.links(cur, level) {
                if let Some(s) = self.scored(l) {
                    next = next.max(s);
                }
            }
            if next.id != cur {
                best = next;
                cur = next.id;
            } else {
                level -= 1;
            }
        }
        Ok(cur)
    }

    /// Plan the next round: up to `paths_per_round` real node ids, never more.
    pub fn next_round(&mut self) -> Result<Vec<u32>> {
        if self.round >= self.cfg.total_rounds() {
            return Err(internal("search budget already spent"));
        }
        self.absorb()?;
        let p = self.cfg.paths_per_round;
        let fetch: Vec<u32> = if self.round == 0 {
            vec![self.entry]
        } else {
            if let Phase::Upper { cur, level } = self.phase
                && self.round >= self.cfg.upper_rounds
            {
                // Upper budget spent: finish the greedy descent over the nodes already
                // fetched (move to the best fetched neighbour while it improves, otherwise go
                // down a layer), so the base phase starts at the best known node rather than
                // the stale current one.
                let best = self.descend_fetched(cur, level)?;
                self.enter_base(best)?;
            }
            let mut upper_fetch = None;
            while let Phase::Upper { cur, level } = self.phase {
                if level == 0 {
                    self.enter_base(cur)?;
                    break;
                }
                let links = self.links(cur, level);
                let unfetched: Vec<u32> = links
                    .iter()
                    .copied()
                    .filter(|x| !self.nodes.contains_key(x))
                    .take(p)
                    .collect();
                if !unfetched.is_empty() {
                    upper_fetch = Some(unfetched);
                    break;
                }
                let mut best = self
                    .scored(cur)
                    .ok_or(internal("current node was not evaluated"))?;
                for l in links {
                    if let Some(s) = self.scored(l) {
                        best = best.max(s);
                    }
                }
                self.phase = if best.id != cur {
                    Phase::Upper {
                        cur: best.id,
                        level,
                    }
                } else {
                    Phase::Upper {
                        cur,
                        level: level - 1,
                    }
                };
            }
            match upper_fetch {
                Some(f) => f,
                None => self.plan_base(p),
            }
        };
        self.round += 1;
        self.in_flight = fetch.clone();
        self.log.push(fetch.clone());
        Ok(fetch)
    }

    fn plan_base(&mut self, p: usize) -> Vec<u32> {
        while self.pending.len() < p {
            let Some(best) = self.cand.last().copied() else {
                break;
            };
            if self.results.len() >= self.cfg.ef
                && self.results.first().is_some_and(|worst| best < *worst)
            {
                self.cand.clear();
                break;
            }
            self.cand.pop_last();
            for y in self.links(best.id, 0) {
                if !self.base_visited.insert(y) {
                    continue;
                }
                match self.scored(y) {
                    Some(s) => self.insert_eval(s),
                    None => {
                        self.pending.insert(Scored {
                            score: best.score,
                            id: y,
                        });
                    }
                }
            }
        }
        let mut fetch = Vec::with_capacity(p);
        while fetch.len() < p {
            match self.pending.pop_last() {
                Some(s) => fetch.push(s.id),
                None => break,
            }
        }
        fetch
    }

    /// Final top-k over every evaluated node.
    pub fn finish(mut self) -> Result<SearchOutcome> {
        if self.round != self.cfg.total_rounds() {
            return Err(internal("search finished before its budget"));
        }
        self.absorb()?;
        let mut all: Vec<Scored> = self
            .nodes
            .iter()
            .map(|(id, (s, _))| Scored { score: *s, id: *id })
            .collect();
        all.sort_by(|a, b| b.cmp(a));
        all.truncate(self.cfg.k);
        Ok(SearchOutcome {
            top: all,
            rounds: self.log,
            evaluated: self.nodes.keys().copied().collect(),
        })
    }
}

/// Run the planner over any node source (plaintext reference runner).
pub fn run_with<F>(
    cfg: SearchConfig,
    query: Vec<f32>,
    entry: u32,
    entry_level: u8,
    mut fetch: F,
) -> Result<SearchOutcome>
where
    F: FnMut(u32) -> Result<NodeBlock>,
{
    let mut planner = SearchPlanner::new(cfg, query, entry, entry_level)?;
    for _ in 0..cfg.total_rounds() {
        for id in planner.next_round()? {
            planner.deliver(fetch(id)?)?;
        }
    }
    planner.finish()
}

/// Run the same algorithm over a plaintext in-memory graph.
pub fn run_plain(graph: &HnswGraph, cfg: SearchConfig, query: Vec<f32>) -> Result<SearchOutcome> {
    run_with(cfg, query, graph.entry, graph.entry_level(), |id| {
        if (id as usize) < graph.len() {
            Ok(graph.node_block(id))
        } else {
            Err(integrity("unknown node"))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(id: u32, score: f32, links: Vec<u32>) -> NodeBlock {
        NodeBlock {
            node_id: id,
            top_level: 0,
            vector: vec![score],
            neighbors: vec![links],
        }
    }

    /// Spec §4.1: graph `[[1,2],[0],[0]]`, scores `[0,10,9]`, ef=3, top=2 → `[1,2]` for every
    /// batch size.
    #[test]
    fn three_point_counterexample() {
        let blocks = [
            block(0, 0.0, vec![1, 2]),
            block(1, 10.0, vec![0]),
            block(2, 9.0, vec![0]),
        ];
        for p in 1..=3 {
            let cfg = SearchConfig {
                paths_per_round: p,
                upper_rounds: 1,
                base_rounds: 4,
                ef: 3,
                k: 2,
            };
            let out = run_with(cfg, vec![1.0], 0, 0, |id| Ok(blocks[id as usize].clone())).unwrap();
            let ids: Vec<u32> = out.top.iter().map(|s| s.id).collect();
            assert_eq!(ids, vec![1, 2], "batch size {p}");
            assert_eq!(out.rounds.len(), 5);
            assert!(out.rounds.iter().all(|r| r.len() <= p));
            assert_eq!(out.rounds[0], vec![0]);
        }
    }

    #[test]
    fn rounds_after_termination_fetch_nothing() {
        let blocks = [block(0, 1.0, vec![1]), block(1, 2.0, vec![0])];
        let cfg = SearchConfig {
            paths_per_round: 4,
            upper_rounds: 2,
            base_rounds: 6,
            ef: 2,
            k: 1,
        };
        let out = run_with(cfg, vec![1.0], 0, 0, |id| Ok(blocks[id as usize].clone())).unwrap();
        assert_eq!(out.rounds.len(), 8);
        assert_eq!(out.rounds[0], vec![0]);
        assert_eq!(out.rounds[1], vec![1]);
        assert!(out.rounds[2..].iter().all(Vec::is_empty));
        assert_eq!(out.top[0].id, 1);
    }

    /// When the upper rounds run out (here after the entry's level-1 neighbour was fetched),
    /// the base phase starts at the best fetched node, not at the stale entry: node 1 (better
    /// than the entry) leads to node 3, the best node, which the entry's base neighbourhood
    /// never reaches within the budget.
    #[test]
    fn exhausted_upper_budget_enters_the_base_at_the_best_fetched_node() {
        let node = |id: u32, score: f32, top: u8, levels: Vec<Vec<u32>>| NodeBlock {
            node_id: id,
            top_level: top,
            vector: vec![score],
            neighbors: levels,
        };
        let blocks = [
            node(0, 0.0, 1, vec![vec![2], vec![1]]),
            node(1, 5.0, 1, vec![vec![3], vec![0]]),
            node(2, 1.0, 0, vec![vec![0]]),
            node(3, 10.0, 0, vec![vec![1]]),
        ];
        let cfg = SearchConfig {
            paths_per_round: 1,
            upper_rounds: 2,
            base_rounds: 2,
            ef: 1,
            k: 1,
        };
        let out = run_with(cfg, vec![1.0], 0, 1, |id| Ok(blocks[id as usize].clone())).unwrap();
        assert_eq!(out.rounds[0], vec![0]);
        assert_eq!(out.rounds[1], vec![1]);
        assert_eq!(
            out.rounds[2],
            vec![3],
            "base phase did not start at the best node"
        );
        assert_eq!(out.top[0].id, 3);
    }

    #[test]
    fn ordering_breaks_ties_by_id() {
        let a = Scored { score: 1.0, id: 3 };
        let b = Scored { score: 1.0, id: 5 };
        assert!(a > b);
        assert!(Scored { score: 2.0, id: 9 } > a);
        assert!(Scored { score: -0.0, id: 1 } < Scored { score: 0.0, id: 1 });
    }
}
