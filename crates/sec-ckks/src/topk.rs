//! Exact top-k selection over scored candidates (spec §4.1, §12.4, §22 "graph error").
//!
//! Ordering is total and transitive: score descending by [`f64::total_cmp`], ties broken by
//! id ascending. There is no epsilon comparator (spec §22): near-equal scores are ordered by
//! their exact bits, and near-tie analysis is reported separately by callers.
//!
//! [`best_first_graph_search`] is a *reference* implementation of the legacy ciphertext-graph
//! search (fixed at legacy commit `1e00785`). It is not used by serving — the initial
//! `trusted_ckks` search is a full scan — and exists to pin the invariant "the result is the
//! exact top-k of every candidate that was scored", including the §4.1 counterexample.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// A candidate with its score. Larger scores are better.
#[derive(Debug, Clone, PartialEq)]
pub struct Scored<I> {
    pub id: I,
    pub score: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TopKError {
    #[error("non-finite score")]
    NonFiniteScore,
    #[error("scorer returned a different number of scores than requested")]
    ScoreCountMismatch,
    #[error("graph references a node out of range")]
    InvalidGraph,
}

/// Ranking order: better first. `Less` means `a` ranks before `b`.
pub fn rank_cmp<I: Ord>(a: &Scored<I>, b: &Scored<I>) -> Ordering {
    b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id))
}

/// Heap entry whose `Ord` puts the *worst* candidate on top of a max-heap.
struct Worst<I>(Scored<I>);

impl<I: Ord> PartialEq for Worst<I> {
    fn eq(&self, other: &Self) -> bool {
        rank_cmp(&self.0, &other.0) == Ordering::Equal
    }
}
impl<I: Ord> Eq for Worst<I> {}
impl<I: Ord> PartialOrd for Worst<I> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<I: Ord> Ord for Worst<I> {
    fn cmp(&self, other: &Self) -> Ordering {
        rank_cmp(&self.0, &other.0)
    }
}

/// Streaming exact top-k accumulator (O(k) memory).
pub struct TopK<I> {
    k: usize,
    heap: BinaryHeap<Worst<I>>,
    seen: u64,
}

impl<I: Ord> TopK<I> {
    pub fn new(k: usize) -> Self {
        TopK {
            k,
            heap: BinaryHeap::with_capacity(k.min(4096) + 1),
            seen: 0,
        }
    }

    /// Adds a candidate. Non-finite scores are rejected (never silently dropped or ranked).
    pub fn push(&mut self, c: Scored<I>) -> Result<(), TopKError> {
        if !c.score.is_finite() {
            return Err(TopKError::NonFiniteScore);
        }
        self.seen += 1;
        if self.k == 0 {
            return Ok(());
        }
        if self.heap.len() < self.k {
            self.heap.push(Worst(c));
        } else if let Some(worst) = self.heap.peek()
            && rank_cmp(&c, &worst.0) == Ordering::Less
        {
            self.heap.pop();
            self.heap.push(Worst(c));
        }
        Ok(())
    }

    /// Number of candidates offered so far.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Best-first result.
    pub fn into_sorted_vec(self) -> Vec<Scored<I>> {
        let mut v: Vec<Scored<I>> = self.heap.into_iter().map(|w| w.0).collect();
        v.sort_by(rank_cmp);
        v
    }
}

/// Exact top-k of `candidates`, best first.
pub fn select_top_k<I: Ord>(
    candidates: impl IntoIterator<Item = Scored<I>>,
    k: usize,
) -> Result<Vec<Scored<I>>, TopKError> {
    let mut acc = TopK::new(k);
    for c in candidates {
        acc.push(c)?;
    }
    Ok(acc.into_sorted_vec())
}

/// Result of [`best_first_graph_search`].
#[derive(Debug, Clone, PartialEq)]
pub struct GraphSearchOutcome {
    pub hits: Vec<Scored<u32>>,
    /// Every node that was scored, in scoring order.
    pub scored: Vec<u32>,
}

/// Reference budgeted best-first graph search (not used by serving).
///
/// Starting at `entry`, each frontier is scored (in calls of at most `batch_size` nodes), and
/// the next frontier is filled with unvisited neighbours in best-parent order until the
/// budget `min(max(ef, top, 1), n)` of scored nodes is reached. The answer is the exact top
/// `top` of **all** scored nodes; the batch size only changes how scoring calls are split,
/// never which nodes are scored or returned.
pub fn best_first_graph_search(
    links: &[Vec<u32>],
    entry: u32,
    ef: usize,
    top: usize,
    batch_size: usize,
    mut score: impl FnMut(&[u32]) -> Vec<f64>,
) -> Result<GraphSearchOutcome, TopKError> {
    let n = links.len();
    if n == 0 || top == 0 {
        return Ok(GraphSearchOutcome {
            hits: Vec::new(),
            scored: Vec::new(),
        });
    }
    if entry as usize >= n || links.iter().flatten().any(|&nb| nb as usize >= n) {
        return Err(TopKError::InvalidGraph);
    }
    let batch_size = batch_size.max(1);
    let budget = ef.max(top).max(1).min(n);
    let mut visited = vec![false; n];
    visited[entry as usize] = true;
    let mut frontier = vec![entry];
    let mut all: Vec<Scored<u32>> = Vec::with_capacity(budget);

    while !frontier.is_empty() {
        let mut batch: Vec<Scored<u32>> = Vec::with_capacity(frontier.len());
        for chunk in frontier.chunks(batch_size) {
            let scores = score(chunk);
            if scores.len() != chunk.len() {
                return Err(TopKError::ScoreCountMismatch);
            }
            for (&id, s) in chunk.iter().zip(scores) {
                if !s.is_finite() {
                    return Err(TopKError::NonFiniteScore);
                }
                batch.push(Scored { id, score: s });
            }
        }
        batch.sort_by(rank_cmp);
        all.extend(batch.iter().cloned());
        let remaining = budget.saturating_sub(all.len());
        let mut next = Vec::new();
        'fill: for hit in &batch {
            for &nb in &links[hit.id as usize] {
                if next.len() >= remaining {
                    break 'fill;
                }
                if !visited[nb as usize] {
                    visited[nb as usize] = true;
                    next.push(nb);
                }
            }
        }
        frontier = next;
    }

    let scored = all.iter().map(|s| s.id).collect();
    Ok(GraphSearchOutcome {
        hits: select_top_k(all, top)?,
        scored,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn ids(v: &[Scored<u32>]) -> Vec<u32> {
        v.iter().map(|s| s.id).collect()
    }

    /// Faithful port of the legacy loop *before* commit 1e00785 (notes/03-ckks.md §8.4):
    /// breaks out of the per-hit loop once `scored.len() >= top && scored_count >= budget`,
    /// dropping already-scored candidates, and picks the next frontier by lowest index.
    fn legacy_buggy_search(links: &[Vec<u32>], ef: usize, top: usize, scores: &[f64]) -> Vec<u32> {
        let n = links.len();
        let budget = ef.max(top).max(1).min(n);
        let mut visited = vec![false; n];
        let mut frontier = vec![0u32];
        let mut scored: Vec<Scored<u32>> = Vec::new();
        let mut scored_count = 0usize;
        'outer: while !frontier.is_empty() && scored_count < budget {
            frontier.sort_unstable();
            frontier.dedup();
            frontier.truncate(budget - scored_count);
            let mut batch: Vec<Scored<u32>> = frontier
                .iter()
                .map(|&id| {
                    visited[id as usize] = true;
                    Scored {
                        id,
                        score: scores[id as usize],
                    }
                })
                .collect();
            scored_count += batch.len();
            batch.sort_by(rank_cmp);
            let mut next = Vec::new();
            for hit in batch {
                for &nb in &links[hit.id as usize] {
                    if !visited[nb as usize] {
                        next.push(nb);
                    }
                }
                scored.push(hit);
                if scored.len() >= top && scored_count >= budget {
                    break 'outer;
                }
            }
            frontier = next;
        }
        scored.sort_by(rank_cmp);
        scored.truncate(top);
        ids(&scored)
    }

    #[test]
    fn spec_4_1_counterexample() {
        let links = vec![vec![1, 2], vec![0], vec![0]];
        let scores = [0.0, 10.0, 9.0];
        // The legacy loop really loses node 2, so this test discriminates.
        assert_eq!(legacy_buggy_search(&links, 3, 2, &scores), vec![1, 0]);
        for batch in [1, 2, 3, 8] {
            let out = best_first_graph_search(&links, 0, 3, 2, batch, |c| {
                c.iter().map(|&i| scores[i as usize]).collect()
            })
            .unwrap();
            assert_eq!(ids(&out.hits), vec![1, 2], "batch {batch}");
            assert_eq!(out.scored.len(), 3);
        }
    }

    #[test]
    fn select_orders_by_score_then_id() {
        let c = vec![
            Scored {
                id: "b",
                score: 1.0,
            },
            Scored {
                id: "a",
                score: 1.0,
            },
            Scored {
                id: "c",
                score: 2.0,
            },
            Scored {
                id: "d",
                score: -1.0,
            },
        ];
        let top = select_top_k(c.clone(), 3).unwrap();
        assert_eq!(
            top.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec!["c", "a", "b"]
        );
        assert!(select_top_k(c.clone(), 0).unwrap().is_empty());
        assert_eq!(select_top_k(c, 10).unwrap().len(), 4);
    }

    #[test]
    fn rejects_non_finite() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let c = vec![Scored { id: 1, score: 0.5 }, Scored { id: 2, score: bad }];
            assert_eq!(select_top_k(c, 1), Err(TopKError::NonFiniteScore));
        }
        let links = vec![vec![1], vec![0]];
        let r = best_first_graph_search(&links, 0, 2, 2, 1, |c| vec![f64::NAN; c.len()]);
        assert_eq!(r, Err(TopKError::NonFiniteScore));
    }

    #[test]
    fn graph_validation() {
        let r = best_first_graph_search(&[vec![5]], 0, 1, 1, 1, |c| vec![0.0; c.len()]);
        assert_eq!(r, Err(TopKError::InvalidGraph));
        let r = best_first_graph_search(&[vec![]], 3, 1, 1, 1, |c| vec![0.0; c.len()]);
        assert_eq!(r, Err(TopKError::InvalidGraph));
        let r = best_first_graph_search(&[vec![]], 0, 1, 1, 1, |_| vec![]);
        assert_eq!(r, Err(TopKError::ScoreCountMismatch));
        assert!(
            best_first_graph_search(&[], 0, 1, 1, 1, |c| vec![0.0; c.len()])
                .unwrap()
                .hits
                .is_empty()
        );
    }

    #[test]
    fn total_order_distinguishes_signed_zero_and_is_transitive() {
        let c = vec![
            Scored { id: 1, score: -0.0 },
            Scored { id: 2, score: 0.0 },
            Scored {
                id: 0,
                score: 1e-300,
            },
        ];
        let top = select_top_k(c, 3).unwrap();
        assert_eq!(ids(&top), vec![0, 2, 1]);
    }

    fn graph_strategy() -> impl Strategy<Value = (Vec<Vec<u32>>, Vec<f64>)> {
        (1usize..40).prop_flat_map(|n| {
            let links = proptest::collection::vec(proptest::collection::vec(0..n as u32, 0..6), n);
            // Few distinct values so ties and duplicates are common.
            let scores = proptest::collection::vec((-4i32..5).prop_map(|v| v as f64 * 0.5), n);
            (links, scores)
        })
    }

    proptest! {
        #[test]
        fn graph_search_matches_sort_oracle(
            (links, scores) in graph_strategy(),
            ef in 1usize..50,
            top in 1usize..45,
            batch in 1usize..9,
        ) {
            let n = links.len();
            let mut calls = Vec::new();
            let out = best_first_graph_search(&links, 0, ef, top, batch, |c| {
                calls.push(c.len());
                c.iter().map(|&i| scores[i as usize]).collect()
            }).unwrap();
            prop_assert!(calls.iter().all(|&c| c <= batch));
            // Each node scored at most once, within budget.
            let mut seen = std::collections::HashSet::new();
            prop_assert!(out.scored.iter().all(|i| seen.insert(*i)));
            prop_assert!(out.scored.len() <= ef.max(top).max(1).min(n));
            // Oracle: sort every scored candidate.
            let mut oracle: Vec<Scored<u32>> = out.scored.iter()
                .map(|&i| Scored { id: i, score: scores[i as usize] }).collect();
            oracle.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap().then(a.id.cmp(&b.id)));
            oracle.truncate(top);
            prop_assert_eq!(&out.hits, &oracle);
            // Batch size never changes which nodes are scored or returned.
            let one = best_first_graph_search(&links, 0, ef, top, 1, |c| {
                c.iter().map(|&i| scores[i as usize]).collect()
            }).unwrap();
            prop_assert_eq!(&one.hits, &out.hits);
            let mut a = one.scored.clone();
            let mut b = out.scored.clone();
            a.sort_unstable();
            b.sort_unstable();
            prop_assert_eq!(a, b);
        }

        #[test]
        fn streaming_topk_matches_sort(
            scores in proptest::collection::vec(-1000i32..1000, 0..200),
            k in 0usize..50,
        ) {
            let cands: Vec<Scored<u32>> = scores.iter().enumerate()
                .map(|(i, &s)| Scored { id: i as u32, score: s as f64 / 7.0 }).collect();
            let got = select_top_k(cands.clone(), k).unwrap();
            let mut oracle = cands;
            oracle.sort_by(rank_cmp);
            oracle.truncate(k);
            prop_assert_eq!(got, oracle);
        }
    }
}
