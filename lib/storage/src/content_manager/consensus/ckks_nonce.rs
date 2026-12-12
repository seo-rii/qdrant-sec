//! Requests are ordered by Raft, including expiration. Only the proposer reads its
//! monotonic clock. Reloading a snapshot starts a fresh observation window, so
//! restart or a wall-clock adjustment cannot shorten a nonce's lifetime.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::content_manager::errors::StorageError;

const MAX_ENTRIES: usize = 1_000_000;
const MAX_BATCH: usize = 4096;

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq, Hash)]
#[serde(deny_unknown_fields)]
pub struct ReserveCkksQueryNonces {
    // Equal proposals share a waiter. Never share an approval between independent requests.
    request_id: [u8; 16],
    expire_through: u64,
    ttl_secs: u64,
    capacity: usize,
    digests: Vec<String>,
}

impl fmt::Debug for ReserveCkksQueryNonces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReserveCkksQueryNonces")
            .field("count", &self.digests.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    index: u64,
    ttl_secs: u64,
    digests: Vec<String>,
    #[serde(skip, default = "Instant::now")]
    observed: Instant,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CkksNonceLedger {
    expired_through: u64,
    batches: VecDeque<Batch>,
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 43
        && BASE64URL_NOPAD
            .decode(digest.as_bytes())
            .is_ok_and(|raw| raw.len() == 32)
}

fn replay() -> StorageError {
    StorageError::bad_input(
        "encrypted query nonce was already used recently, regenerate the CKKS envelope with a fresh query_nonce",
    )
}

impl CkksNonceLedger {
    pub(crate) fn is_empty(&self) -> bool {
        self.expired_through == 0 && self.batches.is_empty()
    }

    pub(crate) fn prepare(
        &self,
        keys: Vec<String>,
        ttl_secs: u64,
        capacity: usize,
        now: Instant,
    ) -> Result<ReserveCkksQueryNonces, StorageError> {
        if ttl_secs == 0 || !(1..=MAX_ENTRIES).contains(&capacity) {
            return Err(StorageError::bad_input(
                "invalid clustered CKKS nonce replay policy",
            ));
        }
        if keys.is_empty() || keys.len() > capacity.min(MAX_BATCH) {
            return Err(StorageError::bad_input(
                "invalid clustered CKKS query nonce batch size",
            ));
        }
        let mut digests = keys
            .into_iter()
            .map(|key| {
                let mut hash = Sha256::new();
                hash.update(b"qdrant-sec/ckks-query-nonce/v1\0");
                hash.update(key.as_bytes());
                BASE64URL_NOPAD.encode(&hash.finalize())
            })
            .collect::<Vec<_>>();
        digests.sort_unstable();
        if digests.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(replay());
        }
        let expire_through = self
            .batches
            .iter()
            .take_while(|batch| {
                now.saturating_duration_since(batch.observed).as_secs() >= batch.ttl_secs
            })
            .last()
            .map_or(self.expired_through, |batch| batch.index);
        Ok(ReserveCkksQueryNonces {
            request_id: *uuid::Uuid::new_v4().as_bytes(),
            expire_through,
            ttl_secs,
            capacity,
            digests,
        })
    }

    pub(crate) fn reserve(
        &mut self,
        op: &ReserveCkksQueryNonces,
        index: u64,
        now: Instant,
    ) -> Result<(), StorageError> {
        if index
            <= self
                .batches
                .back()
                .map_or(self.expired_through, |last| last.index)
            || op.expire_through >= index
            || (op.expire_through > self.expired_through
                && !self.batches.iter().any(|b| b.index == op.expire_through))
            || op.ttl_secs == 0
            || !(1..=MAX_ENTRIES).contains(&op.capacity)
            || op.digests.is_empty()
            || op.digests.len() > op.capacity.min(MAX_BATCH)
            || !op.digests.iter().all(|d| valid_digest(d))
            || op.digests.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(StorageError::bad_input(
                "invalid clustered CKKS nonce reservation",
            ));
        }
        let mut count = op.digests.len();
        for batch in self.batches.iter().filter(|b| b.index > op.expire_through) {
            if batch
                .digests
                .iter()
                .any(|d| op.digests.binary_search(d).is_ok())
            {
                return Err(replay());
            }
            count += batch.digests.len();
        }
        if count > op.capacity {
            return Err(StorageError::rate_limit_exceeded(
                "cluster CKKS query nonce ledger is full",
                Some(Duration::from_secs(1)),
            ));
        }
        self.expired_through = self.expired_through.max(op.expire_through);
        while self
            .batches
            .front()
            .is_some_and(|b| b.index <= self.expired_through)
        {
            self.batches.pop_front();
        }
        self.batches.push_back(Batch {
            index,
            ttl_secs: op.ttl_secs,
            digests: op.digests.clone(),
            observed: now,
        });
        Ok(())
    }

    pub(crate) fn validate(&self, applied: u64) -> Result<(), StorageError> {
        let mut previous = self.expired_through;
        let mut seen = HashSet::new();
        if previous > applied || (previous != 0 && self.batches.is_empty()) {
            return Err(StorageError::service_error(
                "invalid CKKS nonce expiration frontier",
            ));
        }
        for batch in &self.batches {
            if batch.index <= previous
                || batch.index > applied
                || batch.ttl_secs == 0
                || !(1..=MAX_BATCH).contains(&batch.digests.len())
                || batch.digests.windows(2).any(|pair| pair[0] >= pair[1])
                || !batch
                    .digests
                    .iter()
                    .all(|d| valid_digest(d) && seen.insert(d))
                || seen.len() > MAX_ENTRIES
            {
                return Err(StorageError::service_error(
                    "invalid persisted CKKS nonce ledger",
                ));
            }
            previous = batch.index;
        }
        Ok(())
    }

    pub(crate) fn validate_successor(
        &self,
        current: &Self,
        index: u64,
    ) -> Result<(), StorageError> {
        self.validate(index)?;
        let mut retained = current
            .batches
            .iter()
            .filter(|b| b.index > self.expired_through);
        let mut incoming = self.batches.iter();
        if self.expired_through < current.expired_through
            || !retained.all(|b| {
                incoming.next().is_some_and(|next| {
                    next.index == b.index
                        && next.ttl_secs == b.ttl_secs
                        && next.digests == b.digests
                })
            })
        {
            return Err(StorageError::service_error(
                "Raft snapshot drops live CKKS nonce reservations",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepare(ledger: &CkksNonceLedger, keys: &[&str], now: Instant) -> ReserveCkksQueryNonces {
        ledger
            .prepare(keys.iter().map(|s| s.to_string()).collect(), 5, 2, now)
            .unwrap()
    }

    #[test]
    fn identical_requests_are_distinct_proposals_and_only_one_can_win() {
        let now = Instant::now();
        let mut a = CkksNonceLedger::default();
        let mut b = a.clone();
        let first = prepare(&a, &["private nonce"], now);
        let second = prepare(&b, &["private nonce"], now);
        assert_ne!(first, second);
        for ledger in [&mut a, &mut b] {
            ledger.reserve(&first, 1, now).unwrap();
            assert!(ledger.reserve(&second, 2, now).is_err());
            assert!(
                ledger
                    .reserve(&prepare(ledger, &["b", "private nonce"], now), 3, now)
                    .is_err()
            );
            ledger
                .reserve(&prepare(ledger, &["b"], now), 4, now)
                .unwrap();
            assert!(
                !serde_json::to_string(ledger)
                    .unwrap()
                    .contains("private nonce")
            );
        }
        assert_eq!(
            serde_cbor::to_vec(&a).unwrap(),
            serde_cbor::to_vec(&b).unwrap()
        );
    }

    #[test]
    fn capacity_never_evicts_live_keys_and_expiry_is_ordered_by_consensus() {
        let now = Instant::now();
        let mut a = CkksNonceLedger::default();
        assert!(a.prepare(vec!["x".into(), "x".into()], 5, 2, now).is_err());
        a.reserve(&prepare(&a, &["a", "b"], now), 2, now).unwrap();
        let mut b: CkksNonceLedger =
            serde_json::from_value(serde_json::to_value(&a).unwrap()).unwrap();
        assert!(matches!(
            a.reserve(&prepare(&a, &["c"], now), 3, now),
            Err(StorageError::RateLimitExceeded { .. })
        ));
        assert!(
            a.reserve(&prepare(&a, &["a"], now + Duration::from_secs(4)), 4, now)
                .is_err()
        );
        let later = now + Duration::from_secs(5);
        let op = prepare(&a, &["a"], later);
        a.reserve(&op, 5, later).unwrap();
        // The follower's clock hasn't moved. Only the ordered cutoff in the entry matters.
        b.reserve(&op, 5, now).unwrap();
        assert_eq!(
            serde_cbor::to_vec(&a).unwrap(),
            serde_cbor::to_vec(&b).unwrap()
        );
        assert!(b.reserve(&op, 6, now).is_err());
        assert!(b.validate(4).is_err());
        assert!(
            CkksNonceLedger::default()
                .validate_successor(&b, 7)
                .is_err()
        );
    }
}
