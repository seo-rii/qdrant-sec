//! Owner abandon and refresh (RECOVERY §7): an operation that can never complete is abandoned
//! even though this client holds its journal, every position the abandoned operation revealed
//! is refreshed before the next search, and the refresh writeback respects the manifest limit.

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use common::*;
use sec_private_index::PrivateIndexClient;
use sec_private_index::client::{JOURNAL_FILE, RecoveryOutcome, recovery_transient};
use sec_private_index::hnsw_index;
use sec_private_index::testing::{FakeServer, FaultAction, FaultPoint, TranscriptEvent};
use sec_protocol::ErrorCode;

const SEED_A: [u8; 32] = [0xA1; 32];
const SEED_B: [u8; 32] = [0xB2; 32];
const TTL_EXPIRED: u64 = 120_000;

/// Leaves of the hnsw read windows in the transcript, in window order.
fn hnsw_reads(s: &FakeServer) -> Vec<Vec<u64>> {
    let hnsw = hnsw_index().as_str().to_string();
    s.transcript()
        .into_iter()
        .filter_map(|e| match e {
            TranscriptEvent::Read { index, leaves, .. } if index == hnsw => Some(leaves),
            _ => None,
        })
        .collect()
}

/// Every leaf read in the transcript, per index name.
fn leaves_read(s: &FakeServer) -> BTreeSet<(String, u64)> {
    let mut out = BTreeSet::new();
    for e in s.transcript() {
        if let TranscriptEvent::Read { index, leaves, .. } = e {
            out.extend(leaves.into_iter().map(|l| (index.clone(), l)));
        }
    }
    out
}

/// `(bytes of each commit's writeback)` in the transcript.
fn commit_bytes(s: &FakeServer, p: &Params) -> Vec<usize> {
    let c = client_cipher_lens(p);
    s.transcript()
        .into_iter()
        .filter_map(|e| match e {
            TranscriptEvent::Commit { writeback, .. } => Some(
                writeback
                    .iter()
                    .map(|(i, n)| {
                        n * if *i == hnsw_index().as_str() {
                            c.0
                        } else {
                            c.1
                        }
                    })
                    .sum(),
            ),
            _ => None,
        })
        .collect()
}

fn client_cipher_lens(p: &Params) -> (usize, usize) {
    let len = |o: &sec_protocol::manifest::OramParams| {
        sec_crypto::envelope::bucket_ciphertext_len(o.bucket_size, o.block_size_bytes).unwrap()
    };
    (len(&p.hnsw_oram), len(&p.result_oram))
}

/// Same `(window, position)` matches between two hnsw transcripts.
fn same_slot(a: &[Vec<u64>], b: &[Vec<u64>]) -> usize {
    a.iter()
        .zip(b)
        .map(|(x, y)| x.iter().zip(y).filter(|(l, m)| l == m).count())
        .sum()
}

fn reopen(p: &Params, dir: &Path, s: &Arc<FakeServer>) -> Client {
    PrivateIndexClient::open(config(p, dir), secrets(), s.clone()).unwrap()
}

/// A search whose writeback is over the manifest limit fails after its reads, and every
/// recovery replays the same reads into the same failure. `abandon_unresolved` abandons it
/// anyway (it used to return the recovery error forever), then refreshes the revealed leaves
/// in as many refreshes as the writeback limit needs; afterwards the client is usable again.
/// A crash at a refresh handover (lost ACK) is finished by `recover()`.
#[test]
fn writeback_limit_failure_is_abandoned_and_refreshed_within_the_limit() {
    let mut p = Params::small();
    // A search of this collection writes back about 60 buckets; one refresh may write 24.
    let (hl, rl) = client_cipher_lens(&p);
    let limit = 18 * hl + 6 * rl;
    p.writeback_bytes = Some(limit as u32);
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 81);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let head0 = s.head().access_revision;

    s.clear_transcript();
    c.set_next_op_seed(SEED_A);
    let e = rt.block_on(c.search(&data[5], 4)).unwrap_err();
    assert_eq!(e.code, ErrorCode::LimitExceeded, "{}", e.message);
    let abandoned = leaves_read(&s);
    assert!(c.needs_recovery());
    // Deterministic: every recovery fails the same way, and nothing else may start.
    for _ in 0..2 {
        let e = rt.block_on(c.recover()).unwrap_err();
        assert_eq!(e.code, ErrorCode::LimitExceeded);
    }
    let e = rt.block_on(c.search(&data[6], 4)).unwrap_err();
    assert_eq!(e.code, ErrorCode::RecoveryRequired);

    s.clear_transcript();
    // The replay inside the call leaves its recovery session open; the service abandons it
    // together with the operation.
    // The ACK of the first refresh is lost: the handover to the next refresh is journaled
    // before the error surfaces, and a restarted client finishes every remaining refresh.
    s.inject(FaultPoint::Ack, FaultAction::DropResponse);
    let e = rt.block_on(c.abandon_unresolved()).unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert_eq!(c.stats().abandons_sent, 1);
    assert!(c.needs_recovery());
    assert!(
        s.transcript()
            .iter()
            .any(|e| matches!(e, TranscriptEvent::Open { kind: "search" }))
    );
    drop(c);
    let mut c = reopen(&p, dir.path(), &s);
    assert!(c.needs_recovery());
    let out = rt.block_on(c.recover()).unwrap();
    assert!(matches!(out, RecoveryOutcome::Refreshed { .. }), "{out:?}");
    assert!(!c.needs_recovery());
    assert!(c.stats().refreshes_completed >= 1);

    // Every refresh stayed within the limit, together they read every revealed leaf, and
    // more than one was needed.
    let bytes = commit_bytes(&s, &p);
    assert!(bytes.len() >= 2, "{bytes:?}");
    assert!(bytes.iter().all(|b| *b <= limit), "{bytes:?} > {limit}");
    let refreshed = leaves_read(&s);
    assert!(abandoned.is_subset(&refreshed));
    assert_eq!(s.head().access_revision, head0 + bytes.len() as u64);
    audit(&p, &c, &s);

    // Usable again: the next search starts (it may hit the same limit, which is the
    // manifest's choice, but it is not blocked by the abandoned operation).
    match rt.block_on(c.search(&data[7], 4)) {
        Ok(_) => {}
        Err(e) => assert_eq!(e.code, ErrorCode::LimitExceeded),
    }
}

/// A journal whose reads the replay cannot reproduce fails every recovery the same way. Here
/// the journaled seed is changed, so the replay plans other leaves than the windows the
/// service recorded, as with a journal written by a client version whose planner chose other
/// leaves. That failure is `RECOVERY_REQUIRED`, not a transient `INTERNAL`, so
/// `abandon_unresolved` abandons the operation and refreshes instead of returning the replay
/// error forever.
#[test]
fn diverging_replay_is_abandoned() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 84);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();

    s.inject(FaultPoint::ReadWindow(1), FaultAction::FailBefore);
    assert!(rt.block_on(c.search(&data[3], 4)).is_err());
    assert!(c.needs_recovery());
    c.rewrite_journal_for_tests(|j| j.op_seed[0] ^= 1).unwrap();
    drop(c);
    s.advance_clock(TTL_EXPIRED);

    let mut c = reopen(&p, dir.path(), &s);
    assert!(c.needs_recovery());
    let e = rt.block_on(c.recover()).unwrap_err();
    assert_eq!(e.code, ErrorCode::RecoveryRequired, "{}", e.message);
    assert!(!recovery_transient(&e));
    let e = rt.block_on(c.search(&data[4], 4)).unwrap_err();
    assert_eq!(e.code, ErrorCode::RecoveryRequired);

    s.advance_clock(TTL_EXPIRED);
    let resp = rt.block_on(c.abandon_unresolved()).unwrap();
    assert_eq!(resp.abandoned, 1);
    assert!(c.stats().refreshes_completed >= 1);
    assert!(!c.needs_recovery());
    audit(&p, &c, &s);
    rt.block_on(c.search(&data[4], 4)).unwrap();
}

/// The scenario of the review: a search fails after its reads and its journal is lost (the
/// checkpoint is kept), then the owner abandons it. Without a refresh every block the
/// abandoned search read keeps the leaf the server saw, so the next search for the same
/// query repeats most of the abandoned transcript at the same window positions. After the
/// refresh (the server reports the abandoned windows) the overlap is at chance level.
#[test]
fn abandon_refreshes_revealed_leaves_before_the_next_search() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 82);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    rt.block_on(c.search(&data[1], 4)).unwrap();
    let q = data[9].clone();

    // Control: the state the abandoned search starts from, as an abandon without a refresh
    // would leave it.
    let s_ctl = Arc::new(s.fork());
    let dir_ctl = tempfile::tempdir().unwrap();
    copy_dir(dir.path(), dir_ctl.path());

    s.clear_transcript();
    s.inject(FaultPoint::Commit, FaultAction::FailBefore);
    c.set_next_op_seed(SEED_A);
    assert!(rt.block_on(c.search(&q, 4)).is_err());
    let abandoned = hnsw_reads(&s);
    assert_eq!(abandoned.len(), p.budget.hnsw_rounds() as usize);
    drop(c);
    std::fs::remove_file(dir.path().join(JOURNAL_FILE)).unwrap();
    // The service accepts an abandon once no session is live.
    s.advance_clock(TTL_EXPIRED);

    let mut c = reopen(&p, dir.path(), &s);
    assert!(!c.needs_recovery());
    let e = rt.block_on(c.search(&q, 4)).unwrap_err();
    assert_eq!(e.code, ErrorCode::RecoveryRequired);
    s.clear_transcript();
    let resp = rt.block_on(c.abandon_unresolved()).unwrap();
    assert_eq!(resp.abandoned, 1);
    assert_eq!(resp.revealed_windows.len(), p.total_windows() as usize);
    assert!(c.stats().refreshes_completed >= 1);
    let refreshed = leaves_read(&s);
    for w in &resp.revealed_windows {
        for l in &w.leaves {
            assert!(refreshed.contains(&(w.index.as_str().to_string(), *l)));
        }
    }
    audit(&p, &c, &s);

    s.clear_transcript();
    c.set_next_op_seed(SEED_B);
    rt.block_on(c.search(&q, 4)).unwrap();
    let after = same_slot(&abandoned, &hnsw_reads(&s));

    let mut c_ctl = reopen(&p, dir_ctl.path(), &s_ctl);
    s_ctl.clear_transcript();
    c_ctl.set_next_op_seed(SEED_B);
    rt.block_on(c_ctl.search(&q, 4)).unwrap();
    let without_refresh = same_slot(&abandoned, &hnsw_reads(&s_ctl));

    // 48 hnsw slots over 32 leaves: chance is 1.5 matches.
    println!("same-slot matches: without refresh {without_refresh}, after refresh {after}");
    assert!(without_refresh >= 12, "{without_refresh}");
    assert!(after <= 6, "{after}");
}

/// An operation the service committed is never abandoned, and a bulk load cannot be.
#[test]
fn committed_operations_are_not_abandoned() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 83);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    s.inject(FaultPoint::Commit, FaultAction::DropResponse);
    assert!(rt.block_on(c.search(&data[2], 4)).is_err());
    let rev = s.head().access_revision;
    // Recovery finds the committed outcome; abandon_unresolved therefore just recovers.
    let resp = rt.block_on(c.abandon_unresolved()).unwrap();
    assert_eq!(resp.abandoned, 0);
    assert_eq!(c.stats().refreshes_completed, 0);
    assert_eq!(s.head().access_revision, rev);
    audit(&p, &c, &s);
}
