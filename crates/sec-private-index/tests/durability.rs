//! Durability: a crash (client or server side) at every step of an operation, followed by a
//! process restart and `recover()`, yields exactly one commit whose writeback ciphertext is
//! byte-identical to an uninterrupted run with the same operation seed. No new operation can
//! start while recovery is pending. Abort is allowed only before the first read.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use sec_private_index::PrivateIndexClient;
use sec_private_index::client::{PrivateHit, RecoveryOutcome};
use sec_private_index::testing::{FakeServer, FaultAction, FaultPoint, TranscriptEvent};
use sec_protocol::{Digest32, ErrorCode};

const OP_SEED: [u8; 32] = [9; 32];
const TTL_EXPIRED: u64 = 120_000;

fn open_with_chunk(p: &Params, dir: &Path, s: &Arc<FakeServer>, chunk: usize) -> Client {
    let mut cfg = config(p, dir);
    cfg.stage_chunk_buckets = chunk;
    PrivateIndexClient::open(cfg, secrets(), s.clone()).unwrap()
}

/// `(digests of every commit attempt, number of applied commits)` in the transcript.
fn commits(s: &FakeServer) -> (Vec<Digest32>, usize) {
    let mut digests = Vec::new();
    let mut applied = 0;
    for e in s.transcript() {
        if let TranscriptEvent::Commit {
            ciphertext_digest,
            applied: a,
            ..
        } = e
        {
            digests.push(ciphertext_digest);
            applied += usize::from(a);
        }
    }
    (digests, applied)
}

fn same_hits(a: &[PrivateHit], b: &[PrivateHit]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            x.logical_id == y.logical_id && x.score == y.score && x.payload == y.payload
        })
}

/// Restart the client process until `recover()` succeeds (each restart reloads the
/// journal and checkpoint from disk). Returns the outcome and the final client.
fn recover_with_restarts(
    p: &Params,
    dir: &Path,
    s: &Arc<FakeServer>,
    chunk: usize,
) -> (RecoveryOutcome, Client) {
    let rt = rt();
    for _ in 0..4 {
        let mut c = open_with_chunk(p, dir, s, chunk);
        assert!(c.needs_recovery());
        match rt.block_on(c.recover()) {
            Ok(o) => return (o, c),
            Err(e) => println!("recovery attempt failed: {:?} {}", e.code, e.message),
        }
    }
    panic!("recovery did not converge");
}

struct Case {
    faults: Vec<(FaultPoint, FaultAction)>,
    /// Armed after the first interruption, i.e. they hit the recovery.
    recovery_faults: Vec<(FaultPoint, FaultAction)>,
    expire: bool,
    chunk: usize,
}

fn case(faults: &[(FaultPoint, FaultAction)], expire: bool, chunk: usize) -> Case {
    Case {
        faults: faults.to_vec(),
        recovery_faults: Vec::new(),
        expire,
        chunk,
    }
}

fn twice(
    faults: &[(FaultPoint, FaultAction)],
    recovery_faults: &[(FaultPoint, FaultAction)],
    expire: bool,
) -> Case {
    Case {
        recovery_faults: recovery_faults.to_vec(),
        ..case(faults, expire, 256)
    }
}

fn run_search_case(cs: &Case) {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 51);
    let dir = tempfile::tempdir().unwrap();
    let s = server(&p);
    let rt = rt();
    {
        let mut c = open_with_chunk(&p, dir.path(), &s, cs.chunk);
        rt.block_on(c.bulk_load(records(&data), Some([7; 32])))
            .unwrap();
        rt.block_on(c.search(&data[3], 4)).unwrap();
    }
    let q = data[17].clone();
    // Reference: the same operation, uninterrupted, on an identical copy.
    let s_ref = Arc::new(s.fork());
    s_ref.clear_transcript();
    let dir_ref = tempfile::tempdir().unwrap();
    copy_dir(dir.path(), dir_ref.path());
    let mut c_ref = open_with_chunk(&p, dir_ref.path(), &s_ref, cs.chunk);
    c_ref.set_next_op_seed(OP_SEED);
    let hits_ref = rt.block_on(c_ref.search(&q, 4)).unwrap();
    let (ref_digests, _) = commits(&s_ref);
    assert_eq!(ref_digests.len(), 1);

    let before = s.committed_operations();
    s.clear_transcript();
    for (pt, a) in &cs.faults {
        s.inject(*pt, *a);
    }
    let mut c = open_with_chunk(&p, dir.path(), &s, cs.chunk);
    c.set_next_op_seed(OP_SEED);
    let first = rt.block_on(c.search(&q, 4));
    let e = first.expect_err("the injected fault must interrupt the search");
    assert!(c.needs_recovery(), "{:?}: {e:?}", cs.faults);
    // No new operation while recovery is pending (also after a restart).
    assert_eq!(
        rt.block_on(c.search(&data[1], 2)).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    assert_eq!(
        rt.block_on(c.bulk_load(records(&data), None))
            .unwrap_err()
            .code,
        ErrorCode::RecoveryRequired
    );
    drop(c);
    if cs.expire {
        s.advance_clock(TTL_EXPIRED);
    }
    for (pt, a) in &cs.recovery_faults {
        s.inject(*pt, *a);
    }
    let (outcome, c) = recover_with_restarts(&p, dir.path(), &s, cs.chunk);
    match outcome {
        RecoveryOutcome::Completed { hits, .. } => {
            assert!(
                same_hits(&hits, &hits_ref),
                "{:?}: different hits",
                cs.faults
            )
        }
        other => panic!("{:?}: unexpected outcome {other:?}", cs.faults),
    }
    // Exactly one commit, byte-identical to the uninterrupted run.
    assert_eq!(s.committed_operations(), before + 1, "{:?}", cs.faults);
    let (digests, applied) = commits(&s);
    assert_eq!(applied, 1, "{:?}", cs.faults);
    assert!(
        digests.iter().all(|d| *d == ref_digests[0]),
        "{:?}: writeback differs on resend",
        cs.faults
    );
    assert_eq!(s.head().root_set, s_ref.head().root_set);
    assert_eq!(s.head().access_revision, s_ref.head().access_revision);
    assert!(s.all_acked());
    audit(&p, &c, &s);
}

#[test]
fn crash_at_every_search_step_recovers_to_exactly_one_commit() {
    use FaultAction::*;
    use FaultPoint::*;
    let p = Params::small();
    let last = p.total_windows() - 1;
    let cases = [
        case(&[(ReadWindow(0), FailBefore)], false, 256),
        case(&[(ReadWindow(0), DropResponse)], false, 256),
        case(&[(ReadWindow(5), DropResponse)], false, 256),
        case(&[(ReadWindow(last), FailBefore)], false, 256),
        case(&[(ReadWindow(last), DropResponse)], false, 256),
        case(&[(Commit, FailBefore)], false, 256),
        case(&[(Commit, CrashBeforeApply)], false, 256),
        case(&[(Commit, DropResponse)], false, 256),
        case(&[(Ack, FailBefore)], false, 256),
        case(&[(Ack, DropResponse)], false, 256),
        case(&[(Stage, FailBefore)], false, 16),
        case(&[(Stage, DropResponse)], false, 16),
    ];
    for cs in &cases {
        run_search_case(cs);
    }
}

#[test]
fn crash_then_session_expiry_recovers_under_a_new_session() {
    use FaultAction::*;
    use FaultPoint::*;
    let cases = [
        case(&[(ReadWindow(3), DropResponse)], true, 256),
        case(&[(Commit, FailBefore)], true, 256),
        case(&[(Commit, CrashBeforeApply)], true, 256),
        case(&[(Commit, DropResponse)], true, 256),
        case(&[(Stage, DropResponse)], true, 16),
        // The outcome lookup itself fails once during recovery.
        case(
            &[(Commit, DropResponse), (GetOperation, FailBefore)],
            true,
            256,
        ),
    ];
    for cs in &cases {
        run_search_case(cs);
    }
}

/// The ACK reached the service but its response was lost, and the service no longer has the
/// operation when the restarted client repeats the ACK (it collected the acknowledged
/// operation): the verified, promoted receipt completes the recovery, the journal is cleared
/// and new operations run again.
#[test]
fn lost_ack_response_then_collected_operation_completes_recovery() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 53);
    let dir = tempfile::tempdir().unwrap();
    let s = server(&p);
    let rt = rt();
    let mut c = open_with_chunk(&p, dir.path(), &s, 256);
    rt.block_on(c.bulk_load(records(&data), Some([7; 32])))
        .unwrap();
    s.inject(FaultPoint::Ack, FaultAction::DropResponse);
    rt.block_on(c.search(&data[3], 4))
        .expect_err("the ACK response is lost");
    assert!(c.needs_recovery());
    assert!(s.all_acked(), "the ACK itself was applied");
    let revision = s.head().access_revision;
    assert_eq!(s.forget_acked_operations(), 2, "genesis and the search");
    drop(c);
    let mut c = open_with_chunk(&p, dir.path(), &s, 256);
    assert!(c.needs_recovery());
    match rt.block_on(c.recover()).expect("recover") {
        RecoveryOutcome::Completed { hits, .. } => assert_eq!(hits.len(), 4),
        other => panic!("unexpected outcome {other:?}"),
    }
    assert!(!c.needs_recovery());
    assert_eq!(s.head().access_revision, revision, "nothing re-committed");
    rt.block_on(c.search(&data[5], 4)).expect("next search");
    audit(&p, &c, &s);
}

#[test]
fn crash_during_recovery_is_recoverable() {
    use FaultAction::*;
    use FaultPoint::*;
    let cases = [
        // Interrupted at window 2, then the recovery replay is interrupted at window 6.
        twice(
            &[(ReadWindow(2), DropResponse)],
            &[(ReadWindow(6), DropResponse)],
            false,
        ),
        // Interrupted at window 2, the recovery session grant is lost.
        twice(
            &[(ReadWindow(2), DropResponse)],
            &[(OpenSession, DropResponse)],
            true,
        ),
        // Server crashes before applying; the recovery session cannot be opened at first.
        twice(
            &[(Commit, CrashBeforeApply)],
            &[(OpenSession, FailBefore)],
            true,
        ),
        // Server crashes before applying; the recovered commit's response is lost too.
        twice(
            &[(Commit, CrashBeforeApply)],
            &[(Commit, DropResponse)],
            true,
        ),
        // The recovered commit's acknowledgement is lost.
        twice(
            &[(ReadWindow(1), FailBefore)],
            &[(Ack, DropResponse)],
            false,
        ),
    ];
    for cs in &cases {
        run_search_case(cs);
    }
}

#[test]
fn crash_during_bulk_load_recovers_to_exactly_one_genesis() {
    use FaultAction::*;
    use FaultPoint::*;
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 52);
    let rt = rt();
    let reference = {
        let s = server(&p);
        let dir = tempfile::tempdir().unwrap();
        let mut c = open_with_chunk(&p, dir.path(), &s, 16);
        c.set_next_op_seed(OP_SEED);
        rt.block_on(c.bulk_load(records(&data), Some([7; 32])))
            .unwrap();
        (commits(&s).0, s.head().root_set)
    };
    for (faults, expire) in [
        (vec![(Commit, FailBefore)], false),
        (vec![(Commit, CrashBeforeApply)], false),
        (vec![(Commit, DropResponse)], false),
        (vec![(Commit, DropResponse)], true),
        (vec![(Commit, CrashBeforeApply)], true),
        (vec![(Stage, FailBefore)], false),
        (vec![(Stage, DropResponse)], true),
        (vec![(Ack, DropResponse)], false),
    ] {
        let s = server(&p);
        let dir = tempfile::tempdir().unwrap();
        println!("bulk-load case {faults:?} expire={expire}");
        for (pt, a) in &faults {
            s.inject(*pt, *a);
        }
        let mut c = open_with_chunk(&p, dir.path(), &s, 16);
        c.set_next_op_seed(OP_SEED);
        assert!(
            rt.block_on(c.bulk_load(records(&data), Some([7; 32])))
                .is_err()
        );
        // Promotion happens only after a verified receipt (the ack comes after it).
        if !faults.iter().any(|(pt, _)| *pt == Ack) {
            assert!(
                c.state().is_none(),
                "{faults:?}: promoted before the receipt"
            );
        }
        drop(c);
        if expire {
            s.advance_clock(TTL_EXPIRED);
        }
        let (outcome, c) = recover_with_restarts(&p, dir.path(), &s, 16);
        assert!(
            matches!(outcome, RecoveryOutcome::Completed { .. }),
            "{faults:?}"
        );
        assert_eq!(s.committed_operations(), 1);
        let (digests, applied) = commits(&s);
        assert_eq!(applied, 1);
        assert!(digests.iter().all(|d| *d == reference.0[0]), "{faults:?}");
        assert_eq!(s.head().root_set, reference.1);
        audit(&p, &c, &s);
    }
}

#[test]
fn abort_is_allowed_only_before_the_first_read() {
    use FaultAction::*;
    use FaultPoint::*;
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 53);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let rev = s.head().access_revision;

    // 1. The grant was issued but lost: no read was sent, abort is allowed.
    s.inject(OpenSession, DropResponse);
    assert!(rt.block_on(c.search(&data[0], 3)).is_err());
    assert!(c.needs_recovery());
    rt.block_on(c.abort_pending()).unwrap();
    assert!(!c.needs_recovery());
    assert!(!s.has_active_session());
    assert_eq!(s.head().access_revision, rev);

    // 2. The open itself failed: recover() abandons the operation.
    s.inject(OpenSession, FailBefore);
    assert!(rt.block_on(c.search(&data[0], 3)).is_err());
    drop(c);
    let mut c = client(&p, dir.path(), &s);
    assert!(matches!(
        rt.block_on(c.recover()).unwrap(),
        RecoveryOutcome::Aborted { .. }
    ));
    assert_eq!(s.head().access_revision, rev);

    // 3. After a read the operation must be completed, never abandoned.
    s.inject(ReadWindow(0), DropResponse);
    assert!(rt.block_on(c.search(&data[0], 3)).is_err());
    let e = rt.block_on(c.abort_pending()).unwrap_err();
    assert_eq!(e.code, ErrorCode::RecoveryRequired);
    assert!(c.needs_recovery());
    // Restarting does not help either.
    drop(c);
    let mut c = client(&p, dir.path(), &s);
    assert_eq!(
        rt.block_on(c.abort_pending()).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    assert!(matches!(
        rt.block_on(c.recover()).unwrap(),
        RecoveryOutcome::Completed { .. }
    ));
    assert_eq!(s.head().access_revision, rev + 1);

    // 4. After a prepared commit as well.
    s.inject(Commit, FailBefore);
    assert!(rt.block_on(c.search(&data[0], 3)).is_err());
    assert_eq!(
        rt.block_on(c.abort_pending()).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    rt.block_on(c.recover()).unwrap();
    assert_eq!(rt.block_on(c.recover()).unwrap(), RecoveryOutcome::Clean);
    assert_eq!(rt.block_on(c.abort_pending()), Ok(()));
    audit(&p, &c, &s);
}

#[test]
fn unresolved_reads_block_other_writers_and_stale_checkpoints_are_refused() {
    use FaultAction::*;
    use FaultPoint::*;
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 54);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut a) = loaded(&p, &data, dir.path());
    let rt = rt();
    // A second device with a copy of the same promoted checkpoint.
    let dir_b = tempfile::tempdir().unwrap();
    copy_dir(dir.path(), dir_b.path());
    let mut b = client(&p, dir_b.path(), &s);
    s.inject(ReadWindow(3), DropResponse);
    assert!(rt.block_on(a.search(&data[0], 3)).is_err());
    s.advance_clock(TTL_EXPIRED);
    // The expired operation sent reads: nobody else may start until it is recovered.
    let e = rt.block_on(b.search(&data[1], 3)).unwrap_err();
    assert_eq!(e.code, ErrorCode::RecoveryRequired);
    // B sent no read, so its intent can be dropped right away: while the collection requires
    // recovery no session of B can be open (the server refuses B's re-open for the abort with
    // RECOVERY_REQUIRED, which the client reads as "nothing open").
    assert!(b.needs_recovery());
    rt.block_on(b.abort_pending()).unwrap();
    assert!(!b.needs_recovery());
    assert_eq!(b.stats().windows_read, 0);
    assert!(matches!(
        rt.block_on(a.recover()).unwrap(),
        RecoveryOutcome::Completed { .. }
    ));
    rt.block_on(b.abort_pending()).unwrap();
    assert!(!b.needs_recovery());
    // B's checkpoint is now one revision behind: its session baseline does not match.
    let rev = s.head().access_revision;
    let e = rt.block_on(b.search(&data[1], 3)).unwrap_err();
    assert_eq!(e.code, ErrorCode::StaleRevision);
    assert_eq!(b.stats().windows_read, 0);
    // Nothing was read under the stale baseline, so the attempt can be abandoned.
    rt.block_on(b.abort_pending()).unwrap();
    assert!(!s.has_active_session());
    assert_eq!(s.head().access_revision, rev);
    audit(&p, &a, &s);
}

/// Stage chunks and inline commits are bounded by ciphertext bytes, not only by bucket count:
/// with a service-like request body limit, a client whose bucket-count chunk would exceed it
/// still loads and searches once `stage_chunk_bytes` fits the limit.
#[test]
fn stage_chunks_respect_the_request_byte_limit() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 53);
    let rt = rt();
    let limit = 48 * 1024;

    // Bucket-count chunking only: the first stage exceeds the body limit.
    let s = server(&p);
    s.set_max_request_bytes(Some(limit));
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&p, dir.path());
    cfg.stage_chunk_buckets = 100_000;
    let mut c = PrivateIndexClient::open(cfg, secrets(), s.clone()).unwrap();
    let e = rt
        .block_on(c.bulk_load(records(&data), Some([7; 32])))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::LimitExceeded);

    // Byte-bounded chunks fit.
    let s = server(&p);
    s.set_max_request_bytes(Some(limit));
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&p, dir.path());
    cfg.stage_chunk_buckets = 100_000;
    cfg.stage_chunk_bytes = limit * 6 / 10;
    let mut c = PrivateIndexClient::open(cfg, secrets(), s.clone()).unwrap();
    rt.block_on(c.bulk_load(records(&data), Some([7; 32])))
        .unwrap();
    let stages: Vec<usize> = s
        .transcript()
        .into_iter()
        .filter_map(|e| match e {
            TranscriptEvent::Stage {
                ciphertext_lens, ..
            } => Some(ciphertext_lens.iter().sum()),
            _ => None,
        })
        .collect();
    assert!(stages.len() > 1, "{stages:?}");
    assert!(stages.iter().all(|b| *b <= limit * 6 / 10), "{stages:?}");
    let hits = rt.block_on(c.search(&data[0], 3)).unwrap();
    assert!(!hits.is_empty());
}

/// The per-key usage budget of the bucket keys is checked against the worst-case writeback
/// before the search opens a session: an exhausted budget refuses the search with
/// `BUDGET_EXCEEDED` without any read reaching the server and without a journal, so the
/// collection never becomes `recovery_required` because of it.
#[test]
fn exhausted_seal_budget_is_refused_before_any_read() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 71);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let before = c.searches_remaining().unwrap();
    assert!(before > 1_000_000);
    rt.block_on(c.search(&data[0], 3)).unwrap();
    assert!(c.searches_remaining().unwrap() < before);
    // Leave fewer seals than one worst-case hnsw writeback (2^(h+1) - 1 = 63 buckets here,
    // and the read paths of a search cover far fewer, so the old check after the reads
    // would have let some searches through and failed others after their reads).
    c.consume_nonce_budget_for_tests(10).unwrap();
    assert_eq!(c.searches_remaining(), Some(0));
    s.clear_transcript();
    let e = rt.block_on(c.search(&data[1], 3)).unwrap_err();
    assert_eq!(e.code, ErrorCode::BudgetExceeded);
    assert!(
        s.transcript().is_empty(),
        "the refused search reached the server"
    );
    assert!(!c.needs_recovery());
    assert!(!s.has_active_session());
}

/// One client per state directory: a second client (same process here; another process is
/// refused by the OS lock) is refused with `UNAVAILABLE` instead of overwriting the first
/// client's journal, the OS lock is held while the client lives, and temp files of an
/// interrupted atomic write are cleaned up by the next owner.
#[test]
fn state_dir_is_owned_by_one_client() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 72);
    let dir = tempfile::tempdir().unwrap();
    let (s, c) = loaded(&p, &data, dir.path());
    let e = PrivateIndexClient::open(config(&p, dir.path()), secrets(), s.clone()).unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    // What another process would see: the advisory lock is taken.
    let f = std::fs::File::open(dir.path().join("state.lock")).unwrap();
    assert!(matches!(
        f.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(f);
    drop(c);
    std::fs::write(dir.path().join("journal.qj.123.abcd.tmp"), b"partial").unwrap();
    let mut c = client(&p, dir.path(), &s);
    assert!(!dir.path().join("journal.qj.123.abcd.tmp").exists());
    rt().block_on(c.search(&data[0], 3)).unwrap();
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
}

/// Local I/O failures name the file role and the error kind (never the OS text or a path).
#[test]
fn local_io_errors_keep_their_kind() {
    let p = Params::small();
    let dir = tempfile::tempdir().unwrap();
    let not_a_dir = dir.path().join("file");
    std::fs::write(&not_a_dir, b"x").unwrap();
    let s = server(&p);
    let e = PrivateIndexClient::open(config(&p, &not_a_dir), secrets(), s).unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal);
    assert!(
        e.message.contains("state directory create") && e.message.contains("already exists"),
        "{}",
        e.message
    );
    assert!(!e.message.contains(dir.path().to_str().unwrap()));
}

/// A search (and a recovery replay) whose reads together take far longer than the session
/// lease still completes: every read window restarts the lease (renewal by progress). Here
/// each window takes 25 s of a 60 s lease, so the 14 windows take 350 s.
#[test]
fn slow_reads_renew_the_lease() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 73);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    s.set_read_clock_step(25_000);
    let hits = rt.block_on(c.search(&data[2], 3)).unwrap();
    assert_eq!(hits.len(), 3);
    // Recovery replays every window under a new session: same rule.
    s.inject(FaultPoint::Commit, FaultAction::FailBefore);
    c.set_next_op_seed(OP_SEED);
    assert!(rt.block_on(c.search(&data[3], 3)).is_err());
    s.advance_clock(TTL_EXPIRED);
    drop(c);
    let (outcome, _c) = recover_with_restarts(&p, dir.path(), &s, 256);
    assert!(matches!(outcome, RecoveryOutcome::Completed { .. }));
    assert!(!s.has_active_session());
}

/// Once the receipt is journaled the writeback is applied, so the journal drops the commit's
/// ciphertexts: the journal writes after the receipt (checkpoint promotion, then the ACK) stay
/// small instead of rewriting the whole writeback, and recovery still finishes from it.
#[test]
fn journal_drops_the_writeback_after_the_receipt() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 74);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    s.clear_transcript();
    s.inject(FaultPoint::Ack, FaultAction::FailBefore);
    assert!(rt.block_on(c.search(&data[4], 3)).is_err());
    let writeback: usize = s
        .transcript()
        .into_iter()
        .filter_map(|e| match e {
            TranscriptEvent::Commit {
                writeback,
                ciphertext_lens,
                ..
            } => Some(
                writeback.iter().map(|(_, n)| n).sum::<usize>()
                    * ciphertext_lens.iter().min().copied().unwrap_or(0),
            ),
            _ => None,
        })
        .sum();
    let journal = std::fs::metadata(dir.path().join(sec_private_index::client::JOURNAL_FILE))
        .unwrap()
        .len() as usize;
    assert!(writeback > 20_000, "{writeback}");
    // With the ciphertexts kept, their base64 alone was 4/3 of the writeback (plus the
    // sealed checkpoint, which the journal still needs to promote).
    assert!(
        journal < writeback,
        "journal {journal} bytes for a {writeback}-byte writeback"
    );
    drop(c);
    let (outcome, c) = recover_with_restarts(&p, dir.path(), &s, 256);
    assert!(matches!(outcome, RecoveryOutcome::Completed { .. }));
    audit(&p, &c, &s);
}
