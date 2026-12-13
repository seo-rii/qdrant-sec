//! Integrity: every response tampering is rejected before any bucket is decrypted, the
//! promoted client state is unchanged, and the operation is recoverable once the server
//! behaves again.

mod common;

use common::*;
use sec_private_index::client::RecoveryOutcome;
use sec_private_index::testing::{FaultAction, FaultPoint, Tamper};
use sec_protocol::ErrorCode;

const WINDOW_TAMPERS: [Tamper; 14] = [
    Tamper::BucketByte,
    Tamper::FrontierHash,
    Tamper::SwapBuckets,
    Tamper::DuplicateBucket,
    Tamper::DropBucket,
    Tamper::StaleRoot,
    Tamper::WrongCollection,
    Tamper::WrongIncarnation,
    Tamper::WrongSession,
    Tamper::WrongSeq,
    Tamper::WrongIndex,
    Tamper::WrongBaseline,
    Tamper::WrongWindowDigest,
    // Covered twice on purpose: once at the first HNSW window, once in the result phase.
    Tamper::BucketByte,
];

#[test]
fn every_window_tamper_is_rejected_before_decryption() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 11);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    // One clean search so that a previous revision exists (needed by StaleRoot).
    rt.block_on(c.search(&data[1], 3)).unwrap();
    let result_seq = p.budget.upper_rounds + p.budget.base_rounds;
    for (i, t) in WINDOW_TAMPERS.iter().enumerate() {
        let seq = if i + 1 == WINDOW_TAMPERS.len() {
            result_seq
        } else {
            0
        };
        let before_state = c.state().unwrap().clone();
        let before_commitment = c.checkpoint_commitment();
        let head = s.head();
        let committed = s.committed_operations();
        s.set_tamper(Some(*t), Some(seq));
        // Reference run on a copy: same op seed, the server fails before window `seq`.
        // Everything decrypted there was decrypted before the tampered window.
        let opened_before_window = {
            let s2 = std::sync::Arc::new(s.fork());
            let dir2 = tempfile::tempdir().unwrap();
            copy_dir(dir.path(), dir2.path());
            let mut c2 = client(&p, dir2.path(), &s2);
            c2.set_next_op_seed([i as u8; 32]);
            s2.set_tamper(None, None);
            s2.inject(FaultPoint::ReadWindow(seq), FaultAction::FailBefore);
            let e = rt.block_on(c2.search(&data[i % p.n], 3)).unwrap_err();
            assert_eq!(e.code, ErrorCode::Unavailable);
            c2.stats().buckets_opened
        };
        let opened_before = c.stats().buckets_opened;
        let windows_before = c.stats().windows_read;
        c.set_next_op_seed([i as u8; 32]);
        let e = rt.block_on(c.search(&data[i % p.n], 3)).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation, "tamper {t:?}");
        // The tampered window was never counted as verified and decrypted nothing.
        assert_eq!(
            c.stats().windows_read - windows_before,
            u64::from(seq),
            "{t:?}"
        );
        assert_eq!(
            c.stats().buckets_opened - opened_before,
            opened_before_window,
            "{t:?} decrypted data"
        );
        if seq == 0 {
            assert_eq!(opened_before_window, 0);
        } else {
            assert!(opened_before_window > 0);
        }
        // Promoted state untouched; the server did not advance.
        assert!(
            c.state().unwrap() == &before_state,
            "{t:?} changed the state"
        );
        assert_eq!(c.checkpoint_commitment(), before_commitment);
        assert_eq!(s.head(), head);
        assert_eq!(s.committed_operations(), committed);
        // A read was sent, so the operation cannot be dropped silently.
        assert!(c.needs_recovery());
        assert_eq!(
            rt.block_on(c.search(&data[0], 3)).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(
            rt.block_on(c.abort_pending()).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        // While the server keeps tampering, recovery fails closed too.
        assert!(rt.block_on(c.recover()).is_err());
        assert!(c.state().unwrap() == &before_state);
        s.set_tamper(None, None);
        match rt.block_on(c.recover()).unwrap() {
            RecoveryOutcome::Completed { hits, .. } => assert_eq!(hits.len(), 3),
            other => panic!("unexpected recovery outcome {other:?}"),
        }
        assert_eq!(s.committed_operations(), committed + 1);
        audit(&p, &c, &s);
    }
}

#[test]
fn bad_grant_signature_is_rejected_and_aborts_cleanly() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 12);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let before = c.checkpoint_commitment();
    s.set_tamper(Some(Tamper::GrantSignature), None);
    let e = rt.block_on(c.search(&data[2], 3)).unwrap_err();
    assert_eq!(e.code, ErrorCode::SignatureInvalid);
    assert_eq!(c.stats().windows_read, 0);
    assert_eq!(c.checkpoint_commitment(), before);
    // No read happened: the operation may be abandoned.
    assert!(c.needs_recovery());
    s.set_tamper(None, None);
    assert!(matches!(
        rt.block_on(c.recover()).unwrap(),
        RecoveryOutcome::Aborted { .. }
    ));
    assert!(!c.needs_recovery());
    assert_eq!(s.head().access_revision, 1);
    rt.block_on(c.search(&data[2], 3)).unwrap();
    audit(&p, &c, &s);
}

#[test]
fn bad_receipts_are_rejected_and_never_promoted() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 13);
    for (t, expected) in [
        (Tamper::ReceiptSignature, ErrorCode::SignatureInvalid),
        (Tamper::ReceiptRoot, ErrorCode::IntegrityViolation),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (s, mut c) = loaded(&p, &data, dir.path());
        let rt = rt();
        let before_state = c.state().unwrap().clone();
        let before = c.checkpoint_commitment();
        s.set_tamper(Some(t), None);
        let e = rt.block_on(c.search(&data[3], 3)).unwrap_err();
        assert_eq!(e.code, expected, "{t:?}");
        // The server applied the commit, but the client did not promote anything.
        assert_eq!(s.head().access_revision, 2);
        assert!(c.state().unwrap() == &before_state);
        assert_eq!(c.checkpoint_commitment(), before);
        assert!(c.needs_recovery());
        s.set_tamper(None, None);
        assert!(matches!(
            rt.block_on(c.recover()).unwrap(),
            RecoveryOutcome::Completed { .. }
        ));
        assert_eq!(s.committed_operations(), 2);
        audit(&p, &c, &s);
    }
}

#[test]
fn tampered_genesis_receipt_is_not_promoted() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 14);
    let dir = tempfile::tempdir().unwrap();
    let s = server(&p);
    let mut c = client(&p, dir.path(), &s);
    let rt = rt();
    s.set_tamper(Some(Tamper::ReceiptRoot), None);
    let e = rt
        .block_on(c.bulk_load(records(&data), Some([7; 32])))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::IntegrityViolation);
    assert!(c.state().is_none());
    assert!(c.checkpoint_commitment().is_none());
    s.set_tamper(None, None);
    assert!(matches!(
        rt.block_on(c.recover()).unwrap(),
        RecoveryOutcome::Completed { .. }
    ));
    audit(&p, &c, &s);
}
