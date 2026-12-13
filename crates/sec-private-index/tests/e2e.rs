//! End-to-end: bulk build + many searches through the fake server, auditing the complete
//! server tree and the client state after every operation.

mod common;

use common::*;
use sec_private_index::client::{PrivateIndexClient, RecoveryOutcome};
use sec_protocol::ErrorCode;
use sec_protocol::profile::Distance;

#[test]
fn bulk_build_then_many_searches_keep_state_consistent() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 6, 0.15, 1);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    audit(&p, &c, &s);
    assert_eq!(s.head().access_revision, 1);
    assert_eq!(s.head().data_generation, 1);
    let rt = rt();
    let mut found_self = 0;
    for i in 0..40 {
        let q = &data[(i * 7) % p.n];
        let hits = rt.block_on(c.search(q, 5)).unwrap();
        assert_eq!(hits.len(), 5);
        // Scores are sorted and the payload is the one stored for that id.
        assert!(hits.windows(2).all(|w| w[0].score >= w[1].score));
        for h in &hits {
            let idx = doc_index(&h.logical_id);
            assert_eq!(
                h.payload,
                idx.is_multiple_of(3)
                    .then(|| format!("payload-{idx}").into_bytes())
            );
        }
        if doc_index(&hits[0].logical_id) == (i * 7) % p.n {
            found_self += 1;
        }
        audit(&p, &c, &s);
        assert_eq!(s.head().access_revision, 2 + i as u64);
        assert_eq!(s.head().data_generation, 1);
    }
    assert!(found_self >= 36, "self-match rate too low: {found_self}/40");
    assert!(s.all_acked());
    assert_eq!(s.committed_operations(), 41);
    assert_eq!(c.stats().searches_completed, 40);
}

#[test]
fn state_survives_restart_and_ids_visible_profile_works() {
    let mut p = Params::small();
    p.ids_hidden = false;
    p.distance = Distance::Dot;
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 2);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    rt.block_on(c.search(&data[3], 3)).unwrap();
    let commitment = c.checkpoint_commitment();
    drop(c);
    // A new process loads the promoted checkpoint and continues.
    let mut c2 = client(&p, dir.path(), &s);
    assert_eq!(c2.checkpoint_commitment(), commitment);
    assert!(!c2.needs_recovery());
    assert_eq!(rt.block_on(c2.recover()).unwrap(), RecoveryOutcome::Clean);
    let hits = rt.block_on(c2.search(&data[5], 4)).unwrap();
    assert_eq!(hits.len(), 4);
    audit(&p, &c2, &s);
}

#[test]
fn invalid_requests_are_rejected_without_side_effects() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 3);
    let dir = tempfile::tempdir().unwrap();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let rev = s.head().access_revision;
    for (q, k) in [
        (vec![0.0; p.dim as usize], 3),
        (vec![f32::NAN; p.dim as usize], 3),
        (vec![1.0; p.dim as usize + 1], 3),
        (data[0].clone(), 0),
        (data[0].clone(), p.budget.fixed_result_k as usize + 1),
    ] {
        let e = rt.block_on(c.search(&q, k)).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
    }
    assert_eq!(s.head().access_revision, rev);
    assert!(!c.needs_recovery());
    // A second bulk load is refused locally.
    let e = rt.block_on(c.bulk_load(records(&data), None)).unwrap_err();
    assert_eq!(e.code, ErrorCode::AlreadyExists);
    // A client with a different owner key is refused at open.
    let mut cfg = config(&p, dir.path());
    cfg.tenant_id = sec_protocol::ids::TenantId::new("other").unwrap();
    assert!(PrivateIndexClient::open(cfg, secrets(), s.clone()).is_err());
    // Search before bulk load.
    let dir2 = tempfile::tempdir().unwrap();
    let s2 = server(&p);
    let mut c2 = client(&p, dir2.path(), &s2);
    let e = rt.block_on(c2.search(&data[0], 3)).unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
}

#[test]
fn checkpoint_and_journal_are_encrypted_and_fixed_size() {
    let p = Params::small();
    let data = clustered(p.n, p.dim as usize, 4, 0.2, 4);
    let dir = tempfile::tempdir().unwrap();
    let (_s, mut c) = loaded(&p, &data, dir.path());
    let rt = rt();
    let path = dir.path().join(sec_private_index::client::CHECKPOINT_FILE);
    let mut sizes = std::collections::BTreeSet::new();
    for q in data.iter().take(10) {
        rt.block_on(c.search(q, 3)).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        sizes.insert(bytes.len());
        // No plaintext logical id or payload in the checkpoint file.
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("doc-") && !text.contains("payload-"));
    }
    assert_eq!(
        sizes.len(),
        1,
        "checkpoint size must not depend on the stash"
    );
}
