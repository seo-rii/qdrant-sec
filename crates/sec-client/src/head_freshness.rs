//! Client-held freshness anchor for whole collections (spec §7, §15): the highest signed state
//! a client has seen, kept outside the service and its database.
//!
//! The signature of a state head proves who signed it, not that it is the latest: a database
//! restored from an old backup, or a store that serves an old snapshot, still holds correctly
//! signed heads. Private collections have their checkpoint and client_ckks_storage records
//! their owner versions ([`crate::RecordFreshness`]); for managed_payload and trusted_ckks this
//! anchor is the only client-side check. It keeps one mark per collection (incarnation, access
//! revision, data generation, manifest) in a `0600` JSON file and is consulted by
//! [`crate::SecClient`] when set with [`crate::SecClientBuilder::head_freshness`]:
//!
//! - every verified collection view must be at or above the mark there was when it was
//!   requested, and at the mark it must be the same head (two histories that reached the same
//!   revision differ in their heads);
//! - a manifest may only change to a higher managed key epoch, an incarnation never;
//! - every verified receipt raises the mark. A write whose receipt does not (a retry, or a
//!   store that lost commits) is followed by a check of the current head;
//! - reads of the latest revision (`records:get`, authoritative searches) must come from the
//!   generation the mark had when they were sent, or a later one; exports are preceded by a
//!   check of the current head;
//! - a collection this client deleted may not come back.
//!
//! All failures are `INTEGRITY_VIOLATION`. What it cannot see: commits this file never
//! recorded (other clients' writes until a view or a receipt shows them), one replaced record
//! under an intact head (the head commits to the revision counters, not to the records of
//! these profiles), and a projection that lags behind (its answers say `projection`). After a
//! database restore that the operator announced, accept the restored state with
//! [`HeadFreshness::forget`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sec_protocol::Digest32;
use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::ids::{CollectionId, IncarnationId, KeyEpoch};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::Profile;
use sec_protocol::request::Receipt;
use sec_protocol::wire::CollectionView;
use serde::{Deserialize, Serialize};

use crate::anchor_file::{Anchor, AnchorFile};
use crate::error::{Result, integrity};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Mark {
    incarnation_id: IncarnationId,
    access_revision: u64,
    data_generation: u64,
    /// Digest of the head at `access_revision`; unknown after a receipt until the next view.
    head_digest: Option<Digest32>,
    /// The latest manifest seen; unknown when only receipts were seen.
    manifest: Option<ManifestMark>,
    deleted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManifestMark {
    digest: Digest32,
    /// Digest of the manifest with key epoch 0: what a rotation may not change.
    fixed_digest: Digest32,
    key_epoch: KeyEpoch,
}

impl ManifestMark {
    fn of(m: &SecurityManifest) -> ManifestMark {
        ManifestMark {
            digest: m.manifest_digest(),
            fixed_digest: without_epoch(m),
            key_epoch: m.key_epoch,
        }
    }
}

fn without_epoch(m: &SecurityManifest) -> Digest32 {
    let mut m = m.clone();
    m.key_epoch = KeyEpoch(0);
    m.manifest_digest()
}

/// Whether `new` may replace `old` as the manifest of one collection: the same manifest, or a
/// managed key rotation (a higher key epoch and nothing else).
pub(crate) fn follows(old: &SecurityManifest, new: &SecurityManifest) -> bool {
    old == new
        || (new.profile == Profile::ManagedPayload
            && new.key_epoch > old.key_epoch
            && without_epoch(old) == without_epoch(new))
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct HeadFile {
    format: String,
    collections: BTreeMap<CollectionId, Mark>,
}

impl Anchor for HeadFile {
    const FORMAT: &'static str = "qdrant-sec-client-head-freshness/v1";
    const MISSING: &'static str =
        "the head freshness file is missing although it was used; restore it from backup";
    const MALFORMED: &'static str = "malformed head freshness file";
    const UNSUPPORTED: &'static str = "unsupported head freshness file format";

    fn empty() -> Self {
        HeadFile {
            format: Self::FORMAT.to_owned(),
            collections: BTreeMap::new(),
        }
    }

    fn format(&self) -> &str {
        &self.format
    }
}

/// Persistent high-water marks of collection heads.
#[derive(Debug)]
pub struct HeadFreshness {
    file: AnchorFile<HeadFile>,
}

/// The mark a collection had before a request was sent ([`HeadFreshness::floor`]).
#[derive(Debug, Clone, Default)]
pub struct HeadFloor(Option<Mark>);

impl HeadFloor {
    /// Check a read of the latest revision that answered from `generation`.
    pub fn check_generation(&self, generation: u64) -> Result<()> {
        match &self.0 {
            Some(m) if m.deleted => Err(integrity(DELETED)),
            Some(m) if generation < m.data_generation => Err(integrity(BACKWARDS)),
            _ => Ok(()),
        }
    }
}

const BACKWARDS: &str = "the collection's state is older than this client has seen (rollback)";
const DELETED: &str = "a collection this client deleted came back (rollback)";
const INCARNATION: &str = "the collection's incarnation changed";
const FORKED: &str = "the collection has another head at a revision this client has seen (fork)";
const MANIFEST: &str = "the collection's manifest changed other than by a key rotation";

impl HeadFreshness {
    /// Anchor at `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        HeadFreshness {
            file: AnchorFile::at(path.into()),
        }
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// The mark of `id` now: take it before a request, so that commits made while the request
    /// is on its way do not make its answer look old.
    pub fn floor(&self, id: &CollectionId) -> Result<HeadFloor> {
        Ok(HeadFloor(self.file.read()?.collections.remove(id)))
    }

    /// Check a verified view against the floor taken before it was requested, and raise the
    /// mark.
    pub fn check_view(&self, floor: &HeadFloor, v: &CollectionView) -> Result<()> {
        let head = &v.head.head;
        let manifest = ManifestMark::of(&v.manifest.manifest);
        if let Some(m) = &floor.0 {
            if m.deleted {
                return Err(integrity(DELETED));
            }
            if m.incarnation_id != head.incarnation_id {
                return Err(integrity(INCARNATION));
            }
            if head.access_revision < m.access_revision || head.data_generation < m.data_generation
            {
                return Err(integrity(BACKWARDS));
            }
            if let Some(old) = &m.manifest {
                let rotated = v.manifest.manifest.profile == Profile::ManagedPayload
                    && manifest.key_epoch > old.key_epoch
                    && manifest.fixed_digest == old.fixed_digest;
                if manifest.digest != old.digest && !rotated {
                    return Err(integrity(MANIFEST));
                }
            }
        }
        let digest = head.canonical_digest();
        self.file.update(|f| {
            if let Some(m) = f.collections.get_mut(&head.collection_id) {
                // Deleted, or raised further, while the view was on its way.
                if m.deleted || head.access_revision < m.access_revision {
                    return Ok(false);
                }
                if head.access_revision == m.access_revision {
                    if head.data_generation != m.data_generation
                        || m.head_digest.is_some_and(|d| d != digest)
                    {
                        return Err(integrity(FORKED));
                    }
                    if m.head_digest.is_some() && m.manifest.is_some() {
                        return Ok(false);
                    }
                }
            }
            f.collections.insert(
                head.collection_id,
                Mark {
                    incarnation_id: head.incarnation_id,
                    access_revision: head.access_revision,
                    data_generation: head.data_generation,
                    head_digest: Some(digest),
                    manifest: Some(manifest),
                    deleted: false,
                },
            );
            Ok(true)
        })
    }

    /// Raise the mark to a verified receipt. `false`: the receipt is not above the mark, so it
    /// is an earlier one (a retry) or the store lost commits; only the current head tells.
    pub fn observe_receipt(&self, r: &Receipt) -> Result<bool> {
        let mut raised = false;
        self.file.update(|f| {
            if let Some(m) = f.collections.get_mut(&r.collection_id) {
                if m.deleted {
                    // Committed before the deletion, answered after it: nothing to raise.
                    raised = true;
                    return Ok(false);
                }
                if m.incarnation_id != r.incarnation_id {
                    return Err(integrity(INCARNATION));
                }
                if r.access_revision <= m.access_revision {
                    return Ok(false);
                }
                if r.data_generation < m.data_generation {
                    return Err(integrity(BACKWARDS));
                }
                m.access_revision = r.access_revision;
                m.data_generation = r.data_generation;
                m.head_digest = None;
            } else {
                f.collections.insert(
                    r.collection_id,
                    Mark {
                        incarnation_id: r.incarnation_id,
                        access_revision: r.access_revision,
                        data_generation: r.data_generation,
                        head_digest: None,
                        manifest: None,
                        deleted: false,
                    },
                );
            }
            raised = true;
            Ok(true)
        })?;
        Ok(raised)
    }

    /// The service confirmed this client's deletion of the collection. Collection ids are never
    /// reused, so this holds for a collection the anchor had not seen before as well.
    pub fn observe_deleted(&self, id: &CollectionId) -> Result<()> {
        self.file.update(|f| {
            // Nothing else of a deleted mark is looked at.
            let m = f.collections.entry(*id).or_insert(Mark {
                incarnation_id: IncarnationId(uuid::Uuid::nil()),
                access_revision: 0,
                data_generation: 0,
                head_digest: None,
                manifest: None,
                deleted: false,
            });
            Ok(!std::mem::replace(&mut m.deleted, true))
        })
    }

    /// Drop the mark of a collection, so its next view is accepted as it is. Only after the
    /// operator announced a restore from backup (or to stop tracking a collection).
    pub fn forget(&self, id: &CollectionId) -> Result<()> {
        self.file.update(|f| Ok(f.collections.remove(id).is_some()))
    }
}

#[cfg(test)]
mod tests {
    use sec_protocol::ErrorCode;
    use sec_protocol::head::{SignedStateHead, StateHead};
    use sec_protocol::ids::*;
    use sec_protocol::manifest::*;
    use sec_protocol::profile::*;
    use sec_protocol::request::OperationStatus;
    use sec_protocol::wire::CollectionStatus;

    use super::*;

    fn signature() -> Signature {
        Signature {
            key_id: KeyId::new("a").unwrap(),
            alg: SignatureAlgorithm::Ed25519,
            bytes: vec![0; 64],
        }
    }

    fn manifest() -> SecurityManifest {
        SecurityManifest {
            schema_version: sec_protocol::SCHEMA_VERSION,
            tenant_id: TenantId::new("t").unwrap(),
            collection_id: CollectionId::new_random(),
            incarnation_id: IncarnationId::new_random(),
            display_name: DisplayName::new("c").unwrap(),
            profile: Profile::ManagedPayload,
            dimension: 4,
            distance: Distance::Cosine,
            context_digest: None,
            key_id: KeyId::new("k").unwrap(),
            key_epoch: KeyEpoch(1),
            owner_signing_keys: vec![],
            authority: AuthorityRef::Owner,
            limits: Limits::default(),
            result_privacy: ResultPrivacy::IdsVisible,
            payload_protection: PayloadProtection::ManagedAead,
            public_fields: vec![],
            ckks: None,
            private_index: None,
        }
    }

    /// A view at `(access revision, generation)` whose history is told apart by `last`.
    fn view(m: &SecurityManifest, access: u64, generation: u64, last: &[u8]) -> CollectionView {
        let mut head = StateHead::genesis(m.collection_id, m.incarnation_id, m.manifest_digest());
        head.access_revision = access;
        head.data_generation = generation;
        head.last_request_digest = Some(sec_protocol::sha256(last));
        CollectionView {
            manifest: SignedManifest {
                manifest: m.clone(),
                signature: signature(),
            },
            head: SignedStateHead {
                head,
                signature: signature(),
            },
            status: CollectionStatus::Active,
            manifest_digest: m.manifest_digest(),
            policy_digest: m.policy_digest(),
        }
    }

    fn receipt(m: &SecurityManifest, access: u64, generation: u64) -> Receipt {
        Receipt {
            tenant_id: m.tenant_id.clone(),
            collection_id: m.collection_id,
            incarnation_id: m.incarnation_id,
            request_id: RequestId::new("r").unwrap(),
            request_digest: sec_protocol::sha256(b"r"),
            operation: Operation::WriteRecords,
            status: OperationStatus::Committed,
            data_generation: generation,
            access_revision: access,
            root_set: vec![],
            checkpoint_commitment: None,
            committed_at_unix_ms: 1,
        }
    }

    fn refused(r: Result<()>, what: &str) {
        let e = r.expect_err(what);
        assert_eq!(e.code, ErrorCode::IntegrityViolation, "{what}");
        assert_eq!(e.message, what);
    }

    /// Take the floor and check the view against it.
    fn check(a: &HeadFreshness, v: &CollectionView) -> Result<()> {
        let floor = a.floor(&v.head.head.collection_id)?;
        a.check_view(&floor, v)
    }

    #[test]
    fn older_and_forked_states_are_refused_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("heads");
        let m = manifest();
        let id = m.collection_id;
        let a = HeadFreshness::at(&path);
        a.floor(&id).unwrap().check_generation(0).unwrap();
        check(&a, &view(&m, 5, 4, b"x")).unwrap();
        // The same head again, then a later one.
        check(&a, &view(&m, 5, 4, b"x")).unwrap();
        let before = a.floor(&id).unwrap();
        check(&a, &view(&m, 7, 6, b"y")).unwrap();
        let a = HeadFreshness::at(&path);
        let floor = a.floor(&id).unwrap();
        floor.check_generation(6).unwrap();
        refused(floor.check_generation(5), BACKWARDS);
        refused(check(&a, &view(&m, 6, 5, b"z")), BACKWARDS);
        refused(check(&a, &view(&m, 8, 5, b"z")), BACKWARDS);
        refused(check(&a, &view(&m, 7, 6, b"z")), FORKED);
        // An answer to a request sent before revision 7 was seen is not old, and does not
        // lower the mark.
        before.check_generation(4).unwrap();
        a.check_view(&before, &view(&m, 6, 5, b"w")).unwrap();
        refused(check(&a, &view(&m, 6, 5, b"w")), BACKWARDS);
        check(&a, &view(&m, 7, 6, b"y")).unwrap();
        // An acknowledged restore starts over.
        a.forget(&id).unwrap();
        check(&a, &view(&m, 6, 5, b"z")).unwrap();
        // A lost file fails closed.
        std::fs::remove_file(&path).unwrap();
        refused(check(&a, &view(&m, 9, 9, b"y")), HeadFile::MISSING);
    }

    #[test]
    fn receipts_raise_the_mark() {
        let dir = tempfile::tempdir().unwrap();
        let a = HeadFreshness::at(dir.path().join("heads"));
        let m = manifest();
        assert!(a.observe_receipt(&receipt(&m, 3, 3)).unwrap());
        // An exact retry is answered with the old receipt: not above the mark, no error.
        assert!(!a.observe_receipt(&receipt(&m, 3, 3)).unwrap());
        assert!(!a.observe_receipt(&receipt(&m, 2, 2)).unwrap());
        refused(check(&a, &view(&m, 2, 2, b"x")), BACKWARDS);
        // The head at the receipt's revision becomes the known one.
        check(&a, &view(&m, 3, 3, b"x")).unwrap();
        refused(check(&a, &view(&m, 3, 3, b"y")), FORKED);
        assert!(a.observe_receipt(&receipt(&m, 4, 4)).unwrap());
        refused(
            a.floor(&m.collection_id).unwrap().check_generation(3),
            BACKWARDS,
        );
        let mut other = receipt(&m, 5, 5);
        other.incarnation_id = IncarnationId::new_random();
        refused(a.observe_receipt(&other).map(|_| ()), INCARNATION);
    }

    #[test]
    fn a_manifest_only_rotates_its_key_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let a = HeadFreshness::at(dir.path().join("heads"));
        let m = manifest();
        check(&a, &view(&m, 1, 1, b"x")).unwrap();
        let mut wider = m.clone();
        wider.key_epoch = KeyEpoch(2);
        wider.limits.max_batch_records += 1;
        assert!(!follows(&m, &wider));
        refused(check(&a, &view(&wider, 2, 2, b"y")), MANIFEST);
        let mut rotated = m.clone();
        rotated.key_epoch = KeyEpoch(2);
        assert!(follows(&m, &rotated) && follows(&m, &m));
        check(&a, &view(&rotated, 2, 2, b"y")).unwrap();
        // Back to the old epoch at a later revision.
        assert!(!follows(&rotated, &m));
        refused(check(&a, &view(&m, 3, 3, b"z")), MANIFEST);
        // Only managed keys rotate.
        let mut trusted = m.clone();
        trusted.profile = Profile::TrustedCkks;
        let mut trusted_2 = trusted.clone();
        trusted_2.key_epoch = KeyEpoch(2);
        assert!(!follows(&trusted, &trusted_2));
        let mut recreated = rotated.clone();
        recreated.incarnation_id = IncarnationId::new_random();
        refused(check(&a, &view(&recreated, 9, 9, b"y")), INCARNATION);
    }

    #[test]
    fn a_deleted_collection_does_not_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let a = HeadFreshness::at(dir.path().join("heads"));
        let m = manifest();
        // Deleting a collection this anchor never saw is remembered too.
        let unseen = manifest();
        a.observe_deleted(&unseen.collection_id).unwrap();
        refused(check(&a, &view(&unseen, 1, 1, b"x")), DELETED);
        a.forget(&unseen.collection_id).unwrap();
        check(&a, &view(&unseen, 1, 1, b"x")).unwrap();
        check(&a, &view(&m, 1, 1, b"x")).unwrap();
        a.observe_deleted(&m.collection_id).unwrap();
        a.observe_deleted(&m.collection_id).unwrap();
        refused(check(&a, &view(&m, 5, 5, b"x")), DELETED);
        refused(
            a.floor(&m.collection_id).unwrap().check_generation(9),
            DELETED,
        );
        // A receipt that was on its way when the collection was deleted is no violation.
        assert!(a.observe_receipt(&receipt(&m, 2, 2)).unwrap());
    }
}
