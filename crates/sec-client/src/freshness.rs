//! Owner-kept freshness anchor for client_ckks_storage records (spec §7, §15: the latest
//! state is trusted from a client- or owner-held anchor, never from the server's own
//! signature).
//!
//! The service signs the state head of a client_ckks_storage collection, and a malicious
//! store can serve an older, validly owner-signed version of a record (rollback) or bring a
//! deleted record back. Every record carries an owner record version bound by the owner
//! signature ([`sec_protocol::wire::RecordWrite::owner_version`]); this store keeps, per
//! collection, the highest version the owner has written or read for each logical id and the
//! deletions it made. [`crate::SecClient`] consults it on every read of the latest revision
//! (`records:get` without `revision`, exports without `revision`) and updates it on writes and
//! deletes:
//!
//! - reads of an explicit past revision check only the manifest pin
//!   ([`RecordFreshness::check_manifest`]);
//! - a record older than the recorded version is `INTEGRITY_VIOLATION` (rollback/replay);
//! - a record the owner deleted coming back with a version at or below the deletion mark is
//!   `INTEGRITY_VIOLATION` (resurrection);
//! - the manifest digest of the collection is pinned on first use; another manifest for the
//!   same collection id is `INTEGRITY_VIOLATION`, whatever profile it claims
//!   ([`RecordFreshness::check_known_manifest`]).
//!
//! What it cannot see: a record that the store hides (reported missing) — availability is not
//! protected — and versions this anchor never observed (another owner device writes without
//! sharing the file). The file (`0600`, JSON) is written atomically under a lock file, like
//! the nonce budget.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sec_protocol::Digest32;
use sec_protocol::ErrorCode;
use sec_protocol::ids::{CollectionId, IncarnationId, LogicalId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::wire::RecordView;
use serde::{Deserialize, Serialize};

use crate::error::{Result, err, integrity, internal, io};
use crate::keys::{read_private_file, write_private_file};

const FORMAT: &str = "qdrant-sec-client-record-freshness/v1";
const MAX_FILE: u64 = 256 << 20;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Mark {
    /// Highest owner version written or read.
    version: u64,
    /// The owner deleted the record after `version`.
    deleted: bool,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct CollectionAnchor {
    incarnation_id: IncarnationId,
    manifest_digest: Digest32,
    records: BTreeMap<LogicalId, Mark>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct FreshnessFile {
    format: String,
    collections: BTreeMap<CollectionId, CollectionAnchor>,
}

/// Persistent per-record high-water marks of client_ckks_storage collections.
#[derive(Debug)]
pub struct RecordFreshness {
    path: PathBuf,
    lock_path: PathBuf,
    guard: Mutex<()>,
}

/// Current Unix time in microseconds (default owner record versions).
fn unix_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// An owner record version for a new write without an anchor: the current time in
/// microseconds (strictly increasing on one machine for writes further apart than 1 µs; the
/// service refuses a version that is not above the stored one).
pub fn owner_version_now() -> u64 {
    unix_micros()
}

impl RecordFreshness {
    /// Anchor next to an owner key file (`<key file>.record-freshness`).
    pub fn next_to(key_file: &Path) -> Self {
        let mut p = key_file.as_os_str().to_owned();
        p.push(".record-freshness");
        Self::at(PathBuf::from(p))
    }

    /// Anchor at an explicit path.
    pub fn at(path: PathBuf) -> Self {
        let mut l = path.as_os_str().to_owned();
        l.push(".lock");
        RecordFreshness {
            path,
            lock_path: PathBuf::from(l),
            guard: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load(&self) -> Result<FreshnessFile> {
        if fs_err::symlink_metadata(&self.path).is_err() {
            // A lock file without the anchor file means the anchor was lost: starting again
            // from nothing would silently accept a rollback.
            if fs_err::symlink_metadata(&self.lock_path).is_ok() {
                return Err(err(
                    ErrorCode::IntegrityViolation,
                    "the record freshness file is missing although it was used; restore it from backup",
                ));
            }
            return Ok(FreshnessFile {
                format: FORMAT.to_owned(),
                collections: BTreeMap::new(),
            });
        }
        let bytes = read_private_file(&self.path, MAX_FILE)?;
        let f: FreshnessFile = serde_json::from_slice(&bytes).map_err(|_| {
            err(
                ErrorCode::IntegrityViolation,
                "malformed record freshness file",
            )
        })?;
        if f.format != FORMAT {
            return Err(err(
                ErrorCode::IntegrityViolation,
                "unsupported record freshness file format",
            ));
        }
        Ok(f)
    }

    /// Run `f` on the loaded anchor under the process and file locks; persist when it returns
    /// `Ok(true)`.
    fn update(&self, f: impl FnOnce(&mut FreshnessFile) -> Result<bool>) -> Result<()> {
        let _g = self
            .guard
            .lock()
            .map_err(|_| internal("freshness lock poisoned"))?;
        if fs_err::symlink_metadata(&self.lock_path).is_err()
            && fs_err::symlink_metadata(&self.path).is_err()
        {
            let empty = FreshnessFile {
                format: FORMAT.to_owned(),
                collections: BTreeMap::new(),
            };
            let text =
                serde_json::to_vec(&empty).map_err(|_| internal("cannot encode freshness"))?;
            if let Err(e) = write_private_file(&self.path, &text, false)
                && e.code != ErrorCode::AlreadyExists
            {
                return Err(e);
            }
        }
        let mut opts = fs_err::OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use fs_err::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock = opts.open(&self.lock_path).map_err(io)?;
        lock.file().lock().map_err(io)?;
        let res = (|| {
            let mut file = self.load()?;
            if f(&mut file)? {
                let bytes = serde_json::to_vec(&file)
                    .map_err(|_| internal("cannot encode record freshness"))?;
                write_private_file(&self.path, &bytes, true)?;
            }
            Ok(())
        })();
        let _ = lock.file().unlock();
        res
    }

    fn anchor<'f>(
        file: &'f mut FreshnessFile,
        manifest: &SecurityManifest,
    ) -> Result<&'f mut CollectionAnchor> {
        let digest = manifest.manifest_digest();
        let a = file
            .collections
            .entry(manifest.collection_id)
            .or_insert_with(|| CollectionAnchor {
                incarnation_id: manifest.incarnation_id,
                manifest_digest: digest,
                records: BTreeMap::new(),
            });
        if a.incarnation_id != manifest.incarnation_id || a.manifest_digest != digest {
            return Err(integrity(
                "the collection's manifest differs from the one this anchor pinned",
            ));
        }
        Ok(a)
    }

    /// Check (and on first use pin) only the collection's manifest: reads of an explicit past
    /// revision are not checked for freshness, but their records are verified against this
    /// manifest's owner keys, so a swapped manifest is refused there too.
    pub fn check_manifest(&self, manifest: &SecurityManifest) -> Result<()> {
        self.update(|f| {
            let known = f.collections.contains_key(&manifest.collection_id);
            Self::anchor(f, manifest)?;
            Ok(!known)
        })
    }

    /// Check a collection served with another profile: if this anchor pinned a manifest for its
    /// collection id (only client_ckks_storage collections are pinned), the served manifest must
    /// be that one. Pins nothing new. Without this an operator holding the service authority
    /// key could serve a service-authority manifest of another profile for a known
    /// client_ckks_storage collection id and skip every owner and freshness check.
    pub fn check_known_manifest(&self, manifest: &SecurityManifest) -> Result<()> {
        let _g = self
            .guard
            .lock()
            .map_err(|_| internal("freshness lock poisoned"))?;
        let file = self.load()?;
        if let Some(a) = file.collections.get(&manifest.collection_id)
            && (a.incarnation_id != manifest.incarnation_id
                || a.manifest_digest != manifest.manifest_digest())
        {
            return Err(integrity(
                "the collection's manifest differs from the one this anchor pinned",
            ));
        }
        Ok(())
    }

    /// A version for a new write of `id`: above everything this anchor saw for it, and at
    /// least the current time in microseconds.
    pub fn next_version(&self, manifest: &SecurityManifest, id: &LogicalId) -> Result<u64> {
        let _g = self
            .guard
            .lock()
            .map_err(|_| internal("freshness lock poisoned"))?;
        let file = self.load()?;
        let seen = file
            .collections
            .get(&manifest.collection_id)
            .and_then(|a| a.records.get(id))
            .map_or(0, |m| m.version);
        Ok(unix_micros().max(seen.saturating_add(1)))
    }

    /// Record versions the service accepted (after a verified write receipt).
    pub fn observe_written(
        &self,
        manifest: &SecurityManifest,
        written: &[(LogicalId, u64)],
    ) -> Result<()> {
        self.update(|f| {
            let a = Self::anchor(f, manifest)?;
            for (id, v) in written {
                let m = a.records.entry(id.clone()).or_insert(Mark {
                    version: 0,
                    deleted: false,
                });
                if *v >= m.version {
                    *m = Mark {
                        version: *v,
                        deleted: false,
                    };
                }
            }
            Ok(true)
        })
    }

    /// Record deletions the service accepted (after a verified delete receipt). A later read
    /// may only show such a record again with a higher version. The deletion mark is the
    /// highest version seen or the current time in microseconds, whichever is higher: the
    /// deleted record may carry a version this anchor never saw, and owner versions default to
    /// the write time ([`owner_version_now`], [`Self::next_version`]), so any version written
    /// before the deletion is at or below the mark.
    pub fn observe_deleted(&self, manifest: &SecurityManifest, ids: &[LogicalId]) -> Result<()> {
        self.update(|f| {
            let a = Self::anchor(f, manifest)?;
            let now = unix_micros();
            for id in ids {
                let m = a.records.entry(id.clone()).or_insert(Mark {
                    version: 0,
                    deleted: true,
                });
                *m = Mark {
                    version: m.version.max(now),
                    deleted: true,
                };
            }
            Ok(true)
        })
    }

    /// Check records read at the latest revision against the anchor and raise the marks.
    /// Every record must carry an owner version (verified by its signature beforehand), and a
    /// logical id may appear only once: a latest-revision read holds one version per id, and a
    /// repeated id would let a lower duplicate pass next to a higher one and lower the mark.
    pub fn check_read(&self, manifest: &SecurityManifest, records: &[RecordView]) -> Result<()> {
        self.update(|f| {
            let a = Self::anchor(f, manifest)?;
            let mut seen = BTreeSet::new();
            for r in records {
                if !seen.insert(&r.logical_id) {
                    return Err(integrity("the service returned a record twice"));
                }
                let Some(v) = r.owner_version else {
                    return Err(integrity("record carries no owner record version"));
                };
                if let Some(m) = a.records.get(&r.logical_id) {
                    if v < m.version {
                        return Err(integrity(
                            "the service returned an older version of a record (rollback)",
                        ));
                    }
                    if m.deleted && v <= m.version {
                        return Err(integrity("the service returned a record the owner deleted"));
                    }
                }
            }
            for r in records {
                if let Some(v) = r.owner_version {
                    let m = a.records.entry(r.logical_id.clone()).or_insert(Mark {
                        version: 0,
                        deleted: false,
                    });
                    // Marks only rise.
                    if v >= m.version {
                        *m = Mark {
                            version: v,
                            deleted: false,
                        };
                    }
                }
            }
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(id: &str, v: u64) -> RecordView {
        RecordView {
            logical_id: LogicalId::new(id).unwrap(),
            version_revision: 1,
            public: Default::default(),
            vector: None,
            sealed: None,
            protected: None,
            ckks: None,
            client_payload: None,
            signature: None,
            owner_version: Some(v),
        }
    }

    fn manifest() -> SecurityManifest {
        use sec_protocol::ids::*;
        use sec_protocol::manifest::*;
        use sec_protocol::profile::*;
        SecurityManifest {
            schema_version: sec_protocol::SCHEMA_VERSION,
            tenant_id: TenantId::new("t").unwrap(),
            collection_id: CollectionId::new_random(),
            incarnation_id: IncarnationId::new_random(),
            display_name: DisplayName::new("c").unwrap(),
            profile: Profile::ClientCkksStorage,
            dimension: 4,
            distance: Distance::Cosine,
            context_digest: None,
            key_id: KeyId::new("k").unwrap(),
            key_epoch: KeyEpoch(1),
            owner_signing_keys: vec![],
            authority: AuthorityRef::Owner,
            limits: Limits::default(),
            result_privacy: ResultPrivacy::IdsVisible,
            payload_protection: PayloadProtection::ClientAead,
            public_fields: vec![],
            ckks: None,
            private_index: None,
        }
    }

    #[test]
    fn rollback_resurrection_and_manifest_swap_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let a = RecordFreshness::at(dir.path().join("fresh"));
        let m = manifest();
        let id = LogicalId::new("r1").unwrap();
        a.observe_written(&m, &[(id.clone(), 5)]).unwrap();
        assert!(a.next_version(&m, &id).unwrap() > 5);
        // Same or newer versions read fine (and raise the mark).
        a.check_read(&m, &[view("r1", 5)]).unwrap();
        a.check_read(&m, &[view("r1", 7)]).unwrap();
        // An older one is a rollback, also for a fresh instance (persisted).
        let again = RecordFreshness::at(dir.path().join("fresh"));
        let e = again.check_read(&m, &[view("r1", 6)]).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
        // Deleted records may not come back at or below the deletion mark.
        again
            .observe_deleted(&m, std::slice::from_ref(&id))
            .unwrap();
        let e = again.check_read(&m, &[view("r1", 7)]).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
        let after = again.next_version(&m, &id).unwrap();
        again.check_read(&m, &[view("r1", after)]).unwrap();
        // Another manifest for the same collection id is refused.
        let mut other = m.clone();
        other.dimension = 8;
        let e = again.check_read(&other, &[view("r1", 9)]).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
        // Losing the anchor file fails closed.
        std::fs::remove_file(again.path()).unwrap();
        let e = again.check_read(&m, &[view("r1", 9)]).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
    }

    /// A collection id pinned as client_ckks_storage refuses a manifest of another profile;
    /// an unknown collection id passes and is not pinned.
    #[test]
    fn known_collection_id_keeps_its_manifest_whatever_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let a = RecordFreshness::at(dir.path().join("fresh"));
        let m = manifest();
        let mut other = m.clone();
        other.profile = sec_protocol::profile::Profile::TrustedCkks;
        a.check_known_manifest(&other).unwrap();
        a.check_manifest(&m).unwrap();
        a.check_known_manifest(&m).unwrap();
        let e = a.check_known_manifest(&other).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
    }

    /// A deletion of an id this anchor never saw written covers every version written before
    /// it (owner versions are write times by default). Before the fix it was recorded at
    /// version 0, so the deleted record came back at its old version and the read cleared the
    /// deletion.
    #[test]
    fn deletion_of_an_unseen_record_blocks_its_old_versions() {
        let dir = tempfile::tempdir().unwrap();
        let a = RecordFreshness::at(dir.path().join("fresh"));
        let m = manifest();
        let id = LogicalId::new("r2").unwrap();
        // Written by another device a moment ago; this anchor never saw it.
        let old = owner_version_now();
        a.observe_deleted(&m, std::slice::from_ref(&id)).unwrap();
        let e = a.check_read(&m, &[view("r2", old)]).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
        // A deletion never lowers a higher mark either.
        let far = u64::MAX - 1;
        a.observe_written(&m, &[(id.clone(), far)]).unwrap();
        a.observe_deleted(&m, std::slice::from_ref(&id)).unwrap();
        let e = a.check_read(&m, &[view("r2", far)]).unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
        // A write after the deletion (SDK default versions) reads again.
        let next = a.next_version(&m, &id).unwrap();
        assert!(next > far);
        a.observe_written(&m, &[(id.clone(), next)]).unwrap();
        a.check_read(&m, &[view("r2", next)]).unwrap();
    }

    /// A read (an export) that repeats a logical id is refused and leaves the mark alone.
    /// Before the fix both copies were checked against the old mark and the last one was
    /// stored, so `r1@9, r1@6` passed and lowered the mark from 9 to 6, hiding a later
    /// rollback to versions 6 to 8.
    #[test]
    fn repeated_logical_id_is_refused_and_marks_never_drop() {
        let dir = tempfile::tempdir().unwrap();
        let a = RecordFreshness::at(dir.path().join("fresh"));
        let m = manifest();
        a.check_read(&m, &[view("r1", 5)]).unwrap();
        let e = a
            .check_read(&m, &[view("r1", 9), view("r1", 6)])
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::IntegrityViolation);
        // Nothing was stored: 5 still reads, and 9 raises the mark.
        a.check_read(&m, &[view("r1", 5)]).unwrap();
        a.check_read(&m, &[view("r1", 9)]).unwrap();
        for v in [6, 8] {
            let e = a.check_read(&m, &[view("r1", v)]).unwrap_err();
            assert_eq!(e.code, ErrorCode::IntegrityViolation, "{v}");
        }
    }
}
