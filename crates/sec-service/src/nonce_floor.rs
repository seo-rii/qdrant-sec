//! Managed nonce floor outside the database (design §14(c), ADR-0007).
//!
//! An append-only JSON-lines file (`nonce_floor_path`, mode 0600, fsync after every append),
//! shared by the service and the `qdrant-sec admin` commands that seal (`reincarnate`,
//! `nonce-anchor`); appends and the repair in [`NonceFloor::open`] hold an exclusive `flock`:
//!
//! ```text
//! {"kind":"intent","key_id":"k1","key_epoch":1}
//! {"kind":"intent_failed","key_id":"k1","key_epoch":1}
//! {"kind":"writer","key_id":"k1","key_epoch":1,"writer_epoch":7}
//! {"kind":"suspend","key_id":"k1","key_epoch":1,"reason":"restore"}
//! {"kind":"incarnation","incarnation_id":"…","origin":{…}}
//! {"kind":"anchor","key_id":"k1","key_epoch":1}
//! ```
//!
//! - `writer`: a writer epoch registered in the database. Every new registration asks the
//!   store for an epoch **strictly above the floor maximum** (`register_writer_above`), so a
//!   restored database can never hand out an epoch (and with it a sub-key and nonce range) that
//!   was used before, however often any backup is restored.
//! - `intent`: written before the database registration. Each `writer` record resolves one
//!   intent. A registration in flight in another process, or one whose floor record was lost
//!   (crash, failed append), leaves a pending intent that explains one unrecorded database
//!   epoch instead of looking like a foreign writer.
//! - `intent_failed`: resolves one intent whose registration did not register anything: the
//!   database call failed and a re-read showed no epoch above the floor, or could not be made,
//!   or the registration was cancelled (request deadline) before it returned. Without it every
//!   failed registration would widen the foreign-writer slack for good. If such a
//!   registration did commit after all, its epoch is unrecorded and the next check suspends the
//!   key as `foreign` (fail-closed).
//! - `suspend`: managed sealing of that key is suspended (`RECOVERY_REQUIRED`). The reason is a
//!   database behind the floor (restore), epochs the floor never recorded (another process with
//!   another floor), a floor without any record while the database has writers (lost or new
//!   floor file) or a nonce range below one already used by a running process. A suspension is
//!   durable: restarts do not lift it.
//! - `incarnation`: an incarnation created by `admin reincarnate` after the latest suspension.
//!   It may seal under a suspended key only while no later suspension of that key exists, so a
//!   blessing never survives the next detected restore.
//! - `anchor`: the operator acknowledged the suspension (`admin nonce-anchor`); all incarnations
//!   of the key may seal again.
//!
//! The file never contains keys, plaintext or record identifiers. Other processes' appends are
//! observed by [`NonceFloor::refresh`] (incremental re-read), which the sealer calls before every
//! decision, so an admin command's effect reaches a running service without a restart.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sec_protocol::ids::{CollectionId, IncarnationId, KeyEpoch, KeyId, TenantId};
use sec_protocol::{ErrorCode, SecError};
use serde::{Deserialize, Serialize};

use crate::config::{ConfigResult, cfg_err};

/// Why managed sealing of a key was suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuspendReason {
    /// The database's writer epoch maximum is below the floor: it was restored.
    Restore,
    /// The database holds writer epochs this floor never recorded: a process with another
    /// floor (another instance) registered them.
    Foreign,
    /// The floor has no record of the key but the database has writer epochs: the floor file
    /// was lost, replaced or never shared with the process that wrote them.
    Unanchored,
    /// The database handed a running process counters it had already used (restore or
    /// failover under a live process).
    RollbackUnderProcess,
}

/// The collection a reincarnation copied (recorded with the new incarnation so a re-run after
/// a failure resumes the same new collection, until the next suspension).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReincarnationOrigin {
    pub tenant_id: TenantId,
    pub from_collection: CollectionId,
    pub from_incarnation: IncarnationId,
    pub data_generation: u64,
    pub collection_id: CollectionId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Entry {
    Writer {
        key_id: KeyId,
        key_epoch: u64,
        writer_epoch: u32,
    },
    Intent {
        key_id: KeyId,
        key_epoch: u64,
    },
    IntentFailed {
        key_id: KeyId,
        key_epoch: u64,
    },
    Suspend {
        key_id: KeyId,
        key_epoch: u64,
        reason: SuspendReason,
    },
    Anchor {
        key_id: KeyId,
        key_epoch: u64,
    },
    Incarnation {
        incarnation_id: IncarnationId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<ReincarnationOrigin>,
    },
}

#[derive(Debug, Default, Clone)]
struct KeyState {
    /// Highest writer epoch ever recorded.
    max_writer: Option<u32>,
    /// Registrations announced (intent) but neither recorded (writer) nor resolved as failed
    /// (intent_failed): in flight in some process, or lost by a crash or a failed append.
    pending: u32,
    /// Sequence number and reason of the current suspension.
    suspended: Option<(u64, SuspendReason)>,
    /// Sequence number of the latest suspension, lifted or not (an anchor does not clear it):
    /// a writer epoch registered before it is retired even once the suspension is lifted.
    last_suspended: Option<u64>,
    /// Whether a writer epoch was recorded after the current suspension.
    written_since_suspend: bool,
}

#[derive(Default)]
struct State {
    /// Entries applied so far (the next entry's sequence number).
    seq: u64,
    /// Bytes of the file applied so far (always at a line boundary).
    offset: u64,
    keys: BTreeMap<(KeyId, KeyEpoch), KeyState>,
    blessed: HashMap<IncarnationId, u64>,
    reincarnations: Vec<(u64, IncarnationId, ReincarnationOrigin)>,
    latest_suspend: Option<u64>,
}

/// Result of comparing the database's writer epoch maximum with the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Consistent,
    /// Already suspended and nothing sealed since: the known state, nothing new recorded.
    KnownSuspension(SuspendReason),
    Anomaly(SuspendReason),
}

/// The floor's view of one key at one moment ([`NonceFloor::snapshot`]).
#[derive(Debug, Clone)]
pub struct KeySnapshot(Option<KeyState>);

impl KeySnapshot {
    /// Classify the database's writer epoch maximum read **before** the snapshot
    /// (`db_before`) and **after** it (`db_after`).
    ///
    /// Every registration appends its intent to the floor before the database commit and its
    /// epoch after it. So a registration visible in `db_before` has its intent in the snapshot
    /// (foreign check), and every epoch in the snapshot is visible in `db_after` unless the
    /// database went back (restore check). Registrations of other processes that race with
    /// the check therefore never look like an anomaly.
    pub fn classify(&self, db_before: u32, db_after: u32) -> Check {
        let Some(k) = &self.0 else {
            return Check::Anomaly(SuspendReason::Unanchored);
        };
        if let Some((_, reason)) = k.suspended
            && !k.written_since_suspend
        {
            // Nothing was registered since the suspension: the database cannot have rolled
            // back anything sealed under it. The suspension stands as recorded.
            return Check::KnownSuspension(reason);
        }
        let anomaly = match k.max_writer {
            None if db_before > k.pending => Some(SuspendReason::Unanchored),
            None => None,
            Some(f) if db_after < f => Some(SuspendReason::Restore),
            Some(f) if u64::from(db_before) > u64::from(f) + u64::from(k.pending) => {
                Some(SuspendReason::Foreign)
            }
            Some(_) => None,
        };
        match anomaly {
            Some(r) => Check::Anomaly(r),
            None => Check::Consistent,
        }
    }
}

pub struct NonceFloor {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    state: Mutex<State>,
}

impl std::fmt::Debug for NonceFloor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NonceFloor").finish_non_exhaustive()
    }
}

fn floor_error() -> SecError {
    SecError::new(ErrorCode::Unavailable, "nonce floor file is not writable")
}

fn floor_unreadable() -> SecError {
    SecError::new(
        ErrorCode::Unavailable,
        "nonce floor file is unreadable, replaced or truncated; managed writes are refused",
    )
}

#[cfg(unix)]
fn identity(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

impl NonceFloor {
    /// Open (creating with mode 0600 if absent) and replay the file. A torn final fragment
    /// (crash during an append) is cut off; a complete final entry without its newline is
    /// terminated; any other malformed line refuses startup. The read and the repair run under
    /// the exclusive file lock that every append holds.
    pub fn open(path: &Path) -> ConfigResult<NonceFloor> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(path)
            .map_err(|_| cfg_err(format!("cannot open nonce floor file {}", path.display())))?;
        let meta = file
            .metadata()
            .map_err(|_| cfg_err("cannot stat nonce floor file"))?;
        if !meta.file_type().is_file() {
            return Err(cfg_err("nonce floor path is not a regular file"));
        }
        // Appenders (this service, admin commands) hold the same exclusive lock while they
        // write and sync a line, so a fragment seen here is a crash leftover, never another
        // process's append in progress. Released when `file` is closed at the end of `open`.
        file.lock()
            .map_err(|_| cfg_err("cannot lock nonce floor file"))?;
        let mut bytes = Vec::new();
        (&file)
            .read_to_end(&mut bytes)
            .map_err(|_| cfg_err("cannot read nonce floor file"))?;
        // Every append ends with a newline, so a final fragment without one is a torn append:
        // it was never acknowledged and is cut off before anything else is appended. A
        // fragment that is a complete entry (only the newline was lost) is kept and
        // terminated, so the next append does not land on the same line.
        let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        if complete < bytes.len() {
            let tail = &bytes[complete..];
            if serde_json::from_slice::<Entry>(tail).is_ok() {
                file.write_all(b"\n")
                    .and_then(|()| file.sync_all())
                    .map_err(|_| cfg_err("cannot repair nonce floor file"))?;
                bytes.push(b'\n');
            } else {
                tracing::warn!("discarding a torn final line of the nonce floor file");
                file.set_len(complete as u64)
                    .and_then(|()| file.sync_all())
                    .map_err(|_| cfg_err("cannot repair nonce floor file"))?;
                bytes.truncate(complete);
            }
        }
        let mut state = State::default();
        apply_lines(&mut state, &bytes).map_err(|_| cfg_err("nonce floor file is corrupt"))?;
        Ok(NonceFloor {
            path: path.to_path_buf(),
            #[cfg(unix)]
            identity: identity(&meta),
            state: Mutex::new(state),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>, SecError> {
        self.state.lock().map_err(|_| SecError::internal())
    }

    /// Apply entries other processes appended since the last read.
    pub fn refresh(&self) -> Result<(), SecError> {
        let mut s = self.lock()?;
        self.refresh_locked(&mut s)
    }

    fn refresh_locked(&self, s: &mut State) -> Result<(), SecError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&self.path).map_err(|_| floor_unreadable())?;
        let meta = f.metadata().map_err(|_| floor_unreadable())?;
        #[cfg(unix)]
        if identity(&meta) != self.identity {
            return Err(floor_unreadable());
        }
        if meta.len() < s.offset {
            return Err(floor_unreadable());
        }
        if meta.len() == s.offset {
            return Ok(());
        }
        f.seek(SeekFrom::Start(s.offset))
            .map_err(|_| floor_unreadable())?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).map_err(|_| floor_unreadable())?;
        // Only complete lines: another process may be appending right now.
        let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        apply_lines(s, &bytes[..complete]).map_err(|_| floor_unreadable())
    }

    fn append(&self, e: &Entry) -> Result<(), SecError> {
        let mut line = serde_json::to_vec(e).map_err(|_| SecError::internal())?;
        line.push(b'\n');
        let mut s = self.lock()?;
        let mut opts = std::fs::OpenOptions::new();
        opts.append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&self.path).map_err(|_| floor_error())?;
        // One write of one line (O_APPEND): concurrent appenders never interleave a line. The
        // exclusive lock, held until the line is synced, keeps [`NonceFloor::open`] in another
        // process from taking the line for a torn append and cutting it off.
        f.lock().map_err(|_| floor_error())?;
        f.write_all(&line).map_err(|_| floor_error())?;
        f.sync_all().map_err(|_| floor_error())?;
        drop(f);
        // Apply in file order, together with anything another process appended meanwhile.
        self.refresh_locked(&mut s)
    }

    /// Highest writer epoch ever recorded for this key.
    pub fn max_writer(&self, key_id: &KeyId, epoch: KeyEpoch) -> Option<u32> {
        self.state.lock().ok().and_then(|s| {
            s.keys
                .get(&(key_id.clone(), epoch))
                .and_then(|k| k.max_writer)
        })
    }

    /// Sequence number of the next entry (entries applied so far).
    pub fn seq(&self) -> u64 {
        self.state.lock().map_or(u64::MAX, |s| s.seq)
    }

    /// Record that a database registration is about to happen.
    pub fn record_intent(&self, key_id: &KeyId, epoch: KeyEpoch) -> Result<(), SecError> {
        self.append(&Entry::Intent {
            key_id: key_id.clone(),
            key_epoch: epoch.0,
        })
    }

    /// Resolve one intent whose registration registered nothing (failed or cancelled).
    pub fn record_intent_failed(&self, key_id: &KeyId, epoch: KeyEpoch) -> Result<(), SecError> {
        self.append(&Entry::IntentFailed {
            key_id: key_id.clone(),
            key_epoch: epoch.0,
        })
    }

    /// Intents of this key not resolved by a writer or intent_failed record (the slack of the
    /// foreign-writer check).
    pub fn pending_intents(&self, key_id: &KeyId, epoch: KeyEpoch) -> u32 {
        self.state.lock().map_or(0, |s| {
            s.keys
                .get(&(key_id.clone(), epoch))
                .map_or(0, |k| k.pending)
        })
    }

    /// Durably record a newly registered writer epoch (before any of its nonces is used).
    pub fn record_writer(
        &self,
        key_id: &KeyId,
        epoch: KeyEpoch,
        writer_epoch: u32,
    ) -> Result<(), SecError> {
        self.append(&Entry::Writer {
            key_id: key_id.clone(),
            key_epoch: epoch.0,
            writer_epoch,
        })
    }

    /// Durably suspend managed sealing of a key.
    pub fn suspend(
        &self,
        key_id: &KeyId,
        epoch: KeyEpoch,
        reason: SuspendReason,
    ) -> Result<(), SecError> {
        self.append(&Entry::Suspend {
            key_id: key_id.clone(),
            key_epoch: epoch.0,
            reason,
        })
    }

    /// Durably lift the suspension of a key (operator acknowledgement).
    pub fn anchor(&self, key_id: &KeyId, epoch: KeyEpoch) -> Result<(), SecError> {
        self.append(&Entry::Anchor {
            key_id: key_id.clone(),
            key_epoch: epoch.0,
        })
    }

    /// Durably mark an incarnation as created after the current suspensions.
    pub fn bless(
        &self,
        incarnation_id: IncarnationId,
        origin: Option<ReincarnationOrigin>,
    ) -> Result<(), SecError> {
        self.append(&Entry::Incarnation {
            incarnation_id,
            origin,
        })
    }

    /// Current suspension of a key.
    pub fn suspension(&self, key_id: &KeyId, epoch: KeyEpoch) -> Option<SuspendReason> {
        self.state.lock().ok().and_then(|s| {
            s.keys
                .get(&(key_id.clone(), epoch))
                .and_then(|k| k.suspended.map(|(_, r)| r))
        })
    }

    /// Whether a suspension of the key was recorded at or after sequence number `seq`, even
    /// if an anchor has lifted it since.
    pub fn suspended_since(&self, key_id: &KeyId, epoch: KeyEpoch, seq: u64) -> bool {
        self.state.lock().is_ok_and(|s| {
            s.keys
                .get(&(key_id.clone(), epoch))
                .and_then(|k| k.last_suspended)
                .is_some_and(|at| at >= seq)
        })
    }

    /// Whether `incarnation_id` may seal under the key: the key is not suspended, or the
    /// incarnation was created (blessed) after its current suspension.
    pub fn may_seal(
        &self,
        key_id: &KeyId,
        epoch: KeyEpoch,
        incarnation_id: &IncarnationId,
    ) -> bool {
        self.state.lock().is_ok_and(|s| {
            match s
                .keys
                .get(&(key_id.clone(), epoch))
                .and_then(|k| k.suspended)
            {
                None => true,
                Some((at, _)) => s.blessed.get(incarnation_id).is_some_and(|b| *b > at),
            }
        })
    }

    /// Compare the database's writer epoch maximum `db_max` with the floor (one database read;
    /// see [`KeySnapshot::classify`] for the race-free form).
    pub fn check(&self, key_id: &KeyId, epoch: KeyEpoch, db_max: u32) -> Check {
        self.snapshot(key_id, epoch).classify(db_max, db_max)
    }

    /// The floor's current view of one key (taken atomically).
    pub fn snapshot(&self, key_id: &KeyId, epoch: KeyEpoch) -> KeySnapshot {
        match self.state.lock() {
            Ok(s) => KeySnapshot(Some(
                s.keys
                    .get(&(key_id.clone(), epoch))
                    .cloned()
                    .unwrap_or_default(),
            )),
            Err(_) => KeySnapshot(None),
        }
    }

    /// The new identity of an earlier, possibly unfinished reincarnation of `origin`'s source
    /// recorded after the latest suspension of any key (a re-run resumes it). A reincarnation
    /// recorded before a suspension is never reused: its identity may already have sealed in a
    /// timeline the restore discarded.
    pub fn find_reincarnation(
        &self,
        tenant_id: &TenantId,
        from_collection: &CollectionId,
        from_incarnation: &IncarnationId,
        data_generation: u64,
    ) -> Option<(CollectionId, IncarnationId)> {
        let s = self.state.lock().ok()?;
        let after = s.latest_suspend;
        s.reincarnations
            .iter()
            .rev()
            .find(|(seq, _, o)| {
                after.is_none_or(|a| *seq > a)
                    && &o.tenant_id == tenant_id
                    && &o.from_collection == from_collection
                    && &o.from_incarnation == from_incarnation
                    && o.data_generation == data_generation
            })
            .map(|(_, inc, o)| (o.collection_id, *inc))
    }
}

fn apply_lines(s: &mut State, bytes: &[u8]) -> Result<(), ()> {
    let mut consumed = 0usize;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        consumed += line.len();
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        if body.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let e = serde_json::from_slice::<Entry>(body).map_err(|_| ())?;
        apply(s, e);
    }
    s.offset += consumed as u64;
    Ok(())
}

fn apply(s: &mut State, e: Entry) {
    let seq = s.seq;
    s.seq += 1;
    match e {
        Entry::Writer {
            key_id,
            key_epoch,
            writer_epoch,
        } => {
            let k = s.keys.entry((key_id, KeyEpoch(key_epoch))).or_default();
            k.max_writer = Some(k.max_writer.unwrap_or(0).max(writer_epoch));
            // One intent is now resolved (registrations of several processes interleave).
            k.pending = k.pending.saturating_sub(1);
            if k.suspended.is_some() {
                k.written_since_suspend = true;
            }
        }
        Entry::Intent { key_id, key_epoch } => {
            let k = s.keys.entry((key_id, KeyEpoch(key_epoch))).or_default();
            k.pending = k.pending.saturating_add(1);
        }
        Entry::IntentFailed { key_id, key_epoch } => {
            let k = s.keys.entry((key_id, KeyEpoch(key_epoch))).or_default();
            k.pending = k.pending.saturating_sub(1);
        }
        Entry::Suspend {
            key_id,
            key_epoch,
            reason,
        } => {
            let k = s.keys.entry((key_id, KeyEpoch(key_epoch))).or_default();
            k.suspended = Some((seq, reason));
            k.last_suspended = Some(seq);
            k.written_since_suspend = false;
            s.latest_suspend = Some(seq);
        }
        Entry::Anchor { key_id, key_epoch } => {
            let k = s.keys.entry((key_id, KeyEpoch(key_epoch))).or_default();
            k.suspended = None;
            k.written_since_suspend = false;
        }
        Entry::Incarnation {
            incarnation_id,
            origin,
        } => {
            s.blessed.insert(incarnation_id, seq);
            if let Some(o) = origin {
                s.reincarnations.push((seq, incarnation_id, o));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> KeyId {
        KeyId::new("k1").expect("key id")
    }

    /// A line another process is appending (lock held, only part of it written yet) is not a
    /// torn tail: `open` waits for the append instead of cutting the line off (the rest then
    /// landed as a malformed line and the writer record was lost).
    #[test]
    fn open_waits_for_an_append_in_progress() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        let k = key();
        NonceFloor::open(&path)
            .expect("open")
            .record_writer(&k, KeyEpoch(1), 3)
            .expect("record");
        let mut line = serde_json::to_vec(&Entry::Writer {
            key_id: k.clone(),
            key_epoch: 1,
            writer_epoch: 9,
        })
        .expect("line");
        line.push(b'\n');
        let (head, tail) = line.split_at(12);
        let mut appender = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        appender.lock().expect("lock");
        appender.write_all(head).expect("write head");
        let p = path.clone();
        let kk = k.clone();
        let opener = std::thread::spawn(move || {
            NonceFloor::open(&p).map(|f| f.max_writer(&kk, KeyEpoch(1)))
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        appender.write_all(tail).expect("write tail");
        appender.sync_all().expect("sync");
        drop(appender);
        let seen = opener.join().expect("join").expect("open during append");
        assert_eq!(seen, Some(9));
        let again = NonceFloor::open(&path).expect("reopen");
        assert_eq!(again.max_writer(&k, KeyEpoch(1)), Some(9));
    }

    #[test]
    fn floor_survives_reopen_and_ignores_torn_tail() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        let k = key();
        {
            let f = NonceFloor::open(&path).expect("open");
            assert_eq!(f.max_writer(&k, KeyEpoch(1)), None);
            f.record_writer(&k, KeyEpoch(1), 3).expect("record");
            f.record_writer(&k, KeyEpoch(1), 2).expect("record");
        }
        // Torn tail.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open")
            .write_all(b"{\"kind\":\"wri")
            .expect("write");
        let f = NonceFloor::open(&path).expect("reopen");
        assert_eq!(f.max_writer(&k, KeyEpoch(1)), Some(3));
        f.record_writer(&k, KeyEpoch(1), 4)
            .expect("record after torn line");
        let f = NonceFloor::open(&path).expect("reopen");
        assert_eq!(f.max_writer(&k, KeyEpoch(1)), Some(4));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A complete final entry whose newline was lost is terminated on open, so the next
    /// append does not share its line (which made the following start fail as corrupt).
    #[test]
    fn complete_tail_without_newline_is_terminated() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        std::fs::write(
            &path,
            "{\"kind\":\"writer\",\"key_id\":\"k1\",\"key_epoch\":1,\"writer_epoch\":5}",
        )
        .expect("write");
        let f = NonceFloor::open(&path).expect("open");
        assert_eq!(f.max_writer(&key(), KeyEpoch(1)), Some(5));
        f.record_writer(&key(), KeyEpoch(1), 6).expect("append");
        let f = NonceFloor::open(&path).expect("reopen after append");
        assert_eq!(f.max_writer(&key(), KeyEpoch(1)), Some(6));
    }

    #[test]
    fn corrupt_middle_line_refuses_start() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        std::fs::write(&path, "garbage\n{\"kind\":\"incarnation\",\"incarnation_id\":\"6f1c0c8e-7d5c-4a8e-9a43-0d6f3f0c2b11\"}\n").expect("write");
        assert!(NonceFloor::open(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_floor_is_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let real = dir.path().join("real");
        std::fs::write(&real, "").expect("write");
        let link = dir.path().join("floor");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(NonceFloor::open(&link).is_err());
    }

    /// Classification: consistent, restore, foreign, unanchored, and the pending intent of a
    /// registration whose floor record was lost.
    #[test]
    fn check_classifies_the_database_maximum() {
        let dir = tempfile::tempdir().expect("tmp");
        let f = NonceFloor::open(&dir.path().join("floor")).expect("open");
        let (k, e) = (key(), KeyEpoch(1));
        assert_eq!(f.check(&k, e, 0), Check::Consistent, "new key");
        assert_eq!(
            f.check(&k, e, 3),
            Check::Anomaly(SuspendReason::Unanchored),
            "lost floor"
        );
        f.record_writer(&k, e, 5).expect("writer");
        assert_eq!(f.check(&k, e, 5), Check::Consistent);
        assert_eq!(f.check(&k, e, 4), Check::Anomaly(SuspendReason::Restore));
        assert_eq!(f.check(&k, e, 6), Check::Anomaly(SuspendReason::Foreign));
        // A crash between the database registration and the floor record.
        f.record_intent(&k, e).expect("intent");
        assert_eq!(f.check(&k, e, 6), Check::Consistent, "own lost record");
        assert_eq!(f.check(&k, e, 7), Check::Anomaly(SuspendReason::Foreign));
    }

    /// Two processes register concurrently (intent, intent, writer, writer): each writer
    /// record resolves one intent, so the second registration in flight is not foreign.
    #[test]
    fn interleaved_registrations_resolve_one_intent_each() {
        let dir = tempfile::tempdir().expect("tmp");
        let f = NonceFloor::open(&dir.path().join("floor")).expect("open");
        let (k, e) = (key(), KeyEpoch(1));
        f.record_writer(&k, e, 3).expect("writer");
        f.record_intent(&k, e).expect("intent a");
        f.record_intent(&k, e).expect("intent b");
        f.record_writer(&k, e, 4).expect("writer a");
        assert_eq!(
            f.check(&k, e, 5),
            Check::Consistent,
            "b committed, not recorded"
        );
        assert_eq!(f.check(&k, e, 6), Check::Anomaly(SuspendReason::Foreign));
        f.record_writer(&k, e, 5).expect("writer b");
        assert_eq!(f.check(&k, e, 6), Check::Anomaly(SuspendReason::Foreign));
    }

    /// A suspension is durable, blessings only count after it, and the next suspension voids
    /// them; an anchor lifts it.
    /// A failed registration resolves its intent (`intent_failed`), so it does not widen the
    /// foreign-writer slack: a later epoch registered by another process with another floor
    /// is still detected. Before the fix the unresolved intent hid it.
    #[test]
    fn failed_registration_does_not_mask_a_foreign_epoch() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        let f = NonceFloor::open(&path).expect("open");
        let (k, e) = (key(), KeyEpoch(1));
        f.record_intent(&k, e).expect("intent");
        f.record_writer(&k, e, 5).expect("writer");
        for _ in 0..3 {
            f.record_intent(&k, e).expect("intent");
            f.record_intent_failed(&k, e).expect("failed");
        }
        assert_eq!(f.pending_intents(&k, e), 0);
        assert_eq!(f.check(&k, e, 5), Check::Consistent);
        assert_eq!(f.check(&k, e, 6), Check::Anomaly(SuspendReason::Foreign));
        // The same holds after a restart (replay of the file).
        let again = NonceFloor::open(&path).expect("reopen");
        assert_eq!(
            again.check(&k, e, 6),
            Check::Anomaly(SuspendReason::Foreign)
        );
        // An unresolved intent (in flight elsewhere, or a lost floor record) still explains
        // one unrecorded epoch.
        again.record_intent(&k, e).expect("intent");
        assert_eq!(again.check(&k, e, 6), Check::Consistent);
    }

    #[test]
    fn suspension_blessing_and_anchor() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        let f = NonceFloor::open(&path).expect("open");
        let (k, e) = (key(), KeyEpoch(1));
        let old = IncarnationId::new_random();
        let early = IncarnationId::new_random();
        f.bless(early, None).expect("bless");
        f.record_writer(&k, e, 5).expect("writer");
        f.suspend(&k, e, SuspendReason::Restore).expect("suspend");
        assert!(!f.may_seal(&k, e, &old));
        assert!(!f.may_seal(&k, e, &early), "blessed before the suspension");
        assert_eq!(
            f.check(&k, e, 2),
            Check::KnownSuspension(SuspendReason::Restore),
            "not recorded twice"
        );
        let new = IncarnationId::new_random();
        f.bless(new, None).expect("bless");
        assert!(f.may_seal(&k, e, &new));
        let f = NonceFloor::open(&path).expect("reopen");
        assert!(f.may_seal(&k, e, &new), "durable");
        assert!(!f.may_seal(&k, e, &old), "durable");
        // Sealing resumes (a writer above the floor), then a second restore.
        f.record_writer(&k, e, 6).expect("writer");
        assert_eq!(f.check(&k, e, 2), Check::Anomaly(SuspendReason::Restore));
        f.suspend(&k, e, SuspendReason::Restore).expect("suspend");
        assert!(!f.may_seal(&k, e, &new), "no permanent exemption");
        f.anchor(&k, e).expect("anchor");
        assert!(f.may_seal(&k, e, &old));
        assert_eq!(f.suspension(&k, e), None);
    }

    /// Appends of another process (an admin command) are observed by `refresh`.
    #[test]
    fn refresh_observes_other_writers() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        let service = NonceFloor::open(&path).expect("open");
        let admin = NonceFloor::open(&path).expect("open");
        let (k, e) = (key(), KeyEpoch(1));
        admin
            .suspend(&k, e, SuspendReason::Restore)
            .expect("suspend");
        let inc = IncarnationId::new_random();
        admin.bless(inc, None).expect("bless");
        assert!(service.may_seal(&k, e, &inc), "not seen yet");
        service.refresh().expect("refresh");
        assert!(service.may_seal(&k, e, &inc));
        assert!(!service.may_seal(&k, e, &IncarnationId::new_random()));
        service.record_writer(&k, e, 9).expect("own append");
        admin.refresh().expect("refresh");
        assert_eq!(admin.max_writer(&k, e), Some(9));
        // A replaced file is refused.
        std::fs::remove_file(&path).expect("rm");
        std::fs::write(&path, "").expect("new file");
        assert!(service.refresh().is_err());
    }

    #[test]
    fn reincarnation_resume_is_scoped_to_the_latest_suspension() {
        let dir = tempfile::tempdir().expect("tmp");
        let f = NonceFloor::open(&dir.path().join("floor")).expect("open");
        let t = TenantId::new("t").expect("tenant");
        let (from, from_inc) = (CollectionId::new_random(), IncarnationId::new_random());
        let (to, inc) = (CollectionId::new_random(), IncarnationId::new_random());
        let origin = ReincarnationOrigin {
            tenant_id: t.clone(),
            from_collection: from,
            from_incarnation: from_inc,
            data_generation: 7,
            collection_id: to,
        };
        f.bless(inc, Some(origin)).expect("bless");
        assert_eq!(
            f.find_reincarnation(&t, &from, &from_inc, 7),
            Some((to, inc))
        );
        assert_eq!(f.find_reincarnation(&t, &from, &from_inc, 8), None);
        f.suspend(&key(), KeyEpoch(1), SuspendReason::Restore)
            .expect("suspend");
        assert_eq!(f.find_reincarnation(&t, &from, &from_inc, 7), None);
    }
}
