//! Managed nonce floor outside the database (design §14(c)).
//!
//! An append-only JSON-lines file (`nonce_floor_path`, mode 0600, fsync after every append)
//! records every writer epoch this deployment registered, and the incarnations created after a
//! detected restore:
//!
//! ```text
//! {"kind":"writer","key_id":"k1","key_epoch":1,"writer_epoch":7}
//! {"kind":"incarnation","incarnation_id":"…"}
//! ```
//!
//! A database restore rolls `nonce_writers` back, so the store can hand out a writer epoch that
//! was already used. The sealer compares each newly registered epoch with the maximum recorded
//! here; if it is not larger, managed sealing is refused (`RECOVERY_REQUIRED`) except for
//! incarnations recorded after the restore (`admin reincarnate`). The file never contains keys,
//! plaintext or record identifiers.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sec_protocol::ids::{IncarnationId, KeyEpoch, KeyId};
use sec_protocol::{ErrorCode, SecError};
use serde::{Deserialize, Serialize};

use crate::config::{ConfigResult, cfg_err};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Entry {
    Writer {
        key_id: KeyId,
        key_epoch: u64,
        writer_epoch: u32,
    },
    Incarnation {
        incarnation_id: IncarnationId,
    },
}

#[derive(Default)]
struct State {
    writers: BTreeMap<(KeyId, KeyEpoch), u32>,
    blessed: BTreeSet<IncarnationId>,
}

pub struct NonceFloor {
    path: PathBuf,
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

impl NonceFloor {
    /// Open (creating with mode 0600 if absent) and replay the file. A torn final line (crash
    /// during an append) is cut off; any other malformed line refuses startup.
    pub fn open(path: &Path) -> ConfigResult<NonceFloor> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(path)
            .map_err(|_| cfg_err(format!("cannot open nonce floor file {}", path.display())))?;
        let mut state = State::default();
        let mut bytes = Vec::new();
        (&file)
            .read_to_end(&mut bytes)
            .map_err(|_| cfg_err("cannot read nonce floor file"))?;
        // Every append ends with a newline, so a final fragment without one is a torn append:
        // it was never acknowledged and is cut off before anything else is appended.
        let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        if complete < bytes.len() {
            let tail = &bytes[complete..];
            match serde_json::from_slice::<Entry>(tail) {
                Ok(e) => apply(&mut state, e),
                Err(_) => {
                    tracing::warn!("discarding a torn final line of the nonce floor file");
                    file.set_len(complete as u64)
                        .and_then(|()| file.sync_all())
                        .map_err(|_| cfg_err("cannot repair nonce floor file"))?;
                }
            }
        }
        for line in bytes[..complete].split(|b| *b == b'\n') {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let e = serde_json::from_slice::<Entry>(line)
                .map_err(|_| cfg_err("nonce floor file is corrupt"))?;
            apply(&mut state, e);
        }
        Ok(NonceFloor {
            path: path.to_path_buf(),
            state: Mutex::new(state),
        })
    }

    fn append(&self, e: &Entry) -> Result<(), SecError> {
        let mut line = serde_json::to_vec(e).map_err(|_| SecError::internal())?;
        line.push(b'\n');
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(|_| floor_error())?;
        f.write_all(&line).map_err(|_| floor_error())?;
        f.sync_all().map_err(|_| floor_error())?;
        Ok(())
    }

    /// Highest writer epoch ever recorded for this key.
    pub fn max_writer(&self, key_id: &KeyId, epoch: KeyEpoch) -> Option<u32> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.writers.get(&(key_id.clone(), epoch)).copied())
    }

    /// Durably record a newly registered writer epoch (before any of its nonces is used).
    pub fn record_writer(
        &self,
        key_id: &KeyId,
        epoch: KeyEpoch,
        writer_epoch: u32,
    ) -> Result<(), SecError> {
        let e = Entry::Writer {
            key_id: key_id.clone(),
            key_epoch: epoch.0,
            writer_epoch,
        };
        self.append(&e)?;
        let mut s = self.state.lock().map_err(|_| SecError::internal())?;
        apply(&mut s, e);
        Ok(())
    }

    /// Durably mark an incarnation as created after the last detected restore.
    pub fn bless(&self, incarnation_id: IncarnationId) -> Result<(), SecError> {
        let e = Entry::Incarnation { incarnation_id };
        self.append(&e)?;
        let mut s = self.state.lock().map_err(|_| SecError::internal())?;
        apply(&mut s, e);
        Ok(())
    }

    pub fn is_blessed(&self, incarnation_id: &IncarnationId) -> bool {
        self.state
            .lock()
            .is_ok_and(|s| s.blessed.contains(incarnation_id))
    }
}

fn apply(s: &mut State, e: Entry) {
    match e {
        Entry::Writer {
            key_id,
            key_epoch,
            writer_epoch,
        } => {
            let slot = s.writers.entry((key_id, KeyEpoch(key_epoch))).or_insert(0);
            *slot = (*slot).max(writer_epoch);
        }
        Entry::Incarnation { incarnation_id } => {
            s.blessed.insert(incarnation_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_survives_reopen_and_ignores_torn_tail() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        let k = KeyId::new("k1").expect("key id");
        {
            let f = NonceFloor::open(&path).expect("open");
            assert_eq!(f.max_writer(&k, KeyEpoch(1)), None);
            f.record_writer(&k, KeyEpoch(1), 3).expect("record");
            f.record_writer(&k, KeyEpoch(1), 2).expect("record");
            let inc = IncarnationId::new_random();
            f.bless(inc).expect("bless");
            assert!(f.is_blessed(&inc));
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

    #[test]
    fn corrupt_middle_line_refuses_start() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("floor");
        std::fs::write(&path, "garbage\n{\"kind\":\"incarnation\",\"incarnation_id\":\"6f1c0c8e-7d5c-4a8e-9a43-0d6f3f0c2b11\"}\n").expect("write");
        assert!(NonceFloor::open(&path).is_err());
    }
}
