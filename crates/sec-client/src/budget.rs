//! Durable client AEAD usage budgets (spec §17, design doc §3: random 96-bit nonces under a
//! persisted usage counter per key epoch, `BUDGET_EXCEEDED` beyond the limit).
//!
//! The budgets of every derived client payload key live in one JSON file next to the owner
//! key file (`<key file>.nonce-budget`, mode `0600`). Reservations are **write-ahead**: the
//! counter is increased and fsynced before the nonces are used, so a crash can only waste
//! budget, never reuse it. A sibling lock file serializes processes sharing the key file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sec_crypto::aead::ClientNonceBudget;
use sec_protocol::ErrorCode;
use sec_protocol::ids::{CollectionId, IncarnationId, KeyEpoch, KeyId};
use serde::{Deserialize, Serialize};

use crate::error::{Result, err, internal, io};
use crate::keys::{read_private_file, write_private_file};

const FORMAT: &str = "qdrant-sec-client-nonce-budget/v1";
const MAX_FILE: u64 = 16 << 20;

/// Identity of one derived AEAD key: `(collection, incarnation, key id, key epoch)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BudgetScope {
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
}

impl BudgetScope {
    fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.collection_id, self.incarnation_id, self.key_id, self.key_epoch
        )
    }
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BudgetFile {
    format: String,
    budgets: BTreeMap<String, ClientNonceBudget>,
}

fn empty() -> BudgetFile {
    BudgetFile {
        format: FORMAT.to_owned(),
        budgets: BTreeMap::new(),
    }
}

/// Persistent store of client AEAD budgets.
#[derive(Debug)]
pub struct NonceBudgetStore {
    path: PathBuf,
    lock_path: PathBuf,
    limit: u64,
    guard: Mutex<()>,
}

impl NonceBudgetStore {
    /// Store next to an owner key file.
    pub fn next_to(key_file: &Path) -> Self {
        let mut p = key_file.as_os_str().to_owned();
        p.push(".nonce-budget");
        Self::at(PathBuf::from(p))
    }

    /// Store at an explicit path.
    pub fn at(path: PathBuf) -> Self {
        let mut l = path.as_os_str().to_owned();
        l.push(".lock");
        NonceBudgetStore {
            path,
            lock_path: PathBuf::from(l),
            limit: ClientNonceBudget::HARD_LIMIT,
            guard: Mutex::new(()),
        }
    }

    /// Lower the per-key limit (policy, tests). Budgets already on disk keep their limit.
    pub fn with_limit(mut self, limit: u64) -> Result<Self> {
        if limit == 0 || limit > ClientNonceBudget::HARD_LIMIT {
            return Err(err(
                ErrorCode::InvalidArgument,
                "invalid nonce budget limit",
            ));
        }
        self.limit = limit;
        Ok(self)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load(&self) -> Result<BudgetFile> {
        if fs_err::symlink_metadata(&self.path).is_err() {
            // Every reservation creates the lock file before the budget file, so a lock file
            // without a budget file means the recorded usage was lost: starting again from
            // zero would silently reset the durable bound. Fail closed until the owner
            // decides (`acknowledge_lost_budget`).
            if fs_err::symlink_metadata(&self.lock_path).is_ok() {
                return Err(err(
                    ErrorCode::IntegrityViolation,
                    "the nonce budget file is missing although reservations were made; restore it from backup or acknowledge the loss",
                ));
            }
            return Ok(empty());
        }
        let bytes = read_private_file(&self.path, MAX_FILE)?;
        let f: BudgetFile = serde_json::from_slice(&bytes)
            .map_err(|_| err(ErrorCode::IntegrityViolation, "malformed nonce budget file"))?;
        if f.format != FORMAT {
            return Err(err(
                ErrorCode::IntegrityViolation,
                "unsupported nonce budget file format",
            ));
        }
        Ok(f)
    }

    /// After the budget file was lost (and cannot be restored from backup): start a new,
    /// empty budget file. The usage recorded in the lost file is forgotten, so the owner should
    /// prefer rotating to a new key epoch; this only lifts the `INTEGRITY_VIOLATION` refusal.
    pub fn acknowledge_lost_budget(&self) -> Result<()> {
        let _g = self
            .guard
            .lock()
            .map_err(|_| internal("budget lock poisoned"))?;
        if fs_err::symlink_metadata(&self.path).is_ok() {
            return Err(err(
                ErrorCode::AlreadyExists,
                "the nonce budget file exists",
            ));
        }
        let text = serde_json::to_vec(&empty()).map_err(|_| internal("cannot encode budget"))?;
        write_private_file(&self.path, &text, false)
    }

    /// Reserve `n` AEAD invocations for `scope` and make the reservation durable before
    /// returning. All-or-nothing; `BUDGET_EXCEEDED` when not enough remain.
    pub fn reserve(&self, scope: &BudgetScope, n: u64) -> Result<()> {
        let _g = self
            .guard
            .lock()
            .map_err(|_| internal("budget lock poisoned"))?;
        // First use: the (empty) budget file exists before the lock file, so a lock file
        // without a budget file always means a lost budget file (see `load`).
        if fs_err::symlink_metadata(&self.lock_path).is_err()
            && fs_err::symlink_metadata(&self.path).is_err()
        {
            let text =
                serde_json::to_vec(&empty()).map_err(|_| internal("cannot encode budget"))?;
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
            let mut f = self.load()?;
            let key = scope.key();
            let budget = match f.budgets.get_mut(&key) {
                Some(b) => b,
                None => {
                    let b = ClientNonceBudget::with_limit(
                        scope.key_id.clone(),
                        scope.key_epoch,
                        self.limit,
                    )?;
                    f.budgets.entry(key).or_insert(b)
                }
            };
            if budget.key_id() != &scope.key_id || budget.key_epoch() != scope.key_epoch {
                return Err(err(
                    ErrorCode::IntegrityViolation,
                    "nonce budget file does not match the key",
                ));
            }
            budget.reserve(n)?;
            let bytes =
                serde_json::to_vec(&f).map_err(|_| internal("cannot encode nonce budget"))?;
            write_private_file(&self.path, &bytes, true)
        })();
        let _ = lock.file().unlock();
        res
    }

    /// Invocations already reserved for `scope`.
    pub fn used(&self, scope: &BudgetScope) -> Result<u64> {
        let _g = self
            .guard
            .lock()
            .map_err(|_| internal("budget lock poisoned"))?;
        Ok(self
            .load()?
            .budgets
            .get(&scope.key())
            .map_or(0, ClientNonceBudget::used))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> BudgetScope {
        BudgetScope {
            collection_id: CollectionId::new_random(),
            incarnation_id: IncarnationId::new_random(),
            key_id: KeyId::new("data-1").unwrap(),
            key_epoch: KeyEpoch(1),
        }
    }

    #[test]
    fn reservations_are_durable_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("owner.keys");
        let s = scope();
        let store = NonceBudgetStore::next_to(&key).with_limit(5).unwrap();
        store.reserve(&s, 3).unwrap();
        // A new store instance (restart) sees the reservation.
        let again = NonceBudgetStore::next_to(&key);
        assert_eq!(again.used(&s).unwrap(), 3);
        assert_eq!(
            again.reserve(&s, 3).unwrap_err().code,
            ErrorCode::BudgetExceeded
        );
        again.reserve(&s, 2).unwrap();
        assert_eq!(again.used(&s).unwrap(), 5);
        // Other scopes are independent.
        assert_eq!(again.used(&scope()).unwrap(), 0);
        // A lost budget file fails closed instead of restarting from zero.
        std::fs::remove_file(store.path()).unwrap();
        assert_eq!(
            again.reserve(&s, 1).unwrap_err().code,
            ErrorCode::IntegrityViolation
        );
        assert_eq!(
            again.used(&s).unwrap_err().code,
            ErrorCode::IntegrityViolation
        );
        again.acknowledge_lost_budget().unwrap();
        assert_eq!(
            again.acknowledge_lost_budget().unwrap_err().code,
            ErrorCode::AlreadyExists
        );
        again.reserve(&s, 1).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
