//! Local intent for restarting a fenced, standalone payload migration.
//! A prepared plan alone never authorizes writing data. The API authenticates
//! the authorization against runtime keys before running or resuming a scan.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Collection, sync_client_payload_nonce_replay_cache_parent,
    validate_client_payload_nonce_replay_cache_parent,
};
use crate::config::{CollectionEncryptionConfig, CryptoMigrationPlan};
use crate::operations::types::{CollectionError, CollectionResult};

const INTENT_FILE: &str = "payload_crypto_migration_intent_v1.json";
const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadMigrationIntent {
    pub collection_name: String,
    pub uuid: Uuid,
    pub encryption: CollectionEncryptionConfig,
    pub plan: CryptoMigrationPlan,
    pub authorization: Option<String>,
}

fn invalid_intent() -> CollectionError {
    CollectionError::service_error("missing or invalid local payload crypto migration intent")
}

fn check_target(path: &Path) -> CollectionResult<bool> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(invalid_intent()),
    };
    if !metadata.is_file() {
        return Err(invalid_intent());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(invalid_intent());
        }
    }
    Ok(true)
}

impl PayloadMigrationIntent {
    fn validate(&self) -> CollectionResult<()> {
        if self.plan.dry_run
            || !self.plan.to.is_in_flight()
            || self.plan.to != self.encryption.migration_state
            || self.plan.target_epoch != self.encryption.encryption_epoch
            || self.plan.validate_admin_plan().is_err()
        {
            return Err(invalid_intent());
        }
        Ok(())
    }

    pub(super) fn prepare(
        directory: &Path,
        collection_name: &str,
        uuid: Uuid,
        encryption: &CollectionEncryptionConfig,
        plan: &CryptoMigrationPlan,
    ) -> CollectionResult<()> {
        Self {
            collection_name: collection_name.into(),
            uuid,
            encryption: encryption.clone(),
            plan: plan.clone(),
            authorization: None,
        }
        .save(directory)
    }

    /// Older on-disk collections may have no local intent. Only an absent
    /// file permits manual-only recovery. Every other read error is fatal.
    pub fn load(
        directory: &Path,
        collection_name: &str,
        uuid: Uuid,
        encryption: &CollectionEncryptionConfig,
    ) -> CollectionResult<Option<Self>> {
        let path = directory.join(INTENT_FILE);
        if !check_target(&path)? {
            return Ok(None);
        }
        validate_client_payload_nonce_replay_cache_parent(&path).map_err(|_| invalid_intent())?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let mut bytes = Vec::new();
        options
            .open(path)
            .map_err(|_| invalid_intent())?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid_intent())?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid_intent());
        }
        let intent: Self = serde_json::from_slice(&bytes).map_err(|_| invalid_intent())?;
        if intent.collection_name != collection_name
            || intent.uuid != uuid
            || &intent.encryption != encryption
        {
            return Err(invalid_intent());
        }
        intent.validate()?;
        Ok(Some(intent))
    }

    pub fn authorize(mut self, directory: &Path, signature: String) -> CollectionResult<()> {
        if self.authorization.is_some() || signature.is_empty() {
            return Err(invalid_intent());
        }
        self.authorization = Some(signature);
        self.save(directory)
    }

    fn save(&self, directory: &Path) -> CollectionResult<()> {
        self.validate()?;
        let path = directory.join(INTENT_FILE);
        validate_client_payload_nonce_replay_cache_parent(&path).map_err(|_| invalid_intent())?;
        check_target(&path)?;
        let bytes = serde_json::to_vec(self).map_err(|_| invalid_intent())?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid_intent());
        }
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(&path).map_err(|err| err.error)?;
        sync_client_payload_nonce_replay_cache_parent(&path).map_err(|_| invalid_intent())
    }
}

impl Collection {
    /// Serialize admission, scan, checkpoint persistence and metadata completion.
    pub fn try_lock_payload_migration_job(
        &self,
    ) -> CollectionResult<tokio::sync::MutexGuard<'_, ()>> {
        self.crypto_payload_migration_job.try_lock().map_err(|_| {
            CollectionError::bad_input("a payload crypto migration run is already in progress")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CryptoMigrationState, EncryptionRuleRef, EncryptionSelector};

    fn fixture() -> (CollectionEncryptionConfig, CryptoMigrationPlan) {
        (
            CollectionEncryptionConfig {
                version: 1,
                key_id: Some("tenant:docs".into()),
                crypto_schema_version: 1,
                encryption_epoch: 4,
                migration_state: CryptoMigrationState::Rotating,
                rules: vec![EncryptionRuleRef {
                    id: "body".into(),
                    instance: "docs".into(),
                    selector: EncryptionSelector::PayloadPaths {
                        paths: vec!["body".into()],
                    },
                    binding: Some("payload-field/v1".into()),
                }],
            },
            CryptoMigrationPlan {
                from: CryptoMigrationState::Active,
                to: CryptoMigrationState::Rotating,
                target_epoch: 4,
                active_rk_id: Some("rk/docs/4".into()),
                retired_rk_id: Some("rk/docs/3".into()),
                dry_run: false,
                checkpoints: vec![],
            },
        )
    }

    #[test]
    fn local_migration_intent_distinguishes_absence_from_dry_stale_or_corrupt_records() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::from_u128(1);
        let (mut encryption, mut plan) = fixture();
        let load = |name, id, encryption: &CollectionEncryptionConfig| {
            PayloadMigrationIntent::load(dir.path(), name, id, encryption)
        };
        assert!(load("docs", id, &encryption).unwrap().is_none());
        plan.dry_run = true;
        assert!(
            PayloadMigrationIntent::prepare(dir.path(), "docs", id, &encryption, &plan).is_err()
        );
        plan.dry_run = false;
        PayloadMigrationIntent::prepare(dir.path(), "docs", id, &encryption, &plan).unwrap();
        let pending = load("docs", id, &encryption).unwrap().unwrap();
        assert!(
            pending.authorization.is_none(),
            "a plan alone cannot authorize rewriting"
        );
        assert_eq!(pending.plan, plan);
        assert!(load("docs", Uuid::from_u128(2), &encryption).is_err());
        assert!(load("alias", id, &encryption).is_err());
        encryption.encryption_epoch += 1;
        assert!(load("docs", id, &encryption).is_err());
        encryption.encryption_epoch -= 1;
        encryption.rules[0].instance = "other".into();
        assert!(load("docs", id, &encryption).is_err());
        encryption.rules[0].instance = "docs".into();
        std::fs::write(dir.path().join(INTENT_FILE), b"{}").unwrap();
        assert!(load("docs", id, &encryption).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn migration_intent_rejects_symlink_and_shared_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::from_u128(1);
        let (encryption, plan) = fixture();
        let prepare =
            || PayloadMigrationIntent::prepare(dir.path(), "docs", id, &encryption, &plan);
        prepare().unwrap();
        let path = dir.path().join(INTENT_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(PayloadMigrationIntent::load(dir.path(), "docs", id, &encryption).is_err());
        let old = dir.path().join("previous");
        std::fs::rename(&path, &old).unwrap();
        symlink(&old, &path).unwrap();
        assert!(PayloadMigrationIntent::load(dir.path(), "docs", id, &encryption).is_err());
        assert!(prepare().is_err());
    }
}
