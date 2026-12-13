//! Managed AEAD keys and the service-side sealer of `managed_payload` protected fields
//! (spec §18, design §14, ADR-0007).
//!
//! - The [`Keyring`] maps `(key_id, key_epoch)` to a 32-byte master key loaded from a 0600/0400
//!   file. Keys never reach `Debug`, logs or errors.
//! - The [`ManagedSealer`] seals with the **latest** configured epoch of the manifest's key id
//!   and opens any configured epoch named by an envelope. Nonces are
//!   `u32be(writer_epoch) || u64be(counter)`: one writer epoch per `(key_id, key_epoch)` is
//!   registered durably in the state store at startup, counters come only from ranges reserved
//!   in the store, and the sub-key is
//!   `HKDF(master, ManagedAead{writer_epoch}, collection, incarnation, key_id, key_epoch)`.
//! - Restore detection (design §14(c)): when the writer epoch the store hands out is not above
//!   the floor recorded outside the database, the database was restored. Sealing is then
//!   refused (`RECOVERY_REQUIRED`) except for incarnations created after the restore
//!   (`admin reincarnate`), whose fresh incarnation id gives fresh sub-keys.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use sec_crypto::SecretKey32;
use sec_crypto::envelope::{EnvelopeBinding, EnvelopeScope, ObjectRef, SealedEnvelope};
use sec_crypto::kdf::{KdfContext, KdfPurpose, derive_aead_key};
use sec_crypto::nonce::{NonceLease, managed_nonce, parse_managed_nonce};
use sec_protocol::ids::{FieldPath, KeyEpoch, KeyId, LogicalId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::Profile;
use sec_protocol::wire::SealedEnvelopeWire;
use sec_protocol::{ErrorCode, SecError};
use sec_state::StateStore;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::config::{ConfigResult, ManagedKeyConfig, cfg_err, load_key32};
use crate::nonce_floor::NonceFloor;

/// Managed master keys by `(key_id, key_epoch)`.
#[derive(Default)]
pub struct Keyring {
    keys: RwLock<BTreeMap<(KeyId, KeyEpoch), Arc<SecretKey32>>>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("entries", &self.entries().len())
            .finish()
    }
}

impl Keyring {
    pub fn new() -> Keyring {
        Keyring::default()
    }

    /// Load every configured key file (mode 0600/0400 enforced by `load_key32`).
    pub fn load(entries: &[ManagedKeyConfig]) -> ConfigResult<Keyring> {
        let ring = Keyring::new();
        for e in entries {
            let key = load_key32(&e.file)?;
            ring.insert(e.key_id.clone(), KeyEpoch(e.key_epoch), &key)
                .map_err(|_| cfg_err("duplicate managed key entry"))?;
        }
        Ok(ring)
    }

    /// Add a key epoch. Refuses to replace an existing entry.
    pub fn insert(&self, key_id: KeyId, epoch: KeyEpoch, key: &[u8; 32]) -> Result<(), SecError> {
        let mut g = self.keys.write().map_err(|_| SecError::internal())?;
        if g.contains_key(&(key_id.clone(), epoch)) {
            return Err(SecError::new(
                ErrorCode::AlreadyExists,
                "managed key epoch already exists",
            ));
        }
        g.insert((key_id, epoch), Arc::new(SecretKey32::from_bytes(*key)));
        Ok(())
    }

    pub fn get(&self, key_id: &KeyId, epoch: KeyEpoch) -> Option<Arc<SecretKey32>> {
        self.keys
            .read()
            .ok()
            .and_then(|g| g.get(&(key_id.clone(), epoch)).cloned())
    }

    pub fn contains(&self, key_id: &KeyId, epoch: KeyEpoch) -> bool {
        self.get(key_id, epoch).is_some()
    }

    /// Highest configured epoch of `key_id`.
    pub fn latest_epoch(&self, key_id: &KeyId) -> Option<KeyEpoch> {
        self.keys
            .read()
            .ok()
            .and_then(|g| g.keys().filter(|(k, _)| k == key_id).map(|(_, e)| *e).max())
    }

    /// Configured `(key_id, key_epoch)` pairs (no key material).
    pub fn entries(&self) -> Vec<(KeyId, KeyEpoch)> {
        self.keys
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }
}

struct WriterState {
    writer_epoch: u32,
    /// The store handed out a writer epoch at or below the restore floor, a nonce range below
    /// one this process already used, or a writer epoch that shows another instance using the
    /// database with another floor.
    restored: bool,
    lease: Option<NonceLease>,
    /// End of the last nonce range this process used for its writer epoch: a later range must
    /// start at or above it (a database rolled back under a live process hands out used
    /// counters again).
    high_water: u64,
}

/// Seals and opens `managed_payload` protected fields.
pub struct ManagedSealer {
    store: Arc<dyn StateStore>,
    keyring: Arc<Keyring>,
    floor: Option<Arc<NonceFloor>>,
    lease_size: u64,
    writers: Mutex<HashMap<(KeyId, KeyEpoch), WriterState>>,
}

impl std::fmt::Debug for ManagedSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedSealer")
            .field("lease_size", &self.lease_size)
            .finish_non_exhaustive()
    }
}

fn object(logical_id: &LogicalId, path: &FieldPath) -> ObjectRef {
    ObjectRef::Logical {
        logical_id: logical_id.clone(),
        field_path: Some(path.clone()),
    }
}

/// Protected fields of one record, by path.
pub type SealedFields = BTreeMap<FieldPath, SealedEnvelopeWire>;
/// Plaintext protected fields of one record (zeroized on drop).
pub type PlainFields = [(FieldPath, Zeroizing<String>)];
/// One record to seal: its id and plaintext fields.
pub type SealInput<'a> = (&'a LogicalId, &'a PlainFields);

impl ManagedSealer {
    pub fn new(
        store: Arc<dyn StateStore>,
        keyring: Arc<Keyring>,
        floor: Option<Arc<NonceFloor>>,
        lease_size: u64,
    ) -> ManagedSealer {
        ManagedSealer {
            store,
            keyring,
            floor,
            lease_size: lease_size.max(1),
            writers: Mutex::new(HashMap::new()),
        }
    }

    pub fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }

    /// Register a durable writer epoch for every configured key (startup). The new epoch is
    /// appended to the floor file before any nonce of it is used.
    pub async fn register_all(&self) -> Result<(), SecError> {
        for (key_id, epoch) in self.keyring.entries() {
            let mut g = self.writers.lock().await;
            self.register(&mut g, &key_id, epoch).await?;
        }
        Ok(())
    }

    async fn register(
        &self,
        writers: &mut HashMap<(KeyId, KeyEpoch), WriterState>,
        key_id: &KeyId,
        epoch: KeyEpoch,
    ) -> Result<(), SecError> {
        if writers.contains_key(&(key_id.clone(), epoch)) {
            return Ok(());
        }
        let writer_epoch = self.store.register_writer(key_id, epoch).await?;
        if writer_epoch == 0 {
            return Err(SecError::internal());
        }
        let (restored, foreign) = match &self.floor {
            Some(floor) => {
                let previous = floor.max_writer(key_id, epoch);
                floor.record_writer(key_id, epoch, writer_epoch)?;
                (
                    previous.is_some_and(|p| writer_epoch <= p),
                    // Writer epochs registered since this floor's last one were taken by a
                    // process that does not share this floor (another instance): its epochs
                    // are invisible to restore detection here.
                    previous.is_some_and(|p| writer_epoch > p.saturating_add(1)),
                )
            }
            None => (false, false),
        };
        if restored {
            tracing::error!(
                "managed nonce writer epoch is not above the recorded floor: database restore detected; managed writes need a new incarnation"
            );
        }
        if foreign {
            tracing::error!(
                "managed nonce writer epochs were registered by a process that does not share this nonce floor (several instances?); managed writes need a new incarnation"
            );
        }
        writers.insert(
            (key_id.clone(), epoch),
            WriterState {
                writer_epoch,
                restored: restored || foreign,
                lease: None,
                high_water: 0,
            },
        );
        Ok(())
    }

    /// Whether managed writes are blocked by restore detection for any registered key
    /// (coarse; reported by `/readyz` as `managed_writes: false`).
    pub async fn restore_detected(&self) -> bool {
        self.writers.lock().await.values().any(|w| w.restored)
    }

    /// Epoch used for new seals of `manifest`'s key: exactly the signed manifest's
    /// `key_epoch` (a newer configured epoch is adopted only through `rotate_key`, which commits
    /// a new manifest first).
    pub fn seal_epoch(&self, manifest: &SecurityManifest) -> Result<KeyEpoch, SecError> {
        if self
            .keyring
            .get(&manifest.key_id, manifest.key_epoch)
            .is_none()
        {
            return Err(SecError::new(
                ErrorCode::PolicyMismatch,
                "managed key epoch is not configured on this service",
            ));
        }
        Ok(manifest.key_epoch)
    }

    /// Newest configured epoch of `manifest`'s key (the target of `rotate_key`).
    pub fn latest_epoch(&self, manifest: &SecurityManifest) -> Result<KeyEpoch, SecError> {
        self.keyring.latest_epoch(&manifest.key_id).ok_or_else(|| {
            SecError::new(
                ErrorCode::PolicyMismatch,
                "managed key is not configured on this service",
            )
        })
    }

    /// Seal every protected field of the given records (in order) with the latest epoch.
    /// Plaintext is borrowed and never copied outside zeroizing buffers.
    pub async fn seal_records(
        &self,
        manifest: &SecurityManifest,
        records: &[SealInput<'_>],
    ) -> Result<Vec<SealedFields>, SecError> {
        if manifest.profile != Profile::ManagedPayload {
            return Err(SecError::internal());
        }
        let epoch = self.seal_epoch(manifest)?;
        let master = self
            .keyring
            .get(&manifest.key_id, epoch)
            .ok_or_else(SecError::internal)?;
        let max = manifest.limits.max_record_bytes;
        let needed: u64 = records.iter().map(|(_, f)| f.len() as u64).sum();
        if needed == 0 {
            return Ok(records.iter().map(|_| SealedFields::new()).collect());
        }
        let (writer_epoch, counters) = self
            .take_nonces(manifest, &manifest.key_id, epoch, needed)
            .await?;
        // Envelope v3 and the tenant-bound sub-key: a collection id reused by another tenant can
        // neither derive this key nor pass this AAD.
        let ctx = KdfContext::new(
            KdfPurpose::ManagedAead { writer_epoch },
            manifest.collection_id,
            manifest.incarnation_id,
            manifest.key_id.clone(),
            epoch,
        )
        .with_tenant(manifest.tenant_id.clone());
        let key = derive_aead_key(&master, &ctx).map_err(SecError::from)?;
        let mut counters = counters.into_iter();
        let mut out = Vec::with_capacity(records.len());
        for (lid, fields) in records {
            let mut sealed = SealedFields::new();
            for (path, value) in fields.iter() {
                let counter = counters.next().ok_or_else(SecError::internal)?;
                let binding = EnvelopeBinding {
                    profile: Profile::ManagedPayload,
                    collection_id: manifest.collection_id,
                    incarnation_id: manifest.incarnation_id,
                    object: object(lid, path),
                    key_id: manifest.key_id.clone(),
                    key_epoch: epoch,
                    writer_epoch,
                    context_digest: None,
                };
                let env = SealedEnvelope::seal_tenant(
                    &key,
                    binding,
                    manifest.tenant_id.clone(),
                    managed_nonce(writer_epoch, counter),
                    value.as_bytes(),
                    max,
                )
                .map_err(SecError::from)?;
                sealed.insert(path.clone(), env.to_wire());
            }
            out.push(sealed);
        }
        Ok(out)
    }

    /// Reserve `count` counters of this process's writer epoch for `(key_id, epoch)`.
    async fn take_nonces(
        &self,
        manifest: &SecurityManifest,
        key_id: &KeyId,
        epoch: KeyEpoch,
        count: u64,
    ) -> Result<(u32, Vec<u64>), SecError> {
        let mut writers = self.writers.lock().await;
        self.register(&mut writers, key_id, epoch).await?;
        let w = writers
            .get_mut(&(key_id.clone(), epoch))
            .ok_or_else(SecError::internal)?;
        if w.restored
            && !self
                .floor
                .as_ref()
                .is_some_and(|f| f.is_blessed(&manifest.incarnation_id))
        {
            return Err(SecError::new(
                ErrorCode::RecoveryRequired,
                "managed writes are suspended after a database restore; create a new incarnation",
            ));
        }
        let mut out = Vec::with_capacity(count as usize);
        while (out.len() as u64) < count {
            let lease_ok = w.lease.as_ref().is_some_and(|l| l.remaining() > 0);
            if !lease_ok {
                let want = self.lease_size.max(count - out.len() as u64);
                let lease = self
                    .store
                    .reserve_nonces(key_id, epoch, w.writer_epoch, want)
                    .await?;
                if lease.writer_epoch != w.writer_epoch
                    || &lease.key_id != key_id
                    || lease.key_epoch != epoch
                    || lease.next >= lease.end
                {
                    return Err(SecError::internal());
                }
                if lease.next < w.high_water {
                    // The database handed out counters this process already used: it was
                    // restored (or failed over) under the running process.
                    w.restored = true;
                    w.lease = None;
                    tracing::error!(
                        "managed nonce range below one already used: database restore detected under a running process; managed writes need a new incarnation"
                    );
                    return Err(SecError::new(
                        ErrorCode::RecoveryRequired,
                        "managed writes are suspended after a database restore; create a new incarnation",
                    ));
                }
                w.high_water = lease.end;
                w.lease = Some(lease);
            }
            let lease = w.lease.as_mut().ok_or_else(SecError::internal)?;
            while (out.len() as u64) < count {
                let Some(n) = lease.take() else { break };
                let (we, counter) = parse_managed_nonce(&n);
                if we != w.writer_epoch {
                    return Err(SecError::internal());
                }
                out.push(counter);
            }
        }
        Ok((w.writer_epoch, out))
    }

    /// Open one protected field. The envelope must be bound to this collection, incarnation,
    /// record and path, to the manifest's key id and to a configured epoch.
    pub fn open_field(
        &self,
        manifest: &SecurityManifest,
        logical_id: &LogicalId,
        path: &FieldPath,
        wire: &SealedEnvelopeWire,
    ) -> Result<Zeroizing<String>, SecError> {
        let integrity = |m: &'static str| SecError::new(ErrorCode::IntegrityViolation, m);
        if wire.key_id != manifest.key_id {
            return Err(SecError::new(
                ErrorCode::ContextMismatch,
                "envelope bound to a different key",
            ));
        }
        let master = self
            .keyring
            .get(&wire.key_id, wire.key_epoch)
            .ok_or_else(|| {
                SecError::new(
                    ErrorCode::Unavailable,
                    "managed key epoch is not configured on this service",
                )
            })?;
        let max = manifest.limits.max_record_bytes;
        // v3 envelopes must name this tenant; legacy v2 envelopes (sealed before the tenant
        // binding) still open with the tenant-less sub-key.
        let env = SealedEnvelope::from_wire_tenant(
            wire,
            EnvelopeScope {
                profile: Profile::ManagedPayload,
                collection_id: manifest.collection_id,
                incarnation_id: manifest.incarnation_id,
                object: object(logical_id, path),
                context_digest: None,
            },
            &manifest.tenant_id,
            max,
        )
        .map_err(SecError::from)?;
        let (nonce_writer, _) = parse_managed_nonce(&env.nonce);
        if env.binding.writer_epoch == 0 || nonce_writer != env.binding.writer_epoch {
            return Err(integrity("managed nonce does not match writer epoch"));
        }
        let ctx = KdfContext::new(
            KdfPurpose::ManagedAead {
                writer_epoch: env.binding.writer_epoch,
            },
            manifest.collection_id,
            manifest.incarnation_id,
            wire.key_id.clone(),
            wire.key_epoch,
        );
        let ctx = match &env.tenant_id {
            Some(t) => ctx.with_tenant(t.clone()),
            None => ctx,
        };
        let key = derive_aead_key(&master, &ctx).map_err(SecError::from)?;
        let pt = env.open(&key, max).map_err(SecError::from)?;
        let s = std::str::from_utf8(pt.expose())
            .map_err(|_| integrity("protected field is not UTF-8"))?;
        Ok(Zeroizing::new(s.to_owned()))
    }

    /// Open every sealed field of a record.
    pub fn open_record(
        &self,
        manifest: &SecurityManifest,
        logical_id: &LogicalId,
        sealed: &SealedFields,
    ) -> Result<Vec<(FieldPath, Zeroizing<String>)>, SecError> {
        sealed
            .iter()
            .map(|(p, w)| Ok((p.clone(), self.open_field(manifest, logical_id, p, w)?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_protocol::ids::CollectionId;
    use sec_state::conformance::fixtures::{TestSigner, managed_manifest};
    use sec_state::{MemStore, StoreConfig};

    fn setup(
        dir: &tempfile::TempDir,
    ) -> (MemStore, Arc<Keyring>, Arc<NonceFloor>, SecurityManifest) {
        let m = managed_manifest(&TestSigner::service(), CollectionId::new_random()).manifest;
        let keyring = Arc::new(Keyring::new());
        keyring
            .insert(m.key_id.clone(), m.key_epoch, &[7u8; 32])
            .expect("key");
        let floor = Arc::new(NonceFloor::open(&dir.path().join("floor")).expect("floor"));
        (MemStore::new(StoreConfig::default()), keyring, floor, m)
    }

    fn sealer(store: &MemStore, keyring: &Arc<Keyring>, floor: &Arc<NonceFloor>) -> ManagedSealer {
        ManagedSealer::new(
            Arc::new(store.reopen()),
            Arc::clone(keyring),
            Some(Arc::clone(floor)),
            4,
        )
    }

    async fn seal_one(s: &ManagedSealer, m: &SecurityManifest) -> Result<(), SecError> {
        let lid = LogicalId::new("r").expect("lid");
        let fields = [(
            FieldPath::new("body").expect("path"),
            Zeroizing::new("secret".to_owned()),
        )];
        s.seal_records(m, &[(&lid, &fields[..])]).await.map(|_| ())
    }

    /// A database rolled back under a running process hands out counters again: the next
    /// range starts below the high water mark and managed writes stop.
    #[tokio::test]
    async fn rollback_under_a_running_process_stops_managed_writes() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let s = sealer(&store, &keyring, &floor);
        s.register_all().await.expect("register");
        let backup = store.backup().expect("backup");
        // Use up the first range (lease size 4) so the next seal needs a new range.
        for _ in 0..4 {
            seal_one(&s, &m).await.expect("seal");
        }
        assert!(!s.restore_detected().await);
        store.restore(&backup).expect("restore");
        let e = seal_one(&s, &m).await.expect_err("reused counters");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        assert!(s.restore_detected().await, "reported (readiness)");
        // It stays stopped (no retry hands out the same counters).
        let e = seal_one(&s, &m).await.expect_err("still stopped");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
    }

    /// Writer epochs taken by a process that does not share this floor (another instance)
    /// make restore detection blind: managed writes stop. A plain restart does not.
    #[tokio::test]
    async fn foreign_writer_epochs_stop_managed_writes() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let first = sealer(&store, &keyring, &floor);
        seal_one(&first, &m).await.expect("seal");
        drop(first);
        // Restart with the same floor: the next writer epoch is floor + 1.
        let restarted = sealer(&store, &keyring, &floor);
        seal_one(&restarted, &m)
            .await
            .expect("restart keeps writing");
        drop(restarted);
        // Another instance registers a writer epoch this floor never sees.
        store
            .register_writer(&m.key_id, m.key_epoch)
            .await
            .expect("foreign writer");
        let next = sealer(&store, &keyring, &floor);
        let e = seal_one(&next, &m)
            .await
            .expect_err("foreign writer detected");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        assert!(next.restore_detected().await, "reported (readiness)");
    }

    /// A restored database hands out a writer epoch at or below the floor.
    #[tokio::test]
    async fn restored_database_is_detected_at_registration() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let backup = store.backup().expect("backup");
        let first = sealer(&store, &keyring, &floor);
        seal_one(&first, &m).await.expect("seal");
        drop(first);
        store.restore(&backup).expect("restore");
        let next = sealer(&store, &keyring, &floor);
        let e = seal_one(&next, &m).await.expect_err("restore detected");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        assert!(next.restore_detected().await, "reported (readiness)");
    }
}
