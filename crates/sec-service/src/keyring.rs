//! Managed AEAD keys and the service-side sealer of `managed_payload` protected fields
//! (spec §18, design §14, ADR-0007).
//!
//! - The [`Keyring`] maps `(key_id, key_epoch)` to a 32-byte master key loaded from a 0600/0400
//!   file. Keys never reach `Debug`, logs or errors.
//! - The [`ManagedSealer`] seals with the **latest** configured epoch of the manifest's key id
//!   and opens any configured epoch named by an envelope. Nonces are
//!   `u32be(writer_epoch) || u64be(counter)`: a writer epoch per `(key_id, key_epoch)` is
//!   registered durably in the state store on the first seal of the key (processes that never
//!   seal register nothing), strictly above both the database's and the nonce floor's maximum;
//!   counters come only from ranges reserved in the store (offset by a random per-registration
//!   base, so even a writer epoch issued twice does not repeat a nonce), and the sub-key is
//!   `HKDF(master, ManagedAead{writer_epoch}, collection, incarnation, key_id, key_epoch, tenant)`.
//! - Restore detection (design §14(c), [`crate::nonce_floor`]): a database behind the floor,
//!   epochs the floor never recorded, a floor without a record of a key the database has
//!   writers for, or a nonce range below one this process already used suspends the key
//!   durably (`RECOVERY_REQUIRED`). Only incarnations created after the suspension
//!   (`admin reincarnate`) or an operator acknowledgement (`admin nonce-anchor`) seal again.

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
use crate::nonce_floor::{Check, NonceFloor, SuspendReason};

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
    /// Random offset added (mod 2^64) to every counter of this registration. Second line of
    /// defence: if the floor cannot tell that a writer epoch was used before (the floor file
    /// restored together with the database, or lost and acknowledged), two registrations of
    /// the same epoch still use disjoint nonces except with probability about
    /// `(n1 + n2) / 2^64` for `n1`, `n2` seals.
    counter_base: u64,
    /// Floor sequence number right after this writer epoch was recorded: a suspension of the
    /// key recorded at or after it retires the writer epoch.
    registered_at: u64,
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
    /// `false` in processes that must never seal (read-only admin commands): no writer epoch
    /// is ever registered there.
    sealing: bool,
    /// Writer state per key, each behind its own async lock: a lease refill (a database
    /// round trip) for one key never blocks seals under another key.
    writers: std::sync::Mutex<HashMap<(KeyId, KeyEpoch), WriterSlot>>,
}

/// One key's writer state behind its own async lock.
type WriterSlot = Arc<Mutex<Option<WriterState>>>;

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

fn suspended_error(reason: SuspendReason) -> SecError {
    let why = match reason {
        SuspendReason::Restore => "a database restore was detected",
        SuspendReason::Foreign => {
            "writer epochs were registered by a process that does not share this nonce floor"
        }
        SuspendReason::Unanchored => {
            "the nonce floor has no record of this key while the database has writer epochs (lost or new floor file)"
        }
        SuspendReason::RollbackUnderProcess => {
            "the database handed out nonce counters that were already used (restore or failover under a running process)"
        }
    };
    SecError::new(
        ErrorCode::RecoveryRequired,
        format!(
            "managed writes under this key are suspended: {why}; reincarnate the collection or acknowledge with `qdrant-sec admin nonce-anchor`"
        ),
    )
}

/// One key's state after [`ManagedSealer::anchor`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct AnchorReport {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    /// Suspension found before the acknowledgement (`None`: the key was not suspended).
    pub suspended: Option<SuspendReason>,
    /// Writer epoch registered above the floor and the database (`None` without
    /// acknowledgement).
    pub writer_epoch: Option<u32>,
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
            sealing: true,
            writers: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// A sealer that refuses every seal and never registers a writer epoch (processes that
    /// only read or administer state).
    pub fn read_only(store: Arc<dyn StateStore>, keyring: Arc<Keyring>) -> ManagedSealer {
        ManagedSealer {
            sealing: false,
            ..ManagedSealer::new(store, keyring, None, 1)
        }
    }

    pub fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }

    pub fn floor(&self) -> Option<&Arc<NonceFloor>> {
        self.floor.as_ref()
    }

    /// Compare the database with the floor for every configured key and record any anomaly as
    /// a durable suspension (startup; registers nothing).
    pub async fn check_all(&self) -> Result<(), SecError> {
        for (key_id, epoch) in self.keyring.entries() {
            self.check_key(&key_id, epoch).await?;
        }
        Ok(())
    }

    /// Restore detection for one key (design §14(c)): read the database's writer epoch
    /// maximum, take a snapshot of the floor, read the database again, and suspend the key on
    /// an anomaly ([`crate::nonce_floor::KeySnapshot::classify`]: registrations of other
    /// processes racing with the check are not anomalies).
    pub async fn check_key(&self, key_id: &KeyId, epoch: KeyEpoch) -> Result<(), SecError> {
        let Some(floor) = &self.floor else {
            return Ok(());
        };
        let db_before = self
            .store
            .nonce_usage(key_id, epoch)
            .await?
            .max_writer_epoch;
        floor.refresh()?;
        let snapshot = floor.snapshot(key_id, epoch);
        let db_after = self
            .store
            .nonce_usage(key_id, epoch)
            .await?
            .max_writer_epoch;
        if let Check::Anomaly(reason) = snapshot.classify(db_before, db_after) {
            tracing::error!(
                key_id = key_id.as_str(),
                key_epoch = epoch.0,
                ?reason,
                "managed nonce floor check failed; managed writes under this key are suspended"
            );
            floor.suspend(key_id, epoch, reason)?;
        }
        Ok(())
    }

    /// The lock of one key's writer state.
    fn writer_slot(&self, key_id: &KeyId, epoch: KeyEpoch) -> Result<WriterSlot, SecError> {
        let mut map = self.writers.lock().map_err(|_| SecError::internal())?;
        Ok(map
            .entry((key_id.clone(), epoch))
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone())
    }

    /// Register a writer epoch above the floor and the database. The intent is recorded
    /// before the database registration and the epoch after it, before any of its nonces is
    /// used.
    async fn register(
        &self,
        slot: &mut Option<WriterState>,
        key_id: &KeyId,
        epoch: KeyEpoch,
    ) -> Result<(), SecError> {
        let (writer_epoch, registered_at) = match &self.floor {
            Some(floor) => {
                floor.record_intent(key_id, epoch)?;
                let above = floor.max_writer(key_id, epoch).unwrap_or(0);
                // Resolves the intent if this future is dropped before the database answers
                // (request deadline): see `FailedIntentGuard`.
                let guard = FailedIntentGuard {
                    floor,
                    key_id,
                    epoch,
                    armed: true,
                };
                let res = self.store.register_writer_above(key_id, epoch, above).await;
                guard.disarm();
                let w = match res {
                    Ok(w) => w,
                    Err(e) => {
                        self.resolve_failed_intent(floor, key_id, epoch, above)
                            .await;
                        return Err(e);
                    }
                };
                if w <= above {
                    return Err(SecError::internal());
                }
                floor.record_writer(key_id, epoch, w)?;
                (w, floor.seq())
            }
            None => (self.store.register_writer(key_id, epoch).await?, 0),
        };
        if writer_epoch == 0 {
            return Err(SecError::internal());
        }
        let mut base = [0u8; 8];
        sec_crypto::random_bytes(&mut base).map_err(SecError::from)?;
        *slot = Some(WriterState {
            writer_epoch,
            counter_base: u64::from_be_bytes(base),
            registered_at,
            lease: None,
            high_water: 0,
        });
        Ok(())
    }

    /// A registration returned an error: resolve its intent unless it may have registered an
    /// epoch after all. If the database shows no epoch above the floor maximum the
    /// registration asked to exceed, nothing was registered (`intent_failed`). If it shows one,
    /// the outcome is unknown (ours, or another process's in flight) and the intent stays
    /// pending. If the database cannot be read either, the intent is resolved as failed: should
    /// the registration have committed, its unrecorded epoch makes the next check suspend the
    /// key as `foreign` (fail-closed) instead of leaving permanent slack.
    async fn resolve_failed_intent(
        &self,
        floor: &NonceFloor,
        key_id: &KeyId,
        epoch: KeyEpoch,
        above: u32,
    ) {
        match self.store.nonce_usage(key_id, epoch).await {
            Ok(u) if u.max_writer_epoch > above => {
                tracing::warn!(
                    key_id = key_id.as_str(),
                    key_epoch = epoch.0,
                    "writer registration failed with an unknown outcome; its floor intent stays pending"
                );
            }
            _ => {
                if floor.record_intent_failed(key_id, epoch).is_err() {
                    tracing::error!(
                        key_id = key_id.as_str(),
                        key_epoch = epoch.0,
                        "cannot record a failed writer registration in the nonce floor"
                    );
                }
            }
        }
    }

    /// Whether managed writes are suspended for any configured key (coarse; reported by
    /// `/readyz` as `managed_writes: false`).
    pub async fn restore_detected(&self) -> bool {
        let Some(floor) = &self.floor else {
            return false;
        };
        if floor.refresh().is_err() {
            return true;
        }
        self.keyring
            .entries()
            .iter()
            .any(|(k, e)| floor.suspension(k, *e).is_some())
    }

    /// `admin nonce-anchor`: report every configured key's suspension and, with
    /// `acknowledge`, lift it: a writer epoch above the floor and the database is registered
    /// first (so the database is no longer behind the floor), then the anchor is recorded.
    pub async fn anchor(&self, acknowledge: bool) -> Result<Vec<AnchorReport>, SecError> {
        let floor = self.floor.as_ref().ok_or_else(|| {
            SecError::new(ErrorCode::Unavailable, "nonce_floor_path is not configured")
        })?;
        if !self.sealing {
            return Err(SecError::internal());
        }
        let mut out = Vec::new();
        for (key_id, epoch) in self.keyring.entries() {
            let slot = self.writer_slot(&key_id, epoch)?;
            let mut slot = slot.lock().await;
            self.check_key(&key_id, epoch).await?;
            let suspended = floor.suspension(&key_id, epoch);
            let mut writer_epoch = None;
            if acknowledge && suspended.is_some() {
                *slot = None;
                self.register(&mut slot, &key_id, epoch).await?;
                writer_epoch = slot.as_ref().map(|w| w.writer_epoch);
                floor.anchor(&key_id, epoch)?;
                tracing::warn!(
                    key_id = key_id.as_str(),
                    key_epoch = epoch.0,
                    "managed nonce suspension acknowledged by the operator"
                );
            }
            out.push(AnchorReport {
                key_id,
                key_epoch: epoch,
                suspended,
                writer_epoch,
            });
        }
        Ok(out)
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

    /// Reserve `count` counters of this process's writer epoch for `(key_id, epoch)` (already
    /// offset by the registration's random counter base).
    ///
    /// The floor is re-read first (an admin command may have suspended, blessed or anchored
    /// since), a suspension recorded after this process's registration retires its writer
    /// epoch (also once anchored), and the writer epoch is registered lazily on the first seal
    /// of the key.
    async fn take_nonces(
        &self,
        manifest: &SecurityManifest,
        key_id: &KeyId,
        epoch: KeyEpoch,
        count: u64,
    ) -> Result<(u32, Vec<u64>), SecError> {
        if !self.sealing {
            return Err(SecError::new(
                ErrorCode::Unavailable,
                "this process does not seal managed fields",
            ));
        }
        let slot = self.writer_slot(key_id, epoch)?;
        let mut slot = slot.lock().await;
        if let Some(floor) = &self.floor {
            floor.refresh()?;
            if slot
                .as_ref()
                .is_some_and(|w| floor.suspended_since(key_id, epoch, w.registered_at))
            {
                *slot = None;
            }
            if slot.is_none() {
                self.check_key(key_id, epoch).await?;
            }
            if !floor.may_seal(key_id, epoch, &manifest.incarnation_id) {
                let reason = floor
                    .suspension(key_id, epoch)
                    .unwrap_or(SuspendReason::Restore);
                return Err(suspended_error(reason));
            }
        }
        if slot.is_none() {
            self.register(&mut slot, key_id, epoch).await?;
        }
        let w = slot.as_mut().ok_or_else(SecError::internal)?;
        let mut out = Vec::with_capacity(count as usize);
        let mut rolled_back = false;
        while (out.len() as u64) < count {
            let lease_ok = w.lease.as_ref().is_some_and(|l| l.remaining() > 0);
            if !lease_ok {
                let want = self.lease_size.max(count - out.len() as u64);
                let lease = match self
                    .store
                    .reserve_nonces(key_id, epoch, w.writer_epoch, want)
                    .await
                {
                    Ok(lease) => lease,
                    // The database has no record of this process's writer epoch: it was
                    // restored to before the registration under the running process.
                    Err(e) if sec_state::is_unknown_nonce_writer(&e) => {
                        rolled_back = true;
                        break;
                    }
                    Err(e) => return Err(e),
                };
                if lease.writer_epoch != w.writer_epoch
                    || &lease.key_id != key_id
                    || lease.key_epoch != epoch
                    || lease.next >= lease.end
                {
                    return Err(SecError::internal());
                }
                if lease.next < w.high_water {
                    rolled_back = true;
                    break;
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
                out.push(w.counter_base.wrapping_add(counter));
            }
        }
        let writer_epoch = w.writer_epoch;
        if rolled_back {
            // The database handed out counters this process already used, or lost its writer
            // epoch: it was restored (or failed over) under the running process. The writer
            // epoch is retired and the key suspended durably.
            *slot = None;
            tracing::error!(
                key_id = key_id.as_str(),
                key_epoch = epoch.0,
                "managed nonce range below one already used, or writer epoch unknown to the database: database restore detected under a running process; managed writes under this key are suspended"
            );
            if let Some(floor) = &self.floor {
                floor.suspend(key_id, epoch, SuspendReason::RollbackUnderProcess)?;
            }
            return Err(suspended_error(SuspendReason::RollbackUnderProcess));
        }
        Ok((writer_epoch, out))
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
        // Only v3 envelopes bound to this tenant: managed fields were never sealed without the
        // tenant binding in v2, so a tenant-less envelope is refused.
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
        let tenant = env
            .tenant_id
            .clone()
            .ok_or_else(|| integrity("managed envelope without a tenant binding"))?;
        let ctx = KdfContext::new(
            KdfPurpose::ManagedAead {
                writer_epoch: env.binding.writer_epoch,
            },
            manifest.collection_id,
            manifest.incarnation_id,
            wire.key_id.clone(),
            wire.key_epoch,
        )
        .with_tenant(tenant);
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

/// Resolves a floor intent (`intent_failed`) when a writer registration is dropped before the
/// database answered (the request future was cancelled, e.g. by `limits.request_timeout_ms`).
/// The outcome is unknown; resolving it as failed keeps the foreign-writer slack bounded, and
/// an epoch that did commit is then unrecorded, which suspends the key at the next check
/// (fail-closed).
struct FailedIntentGuard<'a> {
    floor: &'a NonceFloor,
    key_id: &'a KeyId,
    epoch: KeyEpoch,
    armed: bool,
}

impl FailedIntentGuard<'_> {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for FailedIntentGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && self
                .floor
                .record_intent_failed(self.key_id, self.epoch)
                .is_err()
        {
            tracing::error!(
                key_id = self.key_id.as_str(),
                key_epoch = self.epoch.0,
                "cannot record a cancelled writer registration in the nonce floor"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_protocol::ids::{CollectionId, IncarnationId};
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

    /// A new process: its own floor instance over the same file, startup check included.
    async fn start(
        dir: &tempfile::TempDir,
        store: &MemStore,
        keyring: &Arc<Keyring>,
    ) -> ManagedSealer {
        let floor = Arc::new(NonceFloor::open(&dir.path().join("floor")).expect("floor"));
        let s = sealer(store, keyring, &floor);
        s.check_all().await.expect("startup check");
        s
    }

    async fn seal_env(
        s: &ManagedSealer,
        m: &SecurityManifest,
    ) -> Result<SealedEnvelopeWire, SecError> {
        let lid = LogicalId::new("r").expect("lid");
        let path = FieldPath::new("body").expect("path");
        let fields = [(path.clone(), Zeroizing::new("secret".to_owned()))];
        let mut out = s.seal_records(m, &[(&lid, &fields[..])]).await?;
        out.pop()
            .and_then(|mut f| f.remove(&path))
            .ok_or_else(SecError::internal)
    }

    async fn seal_one(s: &ManagedSealer, m: &SecurityManifest) -> Result<(), SecError> {
        seal_env(s, m).await.map(|_| ())
    }

    fn reincarnated(m: &SecurityManifest, inc: IncarnationId) -> SecurityManifest {
        let mut n = m.clone();
        n.incarnation_id = inc;
        n
    }

    /// Writer state is locked per key: while one key's state is busy (a lease refill waiting
    /// on the database), seals under another key proceed.
    #[tokio::test]
    async fn busy_key_does_not_block_other_keys() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let mut other = m.clone();
        other.key_id = KeyId::new("svc/other").expect("key id");
        keyring
            .insert(other.key_id.clone(), other.key_epoch, &[8u8; 32])
            .expect("key");
        let s = sealer(&store, &keyring, &floor);
        let busy = s.writer_slot(&m.key_id, m.key_epoch).expect("slot");
        let _held = busy.lock().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), seal_one(&s, &other))
            .await
            .expect("not blocked by the other key")
            .expect("seal");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), seal_one(&s, &m))
                .await
                .is_err(),
            "the busy key itself still serializes"
        );
    }

    /// A database rolled back under a running process hands out counters again: the next
    /// range starts below the high water mark and managed writes stop, durably.
    #[tokio::test]
    async fn rollback_under_a_running_process_stops_managed_writes() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let s = sealer(&store, &keyring, &floor);
        seal_one(&s, &m).await.expect("seal");
        let backup = store.backup().expect("backup");
        // Use up the first range (lease size 4) and part of the second.
        for _ in 0..4 {
            seal_one(&s, &m).await.expect("seal");
        }
        assert!(!s.restore_detected().await);
        store.restore(&backup).expect("restore");
        let mut stopped = None;
        for _ in 0..8 {
            if let Err(e) = seal_one(&s, &m).await {
                stopped = Some(e);
                break;
            }
        }
        let e = stopped.expect("reused counters detected");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        assert!(s.restore_detected().await, "reported (readiness)");
        let e = seal_one(&s, &m).await.expect_err("still stopped");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        // Durable: a restarted process stays stopped too.
        let next = start(&dir, &store, &keyring).await;
        let e = seal_one(&next, &m).await.expect_err("durable");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
    }

    /// A database restored to before this process registered its writer epoch no longer knows
    /// it: the next lease refill is a restore under a running process (suspended, reported by
    /// readiness), not an `INVALID_ARGUMENT` on every managed write until a restart.
    #[tokio::test]
    async fn lost_writer_under_a_running_process_stops_managed_writes() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let backup = store.backup().expect("backup");
        let s = sealer(&store, &keyring, &floor);
        // Use up the first lease (size 4).
        for _ in 0..4 {
            seal_one(&s, &m).await.expect("seal");
        }
        store.restore(&backup).expect("restore");
        let e = seal_one(&s, &m).await.expect_err("writer lost");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        assert!(s.restore_detected().await, "reported (readiness)");
        assert_eq!(
            floor.suspension(&m.key_id, m.key_epoch),
            Some(SuspendReason::RollbackUnderProcess)
        );
    }

    /// `admin nonce-anchor --acknowledge-suspension` records the suspension and the anchor
    /// moments apart. A running process that did not seal in between still retires the writer
    /// epoch it registered before the suspension instead of sealing on under it.
    #[tokio::test]
    async fn acknowledged_suspension_retires_the_running_writer_epoch() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let backup = store.backup().expect("backup");
        let s = sealer(&store, &keyring, &floor);
        let a = seal_env(&s, &m).await.expect("seal");
        store.restore(&backup).expect("restore");
        // The admin command: startup check (suspends: restore), then the acknowledgement.
        let admin = start(&dir, &store, &keyring).await;
        let report = admin.anchor(true).await.expect("anchor");
        assert_eq!(report[0].suspended, Some(SuspendReason::Restore));
        let anchored = report[0].writer_epoch.expect("admin writer epoch");
        drop(admin);
        for _ in 0..6 {
            let b = seal_env(&s, &m).await.expect("seal after anchor");
            assert_ne!(b.writer_epoch, a.writer_epoch, "old writer epoch kept");
            assert!(b.writer_epoch > anchored);
        }
        assert!(!s.restore_detected().await);
    }

    /// Writer epochs taken by a process that does not share this floor (another instance)
    /// make restore detection blind: managed writes stop. A plain restart does not.
    #[tokio::test]
    async fn foreign_writer_epochs_stop_managed_writes() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let first = start(&dir, &store, &keyring).await;
        seal_one(&first, &m).await.expect("seal");
        drop(first);
        let restarted = start(&dir, &store, &keyring).await;
        seal_one(&restarted, &m)
            .await
            .expect("restart keeps writing");
        drop(restarted);
        // Another instance registers a writer epoch this floor never sees.
        store
            .register_writer(&m.key_id, m.key_epoch)
            .await
            .expect("foreign writer");
        let next = start(&dir, &store, &keyring).await;
        assert!(next.restore_detected().await, "reported at startup");
        let e = seal_one(&next, &m)
            .await
            .expect_err("foreign writer detected");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
    }

    /// A restored database hands out a writer epoch at or below the floor.
    #[tokio::test]
    async fn restored_database_is_detected_at_startup() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let backup = store.backup().expect("backup");
        let first = start(&dir, &store, &keyring).await;
        seal_one(&first, &m).await.expect("seal");
        drop(first);
        store.restore(&backup).expect("restore");
        let next = start(&dir, &store, &keyring).await;
        assert!(next.restore_detected().await, "reported (readiness)");
        let e = seal_one(&next, &m).await.expect_err("restore detected");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        // Restarts never lift the suspension (they used to, once the database's writer epoch
        // climbed past the floor).
        for _ in 0..4 {
            let again = start(&dir, &store, &keyring).await;
            let e = seal_one(&again, &m).await.expect_err("still suspended");
            assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        }
    }

    /// The review's scenario: restore, reincarnate, write, restore the same backup again,
    /// reincarnate again with the same identity (as the old deterministic derivation did).
    /// No (sub-key, nonce) pair is ever used twice: the second timeline gets a writer epoch
    /// above everything the first used, and the first blessing does not survive the second
    /// restore.
    #[tokio::test]
    async fn double_restore_never_reuses_a_nonce() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let backup = store.backup().expect("backup");
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let s = start(&dir, &store, &keyring).await;
            let env = seal_env(&s, &m).await.expect("seal");
            assert!(seen.insert((m.incarnation_id, env.writer_epoch, env.nonce)));
        }
        let reborn = IncarnationId::new_random();
        let m2 = reincarnated(&m, reborn);
        for round in 0..2 {
            store.restore(&backup).expect("restore");
            let s = start(&dir, &store, &keyring).await;
            let e = seal_env(&s, &m2)
                .await
                .expect_err("blessing from before the restore");
            assert_eq!(e.code, ErrorCode::RecoveryRequired, "round {round}: {e:?}");
            s.floor()
                .expect("floor")
                .bless(reborn, None)
                .expect("bless");
            for _ in 0..2 {
                let env = seal_env(&s, &m2).await.expect("reincarnated seal");
                assert!(
                    seen.insert((reborn, env.writer_epoch, env.nonce.clone())),
                    "round {round}: nonce reused under the same sub-key: writer {} nonce {:?}",
                    env.writer_epoch,
                    env.nonce
                );
            }
            let e = seal_env(&s, &m).await.expect_err("old incarnation");
            assert_eq!(e.code, ErrorCode::RecoveryRequired);
        }
    }

    /// A lost (empty) floor while the database has writer epochs fails closed until the
    /// operator acknowledges; the acknowledgement registers a writer epoch above the
    /// database's maximum.
    #[tokio::test]
    async fn lost_floor_fails_closed_until_anchored() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let first = start(&dir, &store, &keyring).await;
        let a = seal_env(&first, &m).await.expect("seal");
        drop(first);
        std::fs::remove_file(dir.path().join("floor")).expect("lose floor");
        let next = start(&dir, &store, &keyring).await;
        assert!(next.restore_detected().await);
        let e = seal_env(&next, &m).await.expect_err("unanchored");
        assert_eq!(e.code, ErrorCode::RecoveryRequired, "{e:?}");
        assert!(e.message.contains("no record"), "{}", e.message);
        let report = next.anchor(false).await.expect("status");
        assert_eq!(report[0].suspended, Some(SuspendReason::Unanchored));
        assert_eq!(report[0].writer_epoch, None, "dry run");
        let e = seal_env(&next, &m).await.expect_err("still suspended");
        assert_eq!(e.code, ErrorCode::RecoveryRequired);
        let report = next.anchor(true).await.expect("anchor");
        assert!(report[0].writer_epoch.is_some_and(|w| w > a.writer_epoch));
        assert!(!next.restore_detected().await);
        let b = seal_env(&next, &m).await.expect("seal after anchor");
        assert!(b.writer_epoch > a.writer_epoch);
    }

    /// The floor file restored together with the database (one snapshot of both): the floor
    /// cannot see the restore and the same writer epoch is issued again. The random counter
    /// base keeps the nonces apart (they used to be identical: same sub-key, same nonce).
    #[tokio::test]
    async fn snapshot_restore_of_floor_and_database_never_repeats_a_nonce() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let first = start(&dir, &store, &keyring).await;
        seal_one(&first, &m).await.expect("seal");
        drop(first);
        let backup = store.backup().expect("backup");
        let floor_copy = std::fs::read(dir.path().join("floor")).expect("floor copy");
        let a = seal_env(&start(&dir, &store, &keyring).await, &m)
            .await
            .expect("seal a");
        store.restore(&backup).expect("restore");
        std::fs::write(dir.path().join("floor"), &floor_copy).expect("restore floor");
        let next = start(&dir, &store, &keyring).await;
        assert!(
            !next.restore_detected().await,
            "consistent snapshot: undetectable"
        );
        let b = seal_env(&next, &m).await.expect("seal b");
        assert_eq!(
            a.writer_epoch, b.writer_epoch,
            "same writer epoch issued twice"
        );
        assert_ne!(a.nonce, b.nonce, "nonce reused under the same sub-key");
        assert_eq!(
            &*next
                .open_field(
                    &m,
                    &LogicalId::new("r").expect("lid"),
                    &FieldPath::new("body").expect("path"),
                    &b
                )
                .expect("open"),
            "secret"
        );
    }

    /// A lost floor and a restored database, acknowledged by the operator: the acknowledged
    /// writer epoch can be one the lost timeline used, but no nonce repeats.
    #[tokio::test]
    async fn lost_floor_and_restore_acknowledged_never_repeats_a_nonce() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let mut used = std::collections::BTreeSet::new();
        let mut backup = None;
        for _ in 0..3 {
            let s = start(&dir, &store, &keyring).await;
            let e = seal_env(&s, &m).await.expect("seal");
            used.insert((e.writer_epoch, e.nonce));
            backup.get_or_insert_with(|| store.backup().expect("backup"));
        }
        store.restore(&backup.expect("backup")).expect("restore");
        std::fs::remove_file(dir.path().join("floor")).expect("lose floor");
        let next = start(&dir, &store, &keyring).await;
        assert!(seal_one(&next, &m).await.is_err(), "fails closed");
        next.anchor(true).await.expect("acknowledge");
        for _ in 0..3 {
            let e = seal_env(&next, &m).await.expect("seal");
            assert!(used.insert((e.writer_epoch, e.nonce)), "nonce reused");
        }
    }

    /// A registration of another process racing with the check (database commit before the
    /// floor record, floor record before the second database read) is no anomaly.
    #[tokio::test]
    async fn concurrent_registration_is_not_an_anomaly() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let s = start(&dir, &store, &keyring).await;
        seal_one(&s, &m).await.expect("seal");
        let floor = s.floor().expect("floor").clone();
        let (k, e) = (m.key_id.clone(), m.key_epoch);
        // Another process: intent, database commit (not yet recorded).
        let other = NonceFloor::open(&dir.path().join("floor")).expect("floor");
        other.record_intent(&k, e).expect("intent");
        let w = store.register_writer_above(&k, e, 1).await.expect("db");
        // This process's check: first database read sees the new epoch...
        let before = store
            .nonce_usage(&k, e)
            .await
            .expect("usage")
            .max_writer_epoch;
        // ...the other process records it before the snapshot of a third registration's check.
        other.record_writer(&k, e, w).expect("writer");
        other.record_intent(&k, e).expect("intent 2");
        floor.refresh().expect("refresh");
        let snap = floor.snapshot(&k, e);
        let w2 = store.register_writer_above(&k, e, w).await.expect("db 2");
        other.record_writer(&k, e, w2).expect("writer 2");
        let after = store
            .nonce_usage(&k, e)
            .await
            .expect("usage")
            .max_writer_epoch;
        assert_eq!(snap.classify(before, after), Check::Consistent);
        // Reading the database only before the snapshot made this look like a restore.
        let mid = NonceFloor::open(&dir.path().join("floor")).expect("floor");
        let old_style = mid.snapshot(&k, e).classify(before, before);
        assert_eq!(old_style, Check::Anomaly(SuspendReason::Restore));
        s.check_all().await.expect("check");
        assert!(!s.restore_detected().await);
    }

    /// Blessings and anchors written by another process (the admin CLI) reach a running
    /// service without a restart.
    #[tokio::test]
    async fn admin_floor_changes_reach_a_running_service() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let first = start(&dir, &store, &keyring).await;
        let backup = store.backup().expect("backup");
        seal_one(&first, &m).await.expect("seal");
        drop(first);
        store.restore(&backup).expect("restore");
        let service = start(&dir, &store, &keyring).await;
        let admin = start(&dir, &store, &keyring).await;
        let reborn = IncarnationId::new_random();
        let m2 = reincarnated(&m, reborn);
        assert!(seal_one(&service, &m2).await.is_err());
        admin
            .floor()
            .expect("floor")
            .bless(reborn, None)
            .expect("bless");
        seal_one(&admin, &m2).await.expect("admin seals the copy");
        seal_one(&service, &m2)
            .await
            .expect("the running service sees the blessing");
        assert!(seal_one(&service, &m).await.is_err());
        admin.anchor(true).await.expect("anchor");
        seal_one(&service, &m)
            .await
            .expect("the running service sees the anchor");
    }

    /// Processes that never seal register no writer epoch, and a registration whose floor
    /// record was lost (crash between the database commit and the append) is not mistaken for
    /// a foreign writer.
    #[tokio::test]
    async fn no_spurious_foreign_writer() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, _floor, m) = setup(&dir);
        let s = start(&dir, &store, &keyring).await;
        seal_one(&s, &m).await.expect("seal");
        drop(s);
        for _ in 0..3 {
            let idle = start(&dir, &store, &keyring).await;
            drop(idle);
            let ro = ManagedSealer::read_only(Arc::new(store.reopen()), Arc::clone(&keyring));
            assert_eq!(
                seal_one(&ro, &m).await.expect_err("read-only").code,
                ErrorCode::Unavailable
            );
        }
        let u = store
            .nonce_usage(&m.key_id, m.key_epoch)
            .await
            .expect("usage");
        assert_eq!(u.max_writer_epoch, 1, "only the sealing process registered");
        // Crash after the database registration, before the floor record.
        let floor = NonceFloor::open(&dir.path().join("floor")).expect("floor");
        floor.record_intent(&m.key_id, m.key_epoch).expect("intent");
        store
            .register_writer_above(&m.key_id, m.key_epoch, 1)
            .await
            .expect("db");
        let next = start(&dir, &store, &keyring).await;
        assert!(!next.restore_detected().await);
        seal_one(&next, &m).await.expect("no foreign writer");
    }

    /// A registration that fails without registering anything resolves its floor intent, and
    /// so does one cancelled before the database answered: neither leaves permanent slack in
    /// the foreign-writer check (before the fix each left one pending intent for good).
    #[tokio::test]
    async fn failed_or_cancelled_registration_resolves_its_intent() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let s = sealer(&store, &keyring, &floor);
        let (k, e) = (m.key_id.clone(), m.key_epoch);
        // A floor maximum of u32::MAX makes the store refuse the registration (no epoch above
        // it) without registering anything.
        floor.record_intent(&k, e).expect("intent");
        floor.record_writer(&k, e, u32::MAX).expect("writer");
        let mut slot = None;
        let err = s.register(&mut slot, &k, e).await.expect_err("exhausted");
        assert_eq!(err.code, ErrorCode::BudgetExceeded);
        assert_eq!(
            floor.pending_intents(&k, e),
            0,
            "the failed intent is resolved"
        );
        // Cancellation: the guard alone (the future was dropped mid-registration).
        floor.record_intent(&k, e).expect("intent");
        drop(FailedIntentGuard {
            floor: &floor,
            key_id: &k,
            epoch: e,
            armed: true,
        });
        assert_eq!(
            floor.pending_intents(&k, e),
            0,
            "the cancelled intent is resolved"
        );
        floor.record_intent(&k, e).expect("intent");
        FailedIntentGuard {
            floor: &floor,
            key_id: &k,
            epoch: e,
            armed: true,
        }
        .disarm();
        assert_eq!(
            floor.pending_intents(&k, e),
            1,
            "a disarmed guard leaves it"
        );
    }

    /// The managed open path accepts only tenant-bound v3 envelopes.
    #[tokio::test]
    async fn tenantless_v2_envelope_is_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let (store, keyring, floor, m) = setup(&dir);
        let s = sealer(&store, &keyring, &floor);
        let lid = LogicalId::new("r").expect("lid");
        let path = FieldPath::new("body").expect("path");
        let ctx = KdfContext::new(
            KdfPurpose::ManagedAead { writer_epoch: 9 },
            m.collection_id,
            m.incarnation_id,
            m.key_id.clone(),
            m.key_epoch,
        );
        let master = keyring.get(&m.key_id, m.key_epoch).expect("key");
        let key = derive_aead_key(&master, &ctx).expect("subkey");
        let env = SealedEnvelope::seal(
            &key,
            EnvelopeBinding {
                profile: Profile::ManagedPayload,
                collection_id: m.collection_id,
                incarnation_id: m.incarnation_id,
                object: object(&lid, &path),
                key_id: m.key_id.clone(),
                key_epoch: m.key_epoch,
                writer_epoch: 9,
                context_digest: None,
            },
            managed_nonce(9, 0),
            b"old",
            64,
        )
        .expect("seal v2");
        assert!(s.open_field(&m, &lid, &path, &env.to_wire()).is_err());
        let v3 = seal_env(&s, &m).await.expect("seal");
        assert_eq!(
            &*s.open_field(&m, &lid, &path, &v3).expect("open v3"),
            "secret"
        );
    }
}
