//! Server-managed AEAD nonces (design doc §3, §14; spec §4.4, §17).
//!
//! ```text
//! nonce   = u32be(writer_epoch) || u64be(counter)                     (12 bytes)
//! sub-key = HKDF(master, KdfContext{ purpose: ManagedAead{writer_epoch}, collection,
//!                                    incarnation, key_id, key_epoch })
//! ```
//!
//! A writer epoch is allocated durably (and monotonically) on every process start or restore;
//! a writer only encrypts with counters from a reserved [`NonceLease`]. Different writer
//! epochs use different sub-keys *and* different nonce prefixes. Total usage per
//! `(key_id, key_epoch)` across all writers is bounded by the allocator (default `2^32`).
//! `sec-crypto` defines the contract and an in-memory allocator for tests; `sec-state`
//! provides the durable implementation.

use std::collections::HashMap;
use std::sync::Mutex;

use sec_protocol::ids::{KeyEpoch, KeyId};
use sec_protocol::{ErrorCode, SecError};

use crate::aead::Nonce;

// Test-only reference model (`ManagedAead`).
#[cfg(test)]
use crate::aead::AeadKey;
#[cfg(test)]
use crate::envelope::{EnvelopeBinding, ObjectRef, SealedEnvelope};
#[cfg(test)]
use crate::kdf::{KdfContext, KdfPurpose, derive_aead_key};
#[cfg(test)]
use crate::{CryptoError, Result, SecretBytes, SecretKey32};
#[cfg(test)]
use sec_protocol::Digest32;
#[cfg(test)]
use sec_protocol::ids::{CollectionId, IncarnationId};
#[cfg(test)]
use sec_protocol::profile::Profile;
#[cfg(test)]
use std::sync::Arc;

/// Default total managed-AEAD invocation limit per `(key_id, key_epoch)`.
pub const DEFAULT_MANAGED_KEY_LIMIT: u64 = 1u64 << 32;

/// `writer_epoch (u32be) || counter (u64be)`.
pub fn managed_nonce(writer_epoch: u32, counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&writer_epoch.to_be_bytes());
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce(n)
}

/// Split a managed nonce into `(writer_epoch, counter)`.
pub fn parse_managed_nonce(nonce: &Nonce) -> (u32, u64) {
    let we = u32::from_be_bytes(nonce.0[..4].try_into().expect("4 bytes"));
    let ctr = u64::from_be_bytes(nonce.0[4..].try_into().expect("8 bytes"));
    (we, ctr)
}

/// A durably reserved counter range `[next, end)` of one writer epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonceLease {
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub writer_epoch: u32,
    pub next: u64,
    pub end: u64,
}

impl NonceLease {
    pub fn remaining(&self) -> u64 {
        self.end.saturating_sub(self.next)
    }

    /// Take the next nonce; `None` once exhausted (never wraps).
    pub fn take(&mut self) -> Option<Nonce> {
        if self.next >= self.end {
            return None;
        }
        let n = managed_nonce(self.writer_epoch, self.next);
        self.next += 1;
        Some(n)
    }
}

/// Durable nonce range allocator. Implementations must guarantee that no `(key_id,
/// key_epoch, writer_epoch, counter)` is ever handed out twice — including across restarts —
/// and that the total count per `(key_id, key_epoch)` stays within the key's limit
/// (`BUDGET_EXCEEDED` otherwise).
pub trait NonceAllocator: Send + Sync {
    fn allocate(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        count: u64,
    ) -> Result<NonceLease, SecError>;
}

/// Active writer of one key in the in-memory allocator.
#[derive(Debug, Clone, Copy)]
struct Writer {
    writer_epoch: u32,
    next_counter: u64,
}

#[derive(Debug, Default)]
struct MemState {
    /// Durable part: total reserved counters per key (all writers).
    totals: HashMap<(KeyId, KeyEpoch), u64>,
    /// Durable part: highest writer epoch ever issued per key.
    max_writer: HashMap<(KeyId, KeyEpoch), u32>,
    /// Process-local part: the current writer per key (lost on restart).
    writers: HashMap<(KeyId, KeyEpoch), Writer>,
}

/// In-memory allocator for tests. [`MemNonceAllocator::restart`] simulates a process restart:
/// every key gets a fresh writer epoch on its next allocation; usage totals are kept.
#[derive(Debug)]
pub struct MemNonceAllocator {
    limit: u64,
    state: Mutex<MemState>,
}

impl MemNonceAllocator {
    pub fn new() -> Self {
        Self::with_limit(DEFAULT_MANAGED_KEY_LIMIT)
    }

    pub fn with_limit(limit: u64) -> Self {
        MemNonceAllocator {
            limit,
            state: Mutex::new(MemState::default()),
        }
    }

    pub fn restart(&self) {
        let mut st = self.state.lock().expect("nonce allocator poisoned");
        st.writers.clear();
    }

    /// Total counters reserved for a key (all writers).
    pub fn used(&self, key_id: &KeyId, key_epoch: KeyEpoch) -> u64 {
        let st = self.state.lock().expect("nonce allocator poisoned");
        st.totals
            .get(&(key_id.clone(), key_epoch))
            .copied()
            .unwrap_or(0)
    }
}

impl Default for MemNonceAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceAllocator for MemNonceAllocator {
    fn allocate(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        count: u64,
    ) -> Result<NonceLease, SecError> {
        if count == 0 {
            return Err(SecError::invalid("nonce lease must be non-empty"));
        }
        let mut st = self.state.lock().map_err(|_| SecError::internal())?;
        let k = (key_id.clone(), key_epoch);
        let total = st.totals.get(&k).copied().unwrap_or(0);
        if count > self.limit.saturating_sub(total) {
            return Err(SecError::new(
                ErrorCode::BudgetExceeded,
                "managed key usage budget exhausted",
            ));
        }
        let writer = match st.writers.get(&k) {
            Some(w) => *w,
            None => {
                let we = st
                    .max_writer
                    .get(&k)
                    .copied()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| {
                        SecError::new(ErrorCode::BudgetExceeded, "writer epochs exhausted")
                    })?;
                st.max_writer.insert(k.clone(), we);
                Writer {
                    writer_epoch: we,
                    next_counter: 0,
                }
            }
        };
        let next = writer.next_counter;
        let end = next
            .checked_add(count)
            .ok_or_else(|| SecError::new(ErrorCode::BudgetExceeded, "nonce counter exhausted"))?;
        st.writers.insert(
            k.clone(),
            Writer {
                writer_epoch: writer.writer_epoch,
                next_counter: end,
            },
        );
        st.totals.insert(k, total + count);
        Ok(NonceLease {
            key_id: key_id.clone(),
            key_epoch,
            writer_epoch: writer.writer_epoch,
            next,
            end,
        })
    }
}

/// Identity of one managed data key.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedKeyScope {
    pub profile: Profile,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
}

#[cfg(test)]
struct ActiveLease {
    lease: NonceLease,
    key: AeadKey,
}

/// Reference model of managed AEAD (tenant-less envelope v2): per-writer sub-keys + leased
/// counter nonces. **Test-only**: it exercises the allocator contract; the service seals with
/// `sec-service`'s `ManagedSealer` (tenant-bound envelope v3), and no shipped code can seal a
/// tenant-less managed envelope.
///
/// `seal` never wraps a counter: when the current lease is exhausted it requests a new one
/// from the allocator (and fails with the allocator's error, e.g. `BUDGET_EXCEEDED`, if none
/// is granted). A new lease must belong to the same key and must not go backwards within a
/// writer epoch.
#[cfg(test)]
pub struct ManagedAead {
    master: SecretKey32,
    scope: ManagedKeyScope,
    allocator: Arc<dyn NonceAllocator>,
    lease_size: u64,
    active: Mutex<Option<ActiveLease>>,
}

#[cfg(test)]
impl std::fmt::Debug for ManagedAead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedAead")
            .field("scope", &self.scope)
            .field("lease_size", &self.lease_size)
            .field("master", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
impl ManagedAead {
    pub fn new(
        master: SecretKey32,
        scope: ManagedKeyScope,
        allocator: Arc<dyn NonceAllocator>,
        lease_size: u64,
    ) -> Result<Self> {
        if lease_size == 0 {
            return Err(CryptoError::InvalidInput("lease size must be positive"));
        }
        Ok(ManagedAead {
            master,
            scope,
            allocator,
            lease_size,
            active: Mutex::new(None),
        })
    }

    pub fn scope(&self) -> &ManagedKeyScope {
        &self.scope
    }

    fn subkey(&self, writer_epoch: u32) -> Result<AeadKey> {
        let ctx = KdfContext::new(
            KdfPurpose::ManagedAead { writer_epoch },
            self.scope.collection_id,
            self.scope.incarnation_id,
            self.scope.key_id.clone(),
            self.scope.key_epoch,
        );
        derive_aead_key(&self.master, &ctx)
    }

    fn next_nonce(&self) -> Result<(u32, Nonce, AeadKey), SecError> {
        let mut guard = self.active.lock().map_err(|_| SecError::internal())?;
        if let Some(active) = guard.as_mut()
            && let Some(n) = active.lease.take()
        {
            return Ok((active.lease.writer_epoch, n, active.key.clone()));
        }
        let lease =
            self.allocator
                .allocate(&self.scope.key_id, self.scope.key_epoch, self.lease_size)?;
        if lease.key_id != self.scope.key_id
            || lease.key_epoch != self.scope.key_epoch
            || lease.next >= lease.end
            || lease.writer_epoch == 0
        {
            return Err(SecError::internal());
        }
        if let Some(prev) = guard.as_ref()
            && prev.lease.writer_epoch == lease.writer_epoch
            && lease.next < prev.lease.end
        {
            // Allocator went backwards within one writer epoch: refuse to reuse nonces.
            return Err(SecError::new(
                ErrorCode::IntegrityViolation,
                "nonce lease overlaps a previous lease",
            ));
        }
        let key = self.subkey(lease.writer_epoch).map_err(SecError::from)?;
        let mut active = ActiveLease { lease, key };
        let n = active.lease.take().ok_or_else(SecError::internal)?;
        let out = (active.lease.writer_epoch, n, active.key.clone());
        *guard = Some(active);
        Ok(out)
    }

    /// Seal one protected value of a record (or other logical object).
    pub fn seal(
        &self,
        object: ObjectRef,
        context_digest: Option<Digest32>,
        plaintext: &[u8],
        max_plaintext_len: u32,
    ) -> Result<SealedEnvelope, SecError> {
        if plaintext.len() > max_plaintext_len as usize {
            return Err(CryptoError::LimitExceeded("plaintext too large").into());
        }
        let (writer_epoch, nonce, key) = self.next_nonce()?;
        let binding = EnvelopeBinding {
            profile: self.scope.profile,
            collection_id: self.scope.collection_id,
            incarnation_id: self.scope.incarnation_id,
            object,
            key_id: self.scope.key_id.clone(),
            key_epoch: self.scope.key_epoch,
            writer_epoch,
            context_digest,
        };
        SealedEnvelope::seal(&key, binding, nonce, plaintext, max_plaintext_len)
            .map_err(SecError::from)
    }

    /// Open an envelope sealed by any writer epoch of this key. The envelope must be bound to
    /// this key scope and `object`, and its nonce prefix must equal its writer epoch.
    pub fn open(
        &self,
        envelope: &SealedEnvelope,
        object: &ObjectRef,
        context_digest: Option<&Digest32>,
        max_plaintext_len: u32,
    ) -> Result<SecretBytes, SecError> {
        let b = &envelope.binding;
        if b.profile != self.scope.profile
            || b.collection_id != self.scope.collection_id
            || b.incarnation_id != self.scope.incarnation_id
            || b.key_id != self.scope.key_id
            || b.key_epoch != self.scope.key_epoch
            || &b.object != object
            || b.context_digest.as_ref() != context_digest
        {
            return Err(CryptoError::ContextMismatch(
                "envelope bound to a different object or key",
            )
            .into());
        }
        let (nonce_writer, _) = parse_managed_nonce(&envelope.nonce);
        if b.writer_epoch == 0 || nonce_writer != b.writer_epoch {
            return Err(CryptoError::IntegrityViolation(
                "managed nonce does not match writer epoch",
            )
            .into());
        }
        let key = self.subkey(b.writer_epoch)?;
        envelope
            .open(&key, max_plaintext_len)
            .map_err(SecError::from)
    }
}

#[cfg(test)]
mod tests {
    use sec_protocol::ids::{FieldPath, LogicalId};
    use uuid::Uuid;

    use super::*;

    fn kid() -> KeyId {
        KeyId::new("svc/data").unwrap()
    }

    fn scope() -> ManagedKeyScope {
        ManagedKeyScope {
            profile: Profile::ManagedPayload,
            collection_id: CollectionId(Uuid::from_u128(1)),
            incarnation_id: IncarnationId(Uuid::from_u128(2)),
            key_id: kid(),
            key_epoch: KeyEpoch(1),
        }
    }

    fn obj(id: &str) -> ObjectRef {
        ObjectRef::Logical {
            logical_id: LogicalId::new(id).unwrap(),
            field_path: Some(FieldPath::new("body").unwrap()),
        }
    }

    #[test]
    fn nonce_layout() {
        let n = managed_nonce(0x01020304, 0x05060708090a0b0c);
        assert_eq!(n.0, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(parse_managed_nonce(&n), (0x01020304, 0x05060708090a0b0c));
    }

    #[test]
    fn lease_never_wraps() {
        let mut l = NonceLease {
            key_id: kid(),
            key_epoch: KeyEpoch(1),
            writer_epoch: 1,
            next: u64::MAX - 1,
            end: u64::MAX,
        };
        assert!(l.take().is_some());
        assert!(l.take().is_none());
        assert!(l.take().is_none());
        assert_eq!(l.remaining(), 0);
    }

    #[test]
    fn mem_allocator_ranges_restart_and_budget() {
        let a = MemNonceAllocator::with_limit(10);
        let l1 = a.allocate(&kid(), KeyEpoch(1), 4).unwrap();
        let l2 = a.allocate(&kid(), KeyEpoch(1), 4).unwrap();
        assert_eq!((l1.writer_epoch, l1.next, l1.end), (1, 0, 4));
        assert_eq!((l2.writer_epoch, l2.next, l2.end), (1, 4, 8));
        a.restart();
        let l3 = a.allocate(&kid(), KeyEpoch(1), 2).unwrap();
        assert_eq!((l3.writer_epoch, l3.next, l3.end), (2, 0, 2));
        assert_eq!(a.used(&kid(), KeyEpoch(1)), 10);
        let e = a.allocate(&kid(), KeyEpoch(1), 1).unwrap_err();
        assert_eq!(e.code, ErrorCode::BudgetExceeded);
        // Other epoch is independent.
        assert_eq!(a.allocate(&kid(), KeyEpoch(2), 1).unwrap().writer_epoch, 1);
        assert!(a.allocate(&kid(), KeyEpoch(2), 0).is_err());
    }

    #[test]
    fn managed_seal_open_across_leases_and_restarts() {
        let alloc = Arc::new(MemNonceAllocator::new());
        let master = SecretKey32::from_bytes([0x4d; 32]);
        let m = ManagedAead::new(master.clone(), scope(), alloc.clone(), 2).unwrap();
        let mut seen = std::collections::HashSet::new();
        let mut envs = vec![];
        for i in 0..5 {
            let e = m
                .seal(obj("a"), None, format!("v{i}").as_bytes(), 64)
                .unwrap();
            assert!(seen.insert((e.binding.writer_epoch, e.nonce.0)));
            envs.push(e);
        }
        assert_eq!(alloc.used(&kid(), KeyEpoch(1)), 6); // 3 leases of 2
        alloc.restart();
        let m2 = ManagedAead::new(master, scope(), alloc.clone(), 2).unwrap();
        let e = m2.seal(obj("a"), None, b"after restart", 64).unwrap();
        assert_eq!(e.binding.writer_epoch, 2);
        assert!(seen.insert((e.binding.writer_epoch, e.nonce.0)));
        envs.push(e);
        for (i, e) in envs.iter().enumerate() {
            let pt = m2.open(e, &obj("a"), None, 64).unwrap();
            if i < 5 {
                assert_eq!(pt.expose(), format!("v{i}").as_bytes());
            }
        }
        // Wrong object / context.
        assert_eq!(
            m2.open(&envs[0], &obj("b"), None, 64).unwrap_err().code,
            ErrorCode::ContextMismatch
        );
        assert_eq!(
            m2.open(&envs[0], &obj("a"), Some(&Digest32::ZERO), 64)
                .unwrap_err()
                .code,
            ErrorCode::ContextMismatch
        );
        // Writer epoch relabelled: nonce prefix no longer matches.
        let mut t = envs[0].clone();
        t.binding.writer_epoch = 2;
        assert_eq!(
            m2.open(&t, &obj("a"), None, 64).unwrap_err().code,
            ErrorCode::IntegrityViolation
        );
    }

    #[test]
    fn managed_refuses_when_budget_exhausted() {
        let alloc = Arc::new(MemNonceAllocator::with_limit(3));
        let m = ManagedAead::new(SecretKey32::from_bytes([1; 32]), scope(), alloc, 2).unwrap();
        m.seal(obj("a"), None, b"1", 8).unwrap();
        m.seal(obj("a"), None, b"2", 8).unwrap();
        // Next lease (2 more) would exceed the limit of 3.
        assert_eq!(
            m.seal(obj("a"), None, b"3", 8).unwrap_err().code,
            ErrorCode::BudgetExceeded
        );
        assert_eq!(
            m.seal(obj("a"), None, &[0; 9], 8).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
    }

    struct BackwardsAllocator;
    impl NonceAllocator for BackwardsAllocator {
        fn allocate(
            &self,
            key_id: &KeyId,
            key_epoch: KeyEpoch,
            count: u64,
        ) -> Result<NonceLease, SecError> {
            Ok(NonceLease {
                key_id: key_id.clone(),
                key_epoch,
                writer_epoch: 1,
                next: 0,
                end: count,
            })
        }
    }

    #[test]
    fn managed_rejects_overlapping_lease() {
        let m = ManagedAead::new(
            SecretKey32::from_bytes([1; 32]),
            scope(),
            Arc::new(BackwardsAllocator),
            1,
        )
        .unwrap();
        m.seal(obj("a"), None, b"1", 8).unwrap();
        assert_eq!(
            m.seal(obj("a"), None, b"2", 8).unwrap_err().code,
            ErrorCode::IntegrityViolation
        );
    }

    #[test]
    fn debug_redacts_master() {
        let m = ManagedAead::new(
            SecretKey32::from_bytes([0x77; 32]),
            scope(),
            Arc::new(MemNonceAllocator::new()),
            1,
        )
        .unwrap();
        assert!(format!("{m:?}").contains("<redacted>"));
    }
}
