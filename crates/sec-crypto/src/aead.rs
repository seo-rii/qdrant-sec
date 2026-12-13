//! AES-256-GCM (ring) with explicit 96-bit nonces, plus the client-side usage budget
//! (design doc §3, spec §4.4, §17).
//!
//! Ciphertexts produced here are `ct || tag` (tag = 16 bytes); the nonce is carried
//! separately by the caller (envelope, bucket framing).

use std::fmt;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use sec_protocol::ids::{KeyEpoch, KeyId};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, Result, SecretBytes};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Hard upper bound of a single AEAD plaintext accepted by this crate (64 MiB). Callers apply
/// tighter manifest limits on top.
pub const MAX_PLAINTEXT_LEN: usize = 64 << 20;

/// AES-256-GCM key. Zeroized on drop, redacted in `Debug`, constant-time equality.
#[derive(Clone)]
pub struct AeadKey(Zeroizing<[u8; KEY_LEN]>);

impl PartialEq for AeadKey {
    fn eq(&self, other: &Self) -> bool {
        crate::secret::ct_eq(&self.0[..], &other.0[..])
    }
}

impl Eq for AeadKey {}

impl AeadKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        AeadKey(Zeroizing::new(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidInput("AEAD key must be 32 bytes"))?;
        Ok(Self::from_bytes(arr))
    }

    pub fn generate() -> Result<Self> {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        crate::rng::fill(&mut k[..])?;
        Ok(AeadKey(k))
    }

    /// Explicit access to the key bytes (for wrapping/storage by the owner only).
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn ring_key(&self) -> Result<LessSafeKey> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, &self.0[..]).map_err(|_| CryptoError::Internal)?;
        Ok(LessSafeKey::new(unbound))
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey(<redacted>)")
    }
}

/// 96-bit AEAD nonce.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce(pub [u8; NONCE_LEN]);

impl Nonce {
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        Ok(Nonce(bytes.try_into().map_err(|_| {
            CryptoError::InvalidInput("nonce must be 12 bytes")
        })?))
    }

    /// Uniformly random nonce from the OS CSPRNG.
    pub fn random() -> Result<Self> {
        Ok(Nonce(crate::rng::random_array()?))
    }

    pub fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce({})", sec_protocol::b64::encode(&self.0))
    }
}

/// Encrypt `plaintext` under `key`/`nonce`/`aad`. Returns `ciphertext || tag`.
pub fn seal(key: &AeadKey, nonce: &Nonce, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(CryptoError::LimitExceeded("plaintext too large"));
    }
    let k = key.ring_key()?;
    let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
    buf.extend_from_slice(plaintext);
    k.seal_in_place_append_tag(
        RingNonce::assume_unique_for_key(nonce.0),
        Aad::from(aad),
        &mut buf,
    )
    .map_err(|_| CryptoError::Internal)?;
    Ok(buf)
}

/// Decrypt `ciphertext || tag`. Authentication failure is an integrity violation; the error
/// never carries any input bytes.
pub fn open(key: &AeadKey, nonce: &Nonce, aad: &[u8], ciphertext: &[u8]) -> Result<SecretBytes> {
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::InvalidInput("ciphertext shorter than tag"));
    }
    if ciphertext.len() > MAX_PLAINTEXT_LEN + TAG_LEN {
        return Err(CryptoError::LimitExceeded("ciphertext too large"));
    }
    let k = key.ring_key()?;
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let plain_len = k
        .open_in_place(
            RingNonce::assume_unique_for_key(nonce.0),
            Aad::from(aad),
            &mut buf[..],
        )
        .map_err(|_| CryptoError::IntegrityViolation("AEAD authentication failed"))?
        .len();
    buf.truncate(plain_len);
    Ok(SecretBytes::from(buf))
}

/// Seal with a fresh random nonce. Only for keys whose usage is otherwise bounded (see
/// [`ClientNonceBudget::seal_random`] for the budgeted client path).
pub fn seal_random(key: &AeadKey, aad: &[u8], plaintext: &[u8]) -> Result<(Nonce, Vec<u8>)> {
    let nonce = Nonce::random()?;
    let ct = seal(key, &nonce, aad, plaintext)?;
    Ok((nonce, ct))
}

/// Client-side usage counter for random-nonce AES-GCM (design doc §3, spec §17).
///
/// One budget per `(key_id, key_epoch)`. It is serializable so the client stores it in its
/// encrypted checkpoint; restoring an older checkpoint is the client's responsibility to
/// forbid (it is bound to the checkpoint commitment). The hard limit is `2^32 - 1`
/// invocations per key epoch; a lower limit may be configured (tests, policy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ClientNonceBudgetRepr", into = "ClientNonceBudgetRepr")]
pub struct ClientNonceBudget {
    key_id: KeyId,
    key_epoch: KeyEpoch,
    used: u64,
    limit: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientNonceBudgetRepr {
    key_id: KeyId,
    key_epoch: KeyEpoch,
    used: u64,
    limit: u64,
}

impl TryFrom<ClientNonceBudgetRepr> for ClientNonceBudget {
    type Error = CryptoError;
    fn try_from(r: ClientNonceBudgetRepr) -> Result<Self> {
        if r.limit > ClientNonceBudget::HARD_LIMIT || r.used > r.limit {
            return Err(CryptoError::InvalidInput("invalid nonce budget state"));
        }
        Ok(ClientNonceBudget {
            key_id: r.key_id,
            key_epoch: r.key_epoch,
            used: r.used,
            limit: r.limit,
        })
    }
}

impl From<ClientNonceBudget> for ClientNonceBudgetRepr {
    fn from(b: ClientNonceBudget) -> Self {
        ClientNonceBudgetRepr {
            key_id: b.key_id,
            key_epoch: b.key_epoch,
            used: b.used,
            limit: b.limit,
        }
    }
}

impl ClientNonceBudget {
    /// Maximum AES-GCM random-nonce invocations per key epoch: `2^32 - 1`.
    pub const HARD_LIMIT: u64 = u32::MAX as u64;

    pub fn new(key_id: KeyId, key_epoch: KeyEpoch) -> Self {
        ClientNonceBudget {
            key_id,
            key_epoch,
            used: 0,
            limit: Self::HARD_LIMIT,
        }
    }

    /// Budget with a lower limit (must be `<= HARD_LIMIT`).
    pub fn with_limit(key_id: KeyId, key_epoch: KeyEpoch, limit: u64) -> Result<Self> {
        if limit > Self::HARD_LIMIT {
            return Err(CryptoError::InvalidInput("nonce budget above hard limit"));
        }
        Ok(ClientNonceBudget {
            key_id,
            key_epoch,
            used: 0,
            limit,
        })
    }

    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub fn key_epoch(&self) -> KeyEpoch {
        self.key_epoch
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn remaining(&self) -> u64 {
        self.limit - self.used
    }

    /// Reserve `n` invocations. All-or-nothing; `BUDGET_EXCEEDED` when not enough remain.
    pub fn reserve(&mut self, n: u64) -> Result<()> {
        if n > self.remaining() {
            return Err(CryptoError::BudgetExceeded(
                "AEAD key usage budget exhausted",
            ));
        }
        self.used += n;
        Ok(())
    }

    /// Charge one invocation, then seal with a random nonce.
    pub fn seal_random(
        &mut self,
        key: &AeadKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Nonce, Vec<u8>)> {
        self.reserve(1)?;
        seal_random(key, aad, plaintext)
    }

    /// Charge one invocation, then seal with a caller-supplied nonce (deterministic replay of a
    /// journaled operation draws nonces from a seeded RNG, design doc §12.4).
    pub fn seal_with_nonce(
        &mut self,
        key: &AeadKey,
        nonce: &Nonce,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.reserve(1)?;
        seal(key, nonce, aad, plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kid() -> KeyId {
        KeyId::new("owner/k1").unwrap()
    }

    #[test]
    fn roundtrip_and_tamper() {
        let key = AeadKey::from_bytes([7; 32]);
        let nonce = Nonce([1; 12]);
        let ct = seal(&key, &nonce, b"aad", b"hello").unwrap();
        assert_eq!(ct.len(), 5 + TAG_LEN);
        assert_eq!(open(&key, &nonce, b"aad", &ct).unwrap().expose(), b"hello");
        assert!(matches!(
            open(&key, &nonce, b"aaX", &ct),
            Err(CryptoError::IntegrityViolation(_))
        ));
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(open(&key, &nonce, b"aad", &bad).is_err());
        assert!(open(&key, &Nonce([2; 12]), b"aad", &ct).is_err());
        assert!(open(&AeadKey::from_bytes([8; 32]), &nonce, b"aad", &ct).is_err());
        assert!(open(&key, &nonce, b"aad", &ct[..10]).is_err());
    }

    #[test]
    fn known_answer_aes_gcm() {
        // NIST GCM test case 13 (256-bit zero key, zero nonce, empty plaintext).
        let key = AeadKey::from_bytes([0; 32]);
        let ct = seal(&key, &Nonce([0; 12]), b"", b"").unwrap();
        assert_eq!(
            data_encoding::HEXLOWER.encode(&ct),
            "530f8afbc74536b9a963b4f1c4cb738b"
        );
    }

    #[test]
    fn random_nonces_differ() {
        let key = AeadKey::generate().unwrap();
        let (n1, c1) = seal_random(&key, b"", b"x").unwrap();
        let (n2, c2) = seal_random(&key, b"", b"x").unwrap();
        assert_ne!(n1, n2);
        assert_ne!(c1, c2);
    }

    #[test]
    fn key_debug_redacted() {
        let key = AeadKey::from_bytes([0x5a; 32]);
        assert_eq!(format!("{key:?}"), "AeadKey(<redacted>)");
    }

    #[test]
    fn budget_exhaustion() {
        let key = AeadKey::from_bytes([3; 32]);
        let mut b = ClientNonceBudget::with_limit(kid(), KeyEpoch(1), 2).unwrap();
        b.seal_random(&key, b"", b"1").unwrap();
        b.seal_with_nonce(&key, &Nonce([0; 12]), b"", b"2").unwrap();
        let err = b.seal_random(&key, b"", b"3").unwrap_err();
        assert_eq!(err.code(), sec_protocol::ErrorCode::BudgetExceeded);
        assert_eq!(b.used(), 2);
        assert!(b.reserve(1).is_err());
        assert!(ClientNonceBudget::with_limit(kid(), KeyEpoch(1), 1 << 32).is_err());
        let full = ClientNonceBudget::new(kid(), KeyEpoch(1));
        assert_eq!(full.limit(), (1u64 << 32) - 1);
    }

    #[test]
    fn budget_reserve_is_all_or_nothing() {
        let mut b = ClientNonceBudget::with_limit(kid(), KeyEpoch(1), 5).unwrap();
        b.reserve(3).unwrap();
        assert!(b.reserve(3).is_err());
        assert_eq!(b.used(), 3);
        b.reserve(2).unwrap();
        assert_eq!(b.remaining(), 0);
    }

    #[test]
    fn budget_serde_roundtrip_and_validation() {
        let mut b = ClientNonceBudget::with_limit(kid(), KeyEpoch(4), 10).unwrap();
        b.reserve(7).unwrap();
        let json = serde_json::to_string(&b).unwrap();
        let back: ClientNonceBudget = serde_json::from_str(&json).unwrap();
        assert_eq!(back, b);
        let bad = r#"{"key_id":"owner/k1","key_epoch":4,"used":11,"limit":10}"#;
        assert!(serde_json::from_str::<ClientNonceBudget>(bad).is_err());
        let over = r#"{"key_id":"owner/k1","key_epoch":4,"used":0,"limit":4294967296}"#;
        assert!(serde_json::from_str::<ClientNonceBudget>(over).is_err());
        let unknown = r#"{"key_id":"owner/k1","key_epoch":4,"used":0,"limit":1,"x":1}"#;
        assert!(serde_json::from_str::<ClientNonceBudget>(unknown).is_err());
    }
}
