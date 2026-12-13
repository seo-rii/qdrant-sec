//! Per-operation deterministic randomness (design doc §12.4).
//!
//! Every random choice of an operation (dummy leaves, remap leaves, writeback nonces, the new
//! checkpoint nonce, genesis placement) is drawn from `ChaCha20Rng(HKDF(op_seed, purpose))`,
//! so replaying a journaled operation reproduces the same windows and the same ciphertext.
//! Sampling only uses `next_u64`/`fill_bytes` (whose ChaCha20 output stream is specified), never
//! version-dependent helpers, so replays stay identical across `rand` upgrades.

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use sec_crypto::SecretKey32;
use sec_crypto::aead::Nonce;
use sec_crypto::kdf::{KdfPurpose, derive_secret};
use sec_protocol::manifest::SecurityManifest;
use zeroize::Zeroizing;

use crate::error::Result;
use crate::keys::kdf_context;

/// Purposes of the per-operation RNG streams.
pub mod purpose {
    pub const HNSW_ACCESS: &str = "access/hnsw";
    pub const RESULT_ACCESS: &str = "access/result";
    pub const HNSW_WRITEBACK_NONCES: &str = "writeback-nonces/hnsw";
    pub const RESULT_WRITEBACK_NONCES: &str = "writeback-nonces/result";
    pub const CHECKPOINT_NONCE: &str = "checkpoint-nonce";
    pub const GENESIS_HNSW_LEAVES: &str = "genesis-leaves/hnsw";
    pub const GENESIS_RESULT_LEAVES: &str = "genesis-leaves/result";
    pub const HNSW_BUILD: &str = "hnsw-build";
}

/// 32-byte operation seed from the OS CSPRNG; zeroized on drop.
#[derive(Clone)]
pub struct OpSeed(Zeroizing<[u8; 32]>);

impl OpSeed {
    pub fn random() -> Result<Self> {
        let mut b = Zeroizing::new([0u8; 32]);
        sec_crypto::random_bytes(&mut b[..])?;
        Ok(OpSeed(b))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        OpSeed(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Seeded stream for `purpose`, bound to the manifest identity.
    pub fn rng(&self, manifest: &SecurityManifest, purpose: &str) -> Result<ChaCha20Rng> {
        let ikm = SecretKey32::from_bytes(*self.0);
        let seed = derive_secret(
            &ikm,
            &kdf_context(manifest, KdfPurpose::OpSeed(purpose.as_bytes().to_vec())),
        )?;
        Ok(ChaCha20Rng::from_seed(*seed.expose()))
    }

    /// 32 derived bytes for `purpose` (e.g. the HNSW build seed).
    pub fn derive_bytes(&self, manifest: &SecurityManifest, purpose: &str) -> Result<[u8; 32]> {
        let mut rng = self.rng(manifest, purpose)?;
        let mut out = [0u8; 32];
        rng.fill_bytes(&mut out);
        Ok(out)
    }
}

impl std::fmt::Debug for OpSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpSeed(<redacted>)")
    }
}

/// Uniform leaf in `[0, 2^height)`.
pub fn uniform_leaf(rng: &mut ChaCha20Rng, height: u32) -> u64 {
    rng.next_u64() & ((1u64 << height) - 1)
}

/// Uniform `f64` in `(0, 1]`.
pub fn unit_open(rng: &mut ChaCha20Rng) -> f64 {
    ((rng.next_u64() >> 11) + 1) as f64 / (1u64 << 53) as f64
}

/// 96-bit AEAD nonce.
pub fn nonce(rng: &mut ChaCha20Rng) -> Nonce {
    let mut n = [0u8; 12];
    rng.fill_bytes(&mut n);
    Nonce(n)
}

/// RNG directly from a 32-byte seed (HNSW build).
pub fn seeded(seed: [u8; 32]) -> ChaCha20Rng {
    ChaCha20Rng::from_seed(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samplers_are_in_range() {
        let mut r = seeded([3; 32]);
        for _ in 0..1000 {
            assert!(uniform_leaf(&mut r, 5) < 32);
            let u = unit_open(&mut r);
            assert!(u > 0.0 && u <= 1.0);
        }
        // Stable stream: same seed, same draws.
        let a: Vec<u64> = (0..4).map(|_| seeded([9; 32]).next_u64()).collect();
        assert!(a.windows(2).all(|w| w[0] == w[1]));
    }
}
