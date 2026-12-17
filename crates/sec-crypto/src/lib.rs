//! qdrant-sec v2 cryptography (spec §8 `sec-crypto`, design doc §3).
//!
//! - [`aead`]: AES-256-GCM with explicit nonces, client usage budget.
//! - [`sign`]: Ed25519 and typed sign/verify helpers for every v2 signed message.
//! - [`kdf`]: HKDF-SHA256 with a typed, fully bound context.
//! - [`envelope`]: `SealedEnvelope` v2 and fixed-size ORAM bucket sealing.
//! - [`merkle`]: ORAM-tree Merkle hashing, window verification, server-side root update.
//! - [`nonce`]: managed AEAD nonce leases and the allocator contract.
//! - `legacy` (feature `legacy`, enabled only by `sec-migrate`): byte-exact v1 readers and
//!   verifiers. **Migration only**: the serving crates are built without it, so they cannot
//!   call it (spec §8, §20, §21).
//!
//! No networking, no Qdrant, no database (spec §8).
#![forbid(unsafe_code)]

pub mod aead;
pub mod envelope;
pub mod error;
pub mod kdf;
#[cfg(feature = "legacy")]
pub mod legacy;
pub mod merkle;
pub mod nonce;
mod rng;
pub mod secret;
pub mod sign;

pub use error::{CryptoError, Result};
pub use secret::{SecretBytes, SecretKey32};

/// Fill `buf` from the OS CSPRNG.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    rng::fill(buf)
}
