//! CKKS profiles accepted by the OpenFHE worker (design doc §13, spec §12.2) and the
//! context/query digests that bind evaluation plans to them.
//!
//! The table mirrors `workers/openfhe-ckks/src/engine.cpp`. A worker's self-reported
//! `ContextInfo` is only accepted when it matches a row here *and* the digest recomputed from
//! the exported public material equals the reported digest.

use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::{Digest32, domains, sha256};

/// OpenFHE key-switching technique of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySwitch {
    /// Hybrid key switching (auxiliary modulus P counts towards the security bound).
    Hybrid,
    /// BV key switching (no auxiliary modulus).
    Bv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CkksProfile {
    pub name: &'static str,
    pub ring_dim: u32,
    /// CKKS slots = ring_dim / 2. Also the maximum logical vector dimension.
    pub slots: u32,
    pub mult_depth: u32,
    pub scale_bits: u32,
    pub first_mod_bits: u32,
    pub security_level_bits: u32,
    pub key_switch: KeySwitch,
}

impl CkksProfile {
    /// Largest supported vector dimension (one vector per ciphertext packing).
    pub fn max_dimension(&self) -> u32 {
        self.slots
    }
}

/// `ckks-v2-n16384-d2-s50`: N=16384, 8192 slots, depth 2 (inner product + result mask),
/// 50-bit scaling primes, 60-bit first prime, HYBRID key switching, HEStd_128_classic.
pub const N16384_D2_S50: CkksProfile = CkksProfile {
    name: "ckks-v2-n16384-d2-s50",
    ring_dim: 16384,
    slots: 8192,
    mult_depth: 2,
    scale_bits: 50,
    first_mod_bits: 60,
    security_level_bits: 128,
    key_switch: KeySwitch::Hybrid,
};

/// `ckks-v2-n8192-d2-s50`: N=8192, 4096 slots. Uses BV key switching because HYBRID's
/// auxiliary modulus raises log2(QP) to ~280 bits, above the 218-bit HEStd_128_classic bound
/// for N=8192 (OpenFHE rejects that combination).
pub const N8192_D2_S50: CkksProfile = CkksProfile {
    name: "ckks-v2-n8192-d2-s50",
    ring_dim: 8192,
    slots: 4096,
    mult_depth: 2,
    scale_bits: 50,
    first_mod_bits: 60,
    security_level_bits: 128,
    key_switch: KeySwitch::Bv,
};

pub const PROFILES: &[CkksProfile] = &[N16384_D2_S50, N8192_D2_S50];

pub fn find(name: &str) -> Option<&'static CkksProfile> {
    PROFILES.iter().find(|p| p.name == name)
}

/// Upper bound on the L2 norm of a vector the worker encrypts. Keeps |score| <= 256, inside
/// the range the final 60-bit modulus decodes correctly at scale 2^50.
pub const MAX_VECTOR_NORM: f64 = 16.0;

/// `context_digest = SHA256(canonical(CKKS_CONTEXT; str profile_name,
///                     digest32 SHA256(crypto_context), digest32 SHA256(public_key)))`.
pub fn context_digest(profile_name: &str, crypto_context: &[u8], public_key: &[u8]) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::CKKS_CONTEXT);
    w.str(profile_name)
        .digest(&sha256(crypto_context))
        .digest(&sha256(public_key));
    w.digest_sha256()
}

/// Digest that binds a ScoreBatch plan to the exact query ciphertext bytes.
pub fn query_digest(query_ct: &[u8]) -> Digest32 {
    sha256(query_ct)
}

/// Power-of-two slot count used to pack a vector of `dim` values (minimum 2). The worker's
/// `ScoreBatch` sums over exactly this many slots.
pub fn slots_for_dimension(dim: usize) -> u32 {
    let mut s: u32 = 2;
    while (s as usize) < dim {
        s <<= 1;
    }
    s
}

/// Checks a plaintext vector against the worker's encryption contract: non-empty, at most
/// `slots` values, all finite, L2 norm at most [`MAX_VECTOR_NORM`].
pub fn validate_vector(v: &[f64], slots: u32) -> Result<(), &'static str> {
    if v.is_empty() || v.len() > slots as usize {
        return Err("vector dimension out of range");
    }
    let mut norm2 = 0.0f64;
    for x in v {
        if !x.is_finite() {
            return Err("vector contains a non-finite value");
        }
        norm2 += x * x;
    }
    if norm2.sqrt() > MAX_VECTOR_NORM {
        return Err("vector norm out of range");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        let mut names = std::collections::HashSet::new();
        for p in PROFILES {
            assert!(names.insert(p.name));
            assert_eq!(p.slots * 2, p.ring_dim);
            assert_eq!(p.security_level_bits, 128);
            assert_eq!(find(p.name), Some(p));
            assert_eq!(p.max_dimension(), p.slots);
        }
        assert!(find("ckks-128-n16384-d4-scale50").is_none());
    }

    #[test]
    fn slots_round_up_to_power_of_two() {
        assert_eq!(slots_for_dimension(1), 2);
        assert_eq!(slots_for_dimension(2), 2);
        assert_eq!(slots_for_dimension(3), 4);
        assert_eq!(slots_for_dimension(8), 8);
        assert_eq!(slots_for_dimension(768), 1024);
        assert_eq!(slots_for_dimension(4096), 4096);
    }

    #[test]
    fn vector_validation() {
        assert!(validate_vector(&[0.5, 0.5], 4).is_ok());
        assert!(validate_vector(&[], 4).is_err());
        assert!(validate_vector(&[0.0; 5], 4).is_err());
        assert!(validate_vector(&[f64::NAN], 4).is_err());
        assert!(validate_vector(&[f64::INFINITY], 4).is_err());
        assert!(validate_vector(&[17.0], 4).is_err());
        assert!(validate_vector(&[16.0], 4).is_ok());
    }

    #[test]
    fn context_digest_layout() {
        // Same bytes as the shared fixture `context_digest_example`.
        let d = context_digest(
            "ckks-v2-n8192-d2-s50",
            b"context-bytes",
            b"public-key-bytes",
        );
        let mut manual = Vec::new();
        for part in [
            domains::CKKS_CONTEXT.as_bytes(),
            b"ckks-v2-n8192-d2-s50".as_slice(),
        ] {
            manual.extend_from_slice(&(part.len() as u32).to_be_bytes());
            manual.extend_from_slice(part);
        }
        manual.extend_from_slice(&sha256(b"context-bytes").0);
        manual.extend_from_slice(&sha256(b"public-key-bytes").0);
        assert_eq!(d, sha256(&manual));
        assert_ne!(
            d,
            context_digest(
                "ckks-v2-n16384-d2-s50",
                b"context-bytes",
                b"public-key-bytes"
            )
        );
    }
}
