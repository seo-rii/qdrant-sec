//! OS randomness (ring `SystemRandom`).

use ring::rand::{SecureRandom, SystemRandom};

use crate::{CryptoError, Result};

/// Fill `buf` from the OS CSPRNG.
pub fn fill(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| CryptoError::Internal)
}

/// `N` random bytes from the OS CSPRNG.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn produces_distinct_values() {
        let a: [u8; 32] = super::random_array().unwrap();
        let b: [u8; 32] = super::random_array().unwrap();
        assert_ne!(a, b);
    }
}
