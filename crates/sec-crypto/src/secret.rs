//! Secret containers: zeroized on drop, never printed.

use std::fmt;

use zeroize::Zeroizing;

/// Variable-length secret bytes (plaintext, decrypted payloads, derived seeds).
///
/// `Debug` prints `<redacted>`; the buffer is zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        SecretBytes(Zeroizing::new(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Self {
        SecretBytes(Zeroizing::new(bytes.to_vec()))
    }

    /// Explicit access to the secret bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl From<Zeroizing<Vec<u8>>> for SecretBytes {
    fn from(v: Zeroizing<Vec<u8>>) -> Self {
        SecretBytes(v)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// 32 bytes of secret key material (master keys, HKDF input/output).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey32(Zeroizing<[u8; 32]>);

impl SecretKey32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        SecretKey32(Zeroizing::new(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> crate::Result<Self> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| crate::CryptoError::InvalidInput("key must be 32 bytes"))?;
        Ok(Self::from_bytes(arr))
    }

    /// Fresh key from the OS CSPRNG.
    pub fn generate() -> crate::Result<Self> {
        let mut k = Zeroizing::new([0u8; 32]);
        crate::rng::fill(&mut k[..])?;
        Ok(SecretKey32(k))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = SecretBytes::from_slice(b"top secret plaintext");
        assert_eq!(format!("{s:?}"), "SecretBytes(<redacted>)");
        let k = SecretKey32::from_bytes([0x41; 32]);
        let dbg = format!("{k:?}");
        assert!(!dbg.contains("41") && !dbg.contains('A'), "{dbg}");
        assert!(SecretKey32::from_slice(&[1; 31]).is_err());
    }
}
