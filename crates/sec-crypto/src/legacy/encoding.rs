//! Legacy length-prefix families and base64url helpers.

use data_encoding::BASE64URL_NOPAD;

use crate::{CryptoError, Result};

/// Width of string length prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrWidth {
    U32,
    U64,
}

/// Builder for legacy canonical messages.
#[derive(Debug, Clone)]
pub struct LegacyWriter {
    buf: Vec<u8>,
    width: StrWidth,
}

impl LegacyWriter {
    /// Family A: u32 domain, u32-prefixed strings.
    pub fn family_a(domain: &str) -> Self {
        let mut w = LegacyWriter {
            buf: Vec::new(),
            width: StrWidth::U32,
        };
        w.str(domain);
        w
    }

    /// Family A without a leading domain (resource-key AAD starts with plain fields).
    pub fn family_a_bare() -> Self {
        LegacyWriter {
            buf: Vec::new(),
            width: StrWidth::U32,
        }
    }

    /// Family B: u32 domain, u64-prefixed strings.
    pub fn family_b(domain: &str) -> Self {
        let mut w = LegacyWriter {
            buf: Vec::new(),
            width: StrWidth::U64,
        };
        w.u32(len_u32(domain.len()));
        w.raw(domain.as_bytes());
        w
    }

    /// Family C: raw domain bytes followed by NUL, u64-prefixed strings.
    pub fn family_c(domain: &str) -> Self {
        let mut w = LegacyWriter {
            buf: Vec::new(),
            width: StrWidth::U64,
        };
        w.raw(domain.as_bytes());
        w.u8(0);
        w
    }

    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }

    /// Length-prefixed bytes in this writer's string width.
    pub fn str(&mut self, v: impl AsRef<[u8]>) -> &mut Self {
        let v = v.as_ref();
        match self.width {
            StrWidth::U32 => {
                self.u32(len_u32(v.len()));
            }
            StrWidth::U64 => {
                self.u64(v.len() as u64);
            }
        }
        self.raw(v)
    }

    /// `0x01 || str` or `0x00`.
    pub fn opt_str(&mut self, v: Option<&str>) -> &mut Self {
        match v {
            Some(s) => {
                self.u8(1);
                self.str(s)
            }
            None => self.u8(0),
        }
    }

    /// `0x01 || u64be` or `0x00`.
    pub fn opt_u64(&mut self, v: Option<u64>) -> &mut Self {
        match v {
            Some(x) => {
                self.u8(1);
                self.u64(x)
            }
            None => self.u8(0),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

fn len_u32(n: usize) -> u32 {
    u32::try_from(n).expect("legacy field larger than 4 GiB")
}

pub fn b64_encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

/// Strict base64url-nopad decode (rejects padding and non-canonical trailing bits).
pub fn b64_decode(text: &str) -> Result<Vec<u8>> {
    let out = BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|_| CryptoError::InvalidInput("invalid base64url"))?;
    if BASE64URL_NOPAD.encode(&out) != text {
        return Err(CryptoError::InvalidInput("non-canonical base64url"));
    }
    Ok(out)
}

/// Decode a base64url string that must hold exactly `len` bytes. The encoded length is
/// checked before decoding (legacy rule).
pub fn b64_decode_exact(text: &str, len: usize) -> Result<Vec<u8>> {
    if text.len() != BASE64URL_NOPAD.encode_len(len) {
        return Err(CryptoError::InvalidInput(
            "base64url field has wrong length",
        ));
    }
    b64_decode(text)
}

/// Decode a base64url string whose decoded size must be within `min..=max`; the encoded
/// length is bounded before decoding.
pub fn b64_decode_bounded(text: &str, min: usize, max: usize) -> Result<Vec<u8>> {
    if text.len() > BASE64URL_NOPAD.encode_len(max) {
        return Err(CryptoError::LimitExceeded("base64url field too large"));
    }
    let out = b64_decode(text)?;
    if out.len() < min || out.len() > max {
        return Err(CryptoError::InvalidInput("decoded field has wrong length"));
    }
    Ok(out)
}

/// `b64url(SHA-256(bytes))` — the legacy "digest" string.
pub fn sha256_b64(bytes: &[u8]) -> String {
    b64_encode(&sec_protocol::sha256(bytes).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_differ_as_documented() {
        let mut a = LegacyWriter::family_a("d");
        a.str("x");
        assert_eq!(a.finish(), [0, 0, 0, 1, b'd', 0, 0, 0, 1, b'x']);
        let mut b = LegacyWriter::family_b("d");
        b.str("x");
        assert_eq!(b.finish(), [0, 0, 0, 1, b'd', 0, 0, 0, 0, 0, 0, 0, 1, b'x']);
        let mut c = LegacyWriter::family_c("d");
        c.str("x");
        assert_eq!(c.finish(), [b'd', 0, 0, 0, 0, 0, 0, 0, 0, 1, b'x']);
        let mut o = LegacyWriter::family_a_bare();
        o.opt_str(None)
            .opt_str(Some(""))
            .opt_u64(Some(1))
            .opt_u64(None);
        assert_eq!(o.finish(), [0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
    }

    #[test]
    fn strict_b64() {
        assert_eq!(b64_decode("AAE").unwrap(), [0, 1]);
        assert!(b64_decode("AAF").is_err()); // non-canonical trailing bits
        assert!(b64_decode("AAE=").is_err());
        assert!(b64_decode_exact("AAE", 3).is_err());
        assert!(b64_decode_bounded("AAAA", 0, 2).is_err());
        assert_eq!(b64_decode_bounded("AAAA", 0, 3).unwrap(), [0, 0, 0]);
    }
}
