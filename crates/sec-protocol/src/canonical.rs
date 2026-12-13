//! Canonical binary encoding v2 (design doc §2.1).
//!
//! ```text
//! message    := domain_tag field*
//! domain_tag := u32be(len) || utf8(domain)
//! u8         := 1 byte
//! u32/u64    := big-endian fixed width
//! bool       := 0x00 | 0x01 (anything else is a decode error)
//! bytes/str  := u32be(len) || raw
//! option<T>  := 0x00 | 0x01 || T
//! list<T>    := u32be(count) || T*
//! uuid       := 16 raw bytes
//! digest32   := 32 raw bytes
//! f32/f64    := IEEE754 big-endian bits, NaN/Inf rejected
//! ```
//!
//! Every signature, digest and AAD input in v2 is produced with [`CanonicalWriter`]. JSON is
//! never signed.

use uuid::Uuid;

use crate::{Digest32, ProtocolError};

/// Maximum element count accepted for a list by the decoder unless the caller asks for a
/// tighter bound.
pub const DEFAULT_MAX_LIST: u32 = 1 << 20;

#[derive(Debug, Clone)]
pub struct CanonicalWriter {
    buf: Vec<u8>,
}

impl CanonicalWriter {
    pub fn new(domain: &str) -> Self {
        debug_assert!(!domain.contains('\0'));
        let mut w = CanonicalWriter {
            buf: Vec::with_capacity(128),
        };
        w.str(domain);
        w
    }

    /// Writer without a domain tag; only for nested structures that are embedded in a message
    /// that already carries a domain.
    pub fn nested() -> Self {
        CanonicalWriter { buf: Vec::new() }
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }

    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        let len = u32::try_from(v.len()).expect("canonical field larger than 4 GiB");
        self.u32(len);
        self.buf.extend_from_slice(v);
        self
    }

    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }

    pub fn uuid(&mut self, v: &Uuid) -> &mut Self {
        self.buf.extend_from_slice(v.as_bytes());
        self
    }

    pub fn digest(&mut self, v: &Digest32) -> &mut Self {
        self.buf.extend_from_slice(&v.0);
        self
    }

    /// Raw bytes with no length prefix. Only for fixed-width values (nonces, keys).
    pub fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    pub fn f32(&mut self, v: f32) -> Result<&mut Self, ProtocolError> {
        if !v.is_finite() {
            return Err(ProtocolError::NonFiniteFloat);
        }
        self.buf.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(self)
    }

    pub fn f64(&mut self, v: f64) -> Result<&mut Self, ProtocolError> {
        if !v.is_finite() {
            return Err(ProtocolError::NonFiniteFloat);
        }
        self.buf.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(self)
    }

    pub fn opt<T>(&mut self, v: Option<T>, f: impl FnOnce(&mut Self, T)) -> &mut Self {
        match v {
            None => {
                self.u8(0);
            }
            Some(x) => {
                self.u8(1);
                f(self, x);
            }
        }
        self
    }

    pub fn list<T, I>(&mut self, items: I, mut f: impl FnMut(&mut Self, T)) -> &mut Self
    where
        I: IntoIterator<Item = T>,
        I::IntoIter: ExactSizeIterator,
    {
        let it = items.into_iter();
        let len = u32::try_from(it.len()).expect("canonical list longer than u32::MAX");
        self.u32(len);
        for x in it {
            f(self, x);
        }
        self
    }

    /// Embed an already-encoded nested structure as a length-prefixed byte string.
    pub fn nested_bytes(&mut self, nested: CanonicalWriter) -> &mut Self {
        self.bytes(&nested.buf)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    pub fn digest_sha256(&self) -> Digest32 {
        crate::sha256(&self.buf)
    }
}

/// Strict decoder for the same grammar.
#[derive(Debug)]
pub struct CanonicalReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CanonicalReader<'a> {
    /// Start reading a message, checking its domain tag.
    pub fn new(buf: &'a [u8], domain: &str) -> Result<Self, ProtocolError> {
        let mut r = CanonicalReader { buf, pos: 0 };
        let got = r.bytes(domain.len())?;
        if got != domain.as_bytes() {
            return Err(ProtocolError::Decode("domain mismatch"));
        }
        Ok(r)
    }

    pub fn nested(buf: &'a [u8]) -> Self {
        CanonicalReader { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ProtocolError::Decode("length overflow"))?;
        if end > self.buf.len() {
            return Err(ProtocolError::Decode("truncated"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    pub fn u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    pub fn bool(&mut self) -> Result<bool, ProtocolError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::Decode("invalid bool")),
        }
    }

    /// Length-prefixed bytes with an explicit upper bound checked before allocation.
    pub fn bytes(&mut self, max_len: usize) -> Result<&'a [u8], ProtocolError> {
        let len = self.u32()? as usize;
        if len > max_len {
            return Err(ProtocolError::Decode("field exceeds limit"));
        }
        self.take(len)
    }

    pub fn str(&mut self, max_len: usize) -> Result<&'a str, ProtocolError> {
        std::str::from_utf8(self.bytes(max_len)?)
            .map_err(|_| ProtocolError::Decode("invalid utf-8"))
    }

    pub fn uuid(&mut self) -> Result<Uuid, ProtocolError> {
        Ok(Uuid::from_bytes(
            self.take(16)?.try_into().expect("16 bytes"),
        ))
    }

    pub fn digest(&mut self) -> Result<Digest32, ProtocolError> {
        Digest32::from_slice(self.take(32)?)
    }

    pub fn fixed(&mut self, n: usize) -> Result<&'a [u8], ProtocolError> {
        self.take(n)
    }

    pub fn f32(&mut self) -> Result<f32, ProtocolError> {
        let v = f32::from_bits(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ));
        if !v.is_finite() {
            return Err(ProtocolError::NonFiniteFloat);
        }
        Ok(v)
    }

    pub fn f64(&mut self) -> Result<f64, ProtocolError> {
        let v = f64::from_bits(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ));
        if !v.is_finite() {
            return Err(ProtocolError::NonFiniteFloat);
        }
        Ok(v)
    }

    pub fn opt<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ProtocolError>,
    ) -> Result<Option<T>, ProtocolError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            _ => Err(ProtocolError::Decode("invalid option tag")),
        }
    }

    pub fn list<T>(
        &mut self,
        max_count: u32,
        mut f: impl FnMut(&mut Self) -> Result<T, ProtocolError>,
    ) -> Result<Vec<T>, ProtocolError> {
        let n = self.u32()?;
        if n > max_count {
            return Err(ProtocolError::Decode("list exceeds limit"));
        }
        // Do not trust `n` for pre-allocation beyond what the buffer could hold.
        let cap = (n as usize).min(self.remaining());
        let mut out = Vec::with_capacity(cap);
        for _ in 0..n {
            out.push(f(self)?);
        }
        Ok(out)
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Fail if any byte is left over.
    pub fn finish(self) -> Result<(), ProtocolError> {
        if self.pos != self.buf.len() {
            return Err(ProtocolError::Decode("trailing bytes"));
        }
        Ok(())
    }
}

/// Types with a canonical, domain-separated encoding.
pub trait CanonicalEncode {
    const DOMAIN: &'static str;

    fn encode_fields(&self, w: &mut CanonicalWriter);

    fn canonical_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::new(Self::DOMAIN);
        self.encode_fields(&mut w);
        w.finish()
    }

    fn canonical_digest(&self) -> Digest32 {
        crate::sha256(&self.canonical_bytes())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn layout_is_fixed() {
        let mut w = CanonicalWriter::new("d");
        w.u8(7)
            .u32(1)
            .u64(2)
            .bool(true)
            .str("ab")
            .opt(Some(3u32), |w, v| {
                w.u32(v);
            })
            .opt(None::<u32>, |w, v| {
                w.u32(v);
            })
            .list([1u8, 2], |w, v| {
                w.u8(v);
            });
        let expect: Vec<u8> = [
            &[0, 0, 0, 1, b'd'][..],
            &[7],
            &[0, 0, 0, 1],
            &[0, 0, 0, 0, 0, 0, 0, 2],
            &[1],
            &[0, 0, 0, 2, b'a', b'b'],
            &[1, 0, 0, 0, 3],
            &[0],
            &[0, 0, 0, 2, 1, 2],
        ]
        .concat();
        assert_eq!(w.finish(), expect);
    }

    #[test]
    fn reader_is_strict() {
        let mut w = CanonicalWriter::new("dom");
        w.bool(true).str("x");
        let bytes = w.finish();
        let mut r = CanonicalReader::new(&bytes, "dom").unwrap();
        assert!(r.bool().unwrap());
        assert_eq!(r.str(10).unwrap(), "x");
        r.finish().unwrap();

        assert!(CanonicalReader::new(&bytes, "other").is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        let mut r = CanonicalReader::new(&extra, "dom").unwrap();
        r.bool().unwrap();
        r.str(10).unwrap();
        assert!(r.finish().is_err());

        let mut bad_bool = CanonicalWriter::new("dom");
        bad_bool.u8(2);
        let b = bad_bool.finish();
        assert!(CanonicalReader::new(&b, "dom").unwrap().bool().is_err());

        let mut long = CanonicalWriter::new("dom");
        long.str("toolong");
        let b = long.finish();
        assert!(CanonicalReader::new(&b, "dom").unwrap().str(3).is_err());
    }

    #[test]
    fn rejects_non_finite() {
        let mut w = CanonicalWriter::new("d");
        assert!(w.f64(f64::NAN).is_err());
        assert!(w.f32(f32::INFINITY).is_err());
    }

    proptest! {
        #[test]
        fn roundtrip(a in any::<u64>(), s in ".{0,40}", v in proptest::collection::vec(any::<u32>(), 0..20), f in -1e9f64..1e9) {
            let mut w = CanonicalWriter::new("p");
            w.u64(a).str(&s).list(v.iter().copied(), |w, x| { w.u32(x); });
            w.f64(f).unwrap();
            let bytes = w.finish();
            let mut r = CanonicalReader::new(&bytes, "p").unwrap();
            prop_assert_eq!(r.u64().unwrap(), a);
            prop_assert_eq!(r.str(1000).unwrap(), s.as_str());
            prop_assert_eq!(r.list(1000, |r| r.u32()).unwrap(), v);
            prop_assert_eq!(r.f64().unwrap(), f);
            r.finish().unwrap();
        }
    }
}
