//! Storage encodings: compact binary for ciphertext-bearing columns, JSON only for validated
//! DTOs (manifests, receipts, root sets, signatures).

use std::collections::BTreeMap;

use sec_protocol::canonical::{CanonicalReader, CanonicalWriter};
use sec_protocol::ids::{FieldPath, KeyEpoch, KeyId};
use sec_protocol::manifest::Signature;
use sec_protocol::profile::SignatureAlgorithm;
use sec_protocol::wire::{CkksCiphertextWire, SealedEnvelopeWire};
use sec_protocol::{Digest32, SecError};

use crate::types::RecordContent;

const MAX_FIELD: usize = 64 << 20;

/// Ciphertext-bearing part of a record: sealed fields, CKKS ciphertext, client payload, owner
/// signature. Public fields and the public vector are stored in their own columns.
pub(crate) fn encode_sealed(c: &RecordContent) -> Vec<u8> {
    let mut w = CanonicalWriter::nested();
    // Format 1: no owner record version. Format 2: a trailing `u64 owner_version`.
    w.u8(if c.owner_version.is_some() { 2 } else { 1 });
    w.list(c.sealed.iter(), |w, (path, env)| {
        w.str(path.as_str());
        encode_envelope(w, env);
    });
    w.opt(c.ckks.as_ref(), |w, ck| {
        w.digest(&ck.context_digest).bytes(&ck.ciphertext);
    });
    w.opt(c.client_payload.as_ref(), encode_envelope);
    w.opt(c.signature.as_ref(), |w, s| {
        w.str(s.key_id.as_str()).u8(s.alg.tag()).bytes(&s.bytes);
    });
    if let Some(v) = c.owner_version {
        w.u64(v);
    }
    w.finish()
}

fn encode_envelope(w: &mut CanonicalWriter, env: &SealedEnvelopeWire) {
    w.u32(env.version)
        .str(env.key_id.as_str())
        .u64(env.key_epoch.0)
        .u32(env.writer_epoch)
        .bytes(&env.nonce)
        .bytes(&env.ciphertext);
}

fn corrupt() -> SecError {
    SecError::internal()
}

fn decode_envelope(r: &mut CanonicalReader<'_>) -> Result<SealedEnvelopeWire, SecError> {
    let version = r.u32().map_err(|_| corrupt())?;
    let key_id = KeyId::new(r.str(128).map_err(|_| corrupt())?).map_err(|_| corrupt())?;
    let key_epoch = KeyEpoch(r.u64().map_err(|_| corrupt())?);
    let writer_epoch = r.u32().map_err(|_| corrupt())?;
    let nonce = r.bytes(64).map_err(|_| corrupt())?.to_vec();
    let ciphertext = r.bytes(MAX_FIELD).map_err(|_| corrupt())?.to_vec();
    Ok(SealedEnvelopeWire {
        version,
        key_id,
        key_epoch,
        writer_epoch,
        nonce,
        ciphertext,
    })
}

/// Inverse of [`encode_sealed`]; fills the ciphertext fields of `out`.
pub(crate) fn decode_sealed(bytes: &[u8], out: &mut RecordContent) -> Result<(), SecError> {
    let mut r = CanonicalReader::nested(bytes);
    let format = r.u8().map_err(|_| corrupt())?;
    if format != 1 && format != 2 {
        return Err(corrupt());
    }
    let n = r.u32().map_err(|_| corrupt())?;
    let mut sealed = BTreeMap::new();
    for _ in 0..n {
        let path = FieldPath::new(r.str(128).map_err(|_| corrupt())?).map_err(|_| corrupt())?;
        sealed.insert(path, decode_envelope(&mut r)?);
    }
    let ckks = match r.u8().map_err(|_| corrupt())? {
        0 => None,
        1 => Some(CkksCiphertextWire {
            context_digest: r.digest().map_err(|_| corrupt())?,
            ciphertext: r.bytes(MAX_FIELD).map_err(|_| corrupt())?.to_vec(),
        }),
        _ => return Err(corrupt()),
    };
    let client_payload = match r.u8().map_err(|_| corrupt())? {
        0 => None,
        1 => Some(decode_envelope(&mut r)?),
        _ => return Err(corrupt()),
    };
    let signature = match r.u8().map_err(|_| corrupt())? {
        0 => None,
        1 => Some(Signature {
            key_id: KeyId::new(r.str(128).map_err(|_| corrupt())?).map_err(|_| corrupt())?,
            alg: SignatureAlgorithm::from_tag(r.u8().map_err(|_| corrupt())?)
                .map_err(|_| corrupt())?,
            bytes: r.bytes(1024).map_err(|_| corrupt())?.to_vec(),
        }),
        _ => return Err(corrupt()),
    };
    let owner_version = if format == 2 {
        Some(r.u64().map_err(|_| corrupt())?)
    } else {
        None
    };
    r.finish().map_err(|_| corrupt())?;
    out.owner_version = owner_version;
    out.sealed = sealed;
    out.ckks = ckks;
    out.client_payload = client_payload;
    out.signature = signature;
    Ok(())
}

/// Public vector as little-endian f32s.
pub(crate) fn encode_vector(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

pub(crate) fn decode_vector(b: &[u8]) -> Result<Vec<f32>, SecError> {
    if !b.len().is_multiple_of(4) {
        return Err(corrupt());
    }
    Ok(b.chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect())
}

/// Ordered leaves (duplicates preserved) as big-endian u64s.
pub(crate) fn encode_leaves(leaves: &[u64]) -> Vec<u8> {
    leaves.iter().flat_map(|l| l.to_be_bytes()).collect()
}

pub(crate) fn decode_leaves(b: &[u8]) -> Result<Vec<u64>, SecError> {
    if !b.len().is_multiple_of(8) {
        return Err(corrupt());
    }
    Ok(b.chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap_or([0; 8])))
        .collect())
}

pub(crate) fn digest_from(bytes: &[u8]) -> Result<Digest32, SecError> {
    Digest32::from_slice(bytes).map_err(|_| corrupt())
}

pub(crate) fn to_json<T: serde::Serialize>(v: &T) -> Result<serde_json::Value, SecError> {
    serde_json::to_value(v).map_err(|_| SecError::internal())
}

pub(crate) fn from_json<T: serde::de::DeserializeOwned>(
    v: serde_json::Value,
) -> Result<T, SecError> {
    serde_json::from_value(v).map_err(|_| corrupt())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_protocol::wire::PublicValue;

    #[test]
    fn sealed_roundtrip() {
        let env = SealedEnvelopeWire {
            version: 2,
            key_id: KeyId::new("k1").unwrap(),
            key_epoch: KeyEpoch(3),
            writer_epoch: 7,
            nonce: vec![1; 12],
            ciphertext: vec![9; 40],
        };
        let mut c = RecordContent::default();
        c.sealed
            .insert(FieldPath::new("doc.body").unwrap(), env.clone());
        c.client_payload = Some(env);
        c.ckks = Some(CkksCiphertextWire {
            context_digest: Digest32([4; 32]),
            ciphertext: vec![5; 10],
        });
        c.signature = Some(Signature {
            key_id: KeyId::new("owner").unwrap(),
            alg: SignatureAlgorithm::Ed25519,
            bytes: vec![6; 64],
        });
        c.public.insert(
            FieldPath::new("tag").unwrap(),
            PublicValue::Keyword("x".into()),
        );
        let bytes = encode_sealed(&c);
        let mut back = RecordContent {
            public: c.public.clone(),
            ..Default::default()
        };
        decode_sealed(&bytes, &mut back).unwrap();
        assert_eq!(back, c);
        assert!(decode_sealed(&bytes[..bytes.len() - 1], &mut back).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode_sealed(&extra, &mut back).is_err());
    }

    #[test]
    fn owner_version_roundtrip_keeps_format_1_unchanged() {
        let mut c = RecordContent {
            ckks: Some(CkksCiphertextWire {
                context_digest: Digest32([4; 32]),
                ciphertext: vec![5; 10],
            }),
            ..Default::default()
        };
        let v1 = encode_sealed(&c);
        assert_eq!(v1[0], 1);
        c.owner_version = Some(42);
        let v2 = encode_sealed(&c);
        assert_eq!(v2[0], 2);
        let mut back = RecordContent::default();
        decode_sealed(&v2, &mut back).unwrap();
        assert_eq!(back.owner_version, Some(42));
        // A stored format-1 record decodes without a version.
        decode_sealed(&v1, &mut back).unwrap();
        assert_eq!(back.owner_version, None);
        // A truncated version is corrupt.
        assert!(decode_sealed(&v2[..v2.len() - 1], &mut back).is_err());
    }

    #[test]
    fn leaves_and_vectors_roundtrip() {
        let l = vec![3u64, 0, 3, u64::MAX];
        assert_eq!(decode_leaves(&encode_leaves(&l)).unwrap(), l);
        assert!(decode_leaves(&[1, 2, 3]).is_err());
        let v = vec![1.5f32, -0.25, 0.0];
        assert_eq!(decode_vector(&encode_vector(&v)).unwrap(), v);
        assert!(decode_vector(&[1]).is_err());
    }
}
