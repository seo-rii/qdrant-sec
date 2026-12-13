//! Test-only plaintext stand-in for a CKKS backend (feature `testing`).
//!
//! **Nothing here is encrypted.** "Ciphertexts" are the plaintext vector prefixed with a
//! `FAKE` marker, the profile name says `FAKE`, `security_level_bits` is 0 and
//! `ContextInfo::real_backend` is `false`, so [`crate::backend::ensure_backend_allowed`] with
//! `BackendPolicy::RealOnly` refuses it. Results of this backend must never be reported as
//! CKKS results (spec §22 "real CKKS").

use async_trait::async_trait;
use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::{Digest32, ErrorCode, SecError, domains, sha256};

use crate::backend::{CkksBackend, ContextInfo, check_encrypt_inputs, check_score_inputs};
use crate::protocol::{EvalPlan, PublicMaterial};

pub const FAKE_PROFILE_NAME: &str = "FAKE-plaintext-NOT-ENCRYPTED";
const FAKE_MAGIC: &[u8] = b"FAKE-CKKS-PLAINTEXT\0";
const FAKE_CONTEXT: &[u8] = b"FAKE-CKKS-CONTEXT (no encryption)";

/// Plaintext "ciphertext": `FAKE_MAGIC || u32be(n) || n x f64be`.
pub fn encode_fake_ciphertext(v: &[f64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FAKE_MAGIC.len() + 4 + 8 * v.len());
    out.extend_from_slice(FAKE_MAGIC);
    out.extend_from_slice(&(v.len() as u32).to_be_bytes());
    for x in v {
        out.extend_from_slice(&x.to_bits().to_be_bytes());
    }
    out
}

pub fn decode_fake_ciphertext(bytes: &[u8]) -> Result<Vec<f64>, SecError> {
    let bad = || SecError::invalid("invalid CKKS ciphertext");
    let rest = bytes.strip_prefix(FAKE_MAGIC).ok_or_else(bad)?;
    if rest.len() < 4 {
        return Err(bad());
    }
    let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    let body = &rest[4..];
    if body.len() != n.checked_mul(8).ok_or_else(bad)? {
        return Err(bad());
    }
    body.chunks_exact(8)
        .map(|c| {
            let v = f64::from_bits(u64::from_be_bytes(c.try_into().expect("8 bytes")));
            if v.is_finite() { Ok(v) } else { Err(bad()) }
        })
        .collect()
}

/// Inner product over the shorter of the two vectors (missing slots are zero, as in CKKS
/// packing).
pub fn fake_inner_product(query: &[u8], record: &[u8]) -> Result<f64, SecError> {
    let q = decode_fake_ciphertext(query)?;
    let r = decode_fake_ciphertext(record)?;
    Ok(q.iter().zip(r.iter()).map(|(a, b)| a * b).sum())
}

/// Context digest of the fake backend; `seed` lets tests create distinct contexts.
pub fn fake_context_digest(seed: &[u8]) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::CKKS_CONTEXT);
    w.str(FAKE_PROFILE_NAME)
        .digest(&sha256(FAKE_CONTEXT))
        .digest(&sha256(seed));
    w.digest_sha256()
}

#[derive(Debug, Clone)]
pub struct FakeBackend {
    info: ContextInfo,
    seed: Vec<u8>,
}

impl FakeBackend {
    pub fn new(slots: u32) -> Self {
        Self::with_seed(slots, b"default")
    }

    pub fn with_seed(slots: u32, seed: &[u8]) -> Self {
        FakeBackend {
            info: ContextInfo {
                context_digest: fake_context_digest(seed),
                profile_name: FAKE_PROFILE_NAME.to_owned(),
                ring_dim: 0,
                slots,
                mult_depth: 0,
                scale_bits: 0,
                security_level_bits: 0,
                has_secret_key: true,
                real_backend: false,
            },
            seed: seed.to_vec(),
        }
    }

    pub fn info(&self) -> &ContextInfo {
        &self.info
    }
}

#[async_trait]
impl CkksBackend for FakeBackend {
    async fn context_info(&self) -> Result<ContextInfo, SecError> {
        Ok(self.info.clone())
    }

    async fn export_public(&self) -> Result<PublicMaterial, SecError> {
        Ok(PublicMaterial {
            crypto_context: FAKE_CONTEXT.to_vec(),
            public_key: self.seed.clone(),
        })
    }

    async fn encrypt(&self, vectors: &[Vec<f64>]) -> Result<Vec<Vec<u8>>, SecError> {
        check_encrypt_inputs(&self.info, vectors)?;
        Ok(vectors.iter().map(|v| encode_fake_ciphertext(v)).collect())
    }

    async fn score_batch(
        &self,
        plan: &EvalPlan,
        query_ct: &[u8],
        record_cts: &[&[u8]],
    ) -> Result<Vec<f64>, SecError> {
        check_score_inputs(&self.info, plan, query_ct, record_cts)?;
        let scores = record_cts
            .iter()
            .map(|r| fake_inner_product(query_ct, r))
            .collect::<Result<Vec<f64>, SecError>>()?;
        if scores.iter().any(|s| !s.is_finite()) {
            return Err(SecError::new(
                ErrorCode::Internal,
                "ckks evaluation produced a non-finite score",
            ));
        }
        Ok(scores)
    }
}

#[cfg(test)]
mod tests {
    use sec_protocol::profile::Distance;

    use super::*;
    use crate::backend::{BackendPolicy, ensure_backend_allowed};
    use crate::profile::query_digest;

    #[tokio::test]
    async fn fake_is_marked_and_refused_for_production() {
        let b = FakeBackend::new(16);
        let info = b.context_info().await.unwrap();
        assert!(!info.real_backend);
        assert!(info.profile_name.contains("FAKE"));
        assert_eq!(info.security_level_bits, 0);
        assert!(ensure_backend_allowed(&info, BackendPolicy::RealOnly).is_err());
        let cts = b.encrypt(&[vec![0.5, 0.5]]).await.unwrap();
        assert!(cts[0].starts_with(b"FAKE"));
    }

    #[tokio::test]
    async fn fake_scores_with_plan_binding() {
        let b = FakeBackend::new(16);
        let cts = b
            .encrypt(&[vec![1.0, 0.0], vec![0.6, 0.8], vec![0.0, 1.0]])
            .await
            .unwrap();
        let plan = EvalPlan {
            operation_id: "op".into(),
            query_digest: query_digest(&cts[1]),
            context_digest: b.info().context_digest,
            revision: 3,
            metric: Distance::Cosine,
            expected_count: 3,
            result_mask: true,
        };
        let recs: Vec<&[u8]> = cts.iter().map(|c| c.as_slice()).collect();
        let s = b.score_batch(&plan, &cts[1], &recs).await.unwrap();
        assert_eq!(s.len(), 3);
        assert!(
            (s[0] - 0.6).abs() < 1e-12 && (s[1] - 1.0).abs() < 1e-12 && (s[2] - 0.8).abs() < 1e-12
        );
        let other = FakeBackend::with_seed(16, b"other");
        assert_eq!(
            other
                .score_batch(&plan, &cts[1], &recs)
                .await
                .unwrap_err()
                .code,
            ErrorCode::ContextMismatch
        );
    }

    #[test]
    fn fake_ciphertext_codec_is_strict() {
        let c = encode_fake_ciphertext(&[1.5, -2.0]);
        assert_eq!(decode_fake_ciphertext(&c).unwrap(), vec![1.5, -2.0]);
        assert!(decode_fake_ciphertext(&c[..c.len() - 1]).is_err());
        assert!(decode_fake_ciphertext(b"REAL").is_err());
        let mut nan = encode_fake_ciphertext(&[0.0]);
        let n = nan.len();
        nan[n - 8..].copy_from_slice(&f64::NAN.to_bits().to_be_bytes());
        assert!(decode_fake_ciphertext(&nan).is_err());
        assert_ne!(fake_context_digest(b"a"), fake_context_digest(b"b"));
    }
}
