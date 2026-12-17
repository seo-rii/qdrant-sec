//! CKKS backends (design doc §6, spec §12.1, §22 "real CKKS").
//!
//! [`OpenFheWorkerBackend`] talks to the real OpenFHE worker through a [`WorkerPool`].
//! [`crate::fake::FakeBackend`] (feature `testing`) is a plaintext stand-in for tests. Every
//! backend reports `real_backend` in its [`ContextInfo`]; callers that serve production
//! traffic must check it with [`ensure_backend_allowed`] so real and fake results never mix.

use std::sync::Arc;

use async_trait::async_trait;
use sec_protocol::wire::CkksProfileInfo;
use sec_protocol::{Digest32, ErrorCode, SecError};

use crate::pool::WorkerPool;
use crate::profile::{self, CkksProfile};
use crate::protocol::{
    EvalPlan, MAX_BATCH, PROTOCOL_VERSION, PublicMaterial, Request, Response, WorkerContextInfo,
};

/// Verified description of a backend's CKKS context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextInfo {
    pub context_digest: Digest32,
    pub profile_name: String,
    pub ring_dim: u32,
    pub slots: u32,
    pub mult_depth: u32,
    pub scale_bits: u32,
    pub security_level_bits: u32,
    pub has_secret_key: bool,
    /// `true` only for a real OpenFHE worker whose context matched a known profile and whose
    /// digest was recomputed from its exported public material.
    pub real_backend: bool,
}

impl ContextInfo {
    /// Largest vector dimension (one vector per ciphertext).
    pub fn max_dimension(&self) -> u32 {
        self.slots
    }

    /// Capability-table row for `GET /sec/v1/capabilities`.
    pub fn to_profile_info(&self) -> CkksProfileInfo {
        CkksProfileInfo {
            profile_name: self.profile_name.clone(),
            context_digest: self.context_digest,
            ring_dimension: self.ring_dim,
            slots: self.slots,
            max_dimension: self.max_dimension(),
            security_level_bits: self.security_level_bits,
            distances: vec![
                sec_protocol::profile::Distance::Dot,
                sec_protocol::profile::Distance::Cosine,
            ],
            real_backend: self.real_backend,
        }
    }
}

/// Whether a caller accepts a fake backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendPolicy {
    /// Production: only a verified real OpenFHE backend.
    RealOnly,
    /// Explicit test configuration: a fake backend is accepted.
    AllowFakeForTests,
}

/// Refuses a fake backend unless the configuration explicitly allows it.
pub fn ensure_backend_allowed(info: &ContextInfo, policy: BackendPolicy) -> Result<(), SecError> {
    if !info.real_backend && policy == BackendPolicy::RealOnly {
        return Err(SecError::new(
            ErrorCode::Unavailable,
            "fake CKKS backend is not allowed in this configuration",
        ));
    }
    Ok(())
}

#[async_trait]
pub trait CkksBackend: Send + Sync {
    async fn context_info(&self) -> Result<ContextInfo, SecError>;

    /// Public crypto context and public key for client-side encryption.
    async fn export_public(&self) -> Result<PublicMaterial, SecError>;

    /// Encrypts plaintext vectors (trusted plaintext ingest / query). One ciphertext each.
    async fn encrypt(&self, vectors: &[Vec<f64>]) -> Result<Vec<Vec<u8>>, SecError>;

    /// Plan-bound inner products of `query_ct` with every record, in order. Only the
    /// decrypted result slot is returned; there is no general decryption API.
    async fn score_batch(
        &self,
        plan: &EvalPlan,
        query_ct: &[u8],
        record_cts: &[&[u8]],
    ) -> Result<Vec<f64>, SecError>;
}

/// Validates a ScoreBatch call against a known context before it is sent anywhere.
pub(crate) fn check_score_inputs(
    info: &ContextInfo,
    plan: &EvalPlan,
    query_ct: &[u8],
    record_cts: &[&[u8]],
) -> Result<(), SecError> {
    if plan.context_digest != info.context_digest {
        return Err(SecError::new(
            ErrorCode::ContextMismatch,
            "evaluation plan is bound to another CKKS context",
        ));
    }
    if profile::query_digest(query_ct) != plan.query_digest {
        return Err(SecError::new(
            ErrorCode::IntegrityViolation,
            "query ciphertext does not match the evaluation plan",
        ));
    }
    if record_cts.is_empty() || record_cts.len() > MAX_BATCH as usize {
        return Err(SecError::new(
            ErrorCode::LimitExceeded,
            "ckks batch size out of range",
        ));
    }
    if plan.expected_count as usize != record_cts.len() {
        return Err(SecError::invalid(
            "record count does not match the evaluation plan",
        ));
    }
    if !info.has_secret_key {
        return Err(SecError::new(
            ErrorCode::PermissionDenied,
            "ckks backend has no decryption authority",
        ));
    }
    Ok(())
}

pub(crate) fn check_encrypt_inputs(
    info: &ContextInfo,
    vectors: &[Vec<f64>],
) -> Result<(), SecError> {
    if vectors.is_empty() || vectors.len() > MAX_BATCH as usize {
        return Err(SecError::new(
            ErrorCode::LimitExceeded,
            "ckks batch size out of range",
        ));
    }
    for v in vectors {
        profile::validate_vector(v, info.slots).map_err(SecError::invalid)?;
    }
    Ok(())
}

fn unexpected() -> SecError {
    SecError::new(ErrorCode::Internal, "unexpected ckks worker response")
}

/// Checks a worker's self-reported context against the profile table.
pub fn verify_worker_context(ci: &WorkerContextInfo) -> Result<&'static CkksProfile, SecError> {
    let mismatch = || {
        SecError::new(
            ErrorCode::ContextMismatch,
            "ckks worker context does not match a known profile",
        )
    };
    let p = profile::find(&ci.profile_name).ok_or_else(mismatch)?;
    if ci.ring_dim != p.ring_dim
        || ci.slots != p.slots
        || ci.mult_depth != p.mult_depth
        || ci.scale_bits != p.scale_bits
        || ci.security_level_bits != p.security_level_bits
    {
        return Err(mismatch());
    }
    Ok(p)
}

/// Real backend: OpenFHE worker processes behind a [`WorkerPool`].
pub struct OpenFheWorkerBackend {
    pool: Arc<WorkerPool>,
    info: ContextInfo,
    public: PublicMaterial,
}

impl std::fmt::Debug for OpenFheWorkerBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenFheWorkerBackend")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl OpenFheWorkerBackend {
    /// Verifies the pool's workers: protocol version, known profile (ring dimension, slots,
    /// depth, scale, 128-bit security as checked by the worker on the deserialized context),
    /// and the context digest recomputed here from the exported public material. If
    /// `expected_digest` is given (e.g. from a manifest), it must match too.
    pub async fn connect(
        pool: Arc<WorkerPool>,
        expected_digest: Option<Digest32>,
    ) -> Result<Self, SecError> {
        let hello = match pool
            .call(&Request::Hello {
                protocol_version: PROTOCOL_VERSION,
            })
            .await?
        {
            Response::Hello(h) => h,
            _ => return Err(unexpected()),
        };
        if hello.protocol_version != PROTOCOL_VERSION {
            return Err(SecError::new(
                ErrorCode::Unavailable,
                "ckks worker protocol version mismatch",
            ));
        }
        let ci = match pool.call(&Request::ContextInfo).await? {
            Response::ContextInfo(c) => c,
            _ => return Err(unexpected()),
        };
        verify_worker_context(&ci)?;
        let public = match pool.call(&Request::ExportPublic).await? {
            Response::ExportPublic(p) => p,
            _ => return Err(unexpected()),
        };
        let recomputed =
            profile::context_digest(&ci.profile_name, &public.crypto_context, &public.public_key);
        if recomputed != ci.context_digest {
            return Err(SecError::new(
                ErrorCode::IntegrityViolation,
                "ckks worker context digest does not match its public material",
            ));
        }
        if let Some(expected) = expected_digest
            && expected != recomputed
        {
            return Err(SecError::new(
                ErrorCode::ContextMismatch,
                "ckks worker context does not match the expected digest",
            ));
        }
        Ok(OpenFheWorkerBackend {
            info: ContextInfo {
                context_digest: ci.context_digest,
                profile_name: ci.profile_name,
                ring_dim: ci.ring_dim,
                slots: ci.slots,
                mult_depth: ci.mult_depth,
                scale_bits: ci.scale_bits,
                security_level_bits: ci.security_level_bits,
                has_secret_key: ci.has_secret_key,
                real_backend: true,
            },
            pool,
            public,
        })
    }

    pub fn pool(&self) -> &Arc<WorkerPool> {
        &self.pool
    }

    pub fn info(&self) -> &ContextInfo {
        &self.info
    }
}

#[async_trait]
impl CkksBackend for OpenFheWorkerBackend {
    async fn context_info(&self) -> Result<ContextInfo, SecError> {
        // Re-ask a worker so a replaced process is re-verified against the pinned digest.
        match self.pool.call(&Request::ContextInfo).await? {
            Response::ContextInfo(c) if c.context_digest == self.info.context_digest => {
                Ok(self.info.clone())
            }
            Response::ContextInfo(_) => Err(SecError::new(
                ErrorCode::ContextMismatch,
                "ckks worker context changed",
            )),
            _ => Err(unexpected()),
        }
    }

    async fn export_public(&self) -> Result<PublicMaterial, SecError> {
        Ok(self.public.clone())
    }

    async fn encrypt(&self, vectors: &[Vec<f64>]) -> Result<Vec<Vec<u8>>, SecError> {
        check_encrypt_inputs(&self.info, vectors)?;
        match self
            .pool
            .call(&Request::Encrypt {
                vectors: vectors.to_vec(),
            })
            .await?
        {
            Response::Encrypt(cts) if cts.len() == vectors.len() => Ok(cts),
            _ => Err(unexpected()),
        }
    }

    async fn score_batch(
        &self,
        plan: &EvalPlan,
        query_ct: &[u8],
        record_cts: &[&[u8]],
    ) -> Result<Vec<f64>, SecError> {
        check_score_inputs(&self.info, plan, query_ct, record_cts)?;
        let req = Request::ScoreBatch {
            plan: plan.clone(),
            query_ct,
            record_cts: record_cts.to_vec(),
        };
        match self.pool.call(&req).await? {
            Response::ScoreBatch(scores)
                if scores.len() == record_cts.len() && scores.iter().all(|s| s.is_finite()) =>
            {
                Ok(scores)
            }
            _ => Err(unexpected()),
        }
    }
}

#[cfg(test)]
mod tests {
    use sec_protocol::sha256;

    use super::*;

    fn info(real: bool) -> ContextInfo {
        ContextInfo {
            context_digest: sha256(b"ctx"),
            profile_name: "ckks-v2-n8192-d2-s50".into(),
            ring_dim: 8192,
            slots: 4096,
            mult_depth: 2,
            scale_bits: 50,
            security_level_bits: 128,
            has_secret_key: true,
            real_backend: real,
        }
    }

    fn plan(q: &[u8], n: u32) -> EvalPlan {
        EvalPlan {
            operation_id: "op".into(),
            query_digest: sha256(q),
            context_digest: sha256(b"ctx"),
            revision: 1,
            metric: sec_protocol::profile::Distance::Dot,
            expected_count: n,
            result_mask: true,
        }
    }

    #[test]
    fn fake_backend_refused_unless_allowed() {
        assert!(ensure_backend_allowed(&info(true), BackendPolicy::RealOnly).is_ok());
        let e = ensure_backend_allowed(&info(false), BackendPolicy::RealOnly).unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert!(ensure_backend_allowed(&info(false), BackendPolicy::AllowFakeForTests).is_ok());
        assert!(info(true).to_profile_info().real_backend);
        assert_eq!(info(true).to_profile_info().max_dimension, 4096);
    }

    #[test]
    fn score_input_binding() {
        let i = info(true);
        let q = b"query";
        let r: Vec<&[u8]> = vec![b"a", b"b"];
        assert!(check_score_inputs(&i, &plan(q, 2), q, &r).is_ok());
        let mut p = plan(q, 2);
        p.context_digest = sha256(b"other");
        assert_eq!(
            check_score_inputs(&i, &p, q, &r).unwrap_err().code,
            ErrorCode::ContextMismatch
        );
        assert_eq!(
            check_score_inputs(&i, &plan(b"other", 2), q, &r)
                .unwrap_err()
                .code,
            ErrorCode::IntegrityViolation
        );
        assert_eq!(
            check_score_inputs(&i, &plan(q, 3), q, &r).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            check_score_inputs(&i, &plan(q, 0), q, &[])
                .unwrap_err()
                .code,
            ErrorCode::LimitExceeded
        );
        let mut public = i.clone();
        public.has_secret_key = false;
        assert_eq!(
            check_score_inputs(&public, &plan(q, 2), q, &r)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn encrypt_input_checks() {
        let i = info(true);
        assert!(check_encrypt_inputs(&i, &[vec![0.5; 8]]).is_ok());
        assert!(check_encrypt_inputs(&i, &[]).is_err());
        assert!(check_encrypt_inputs(&i, &[vec![0.0; 4097]]).is_err());
        assert!(check_encrypt_inputs(&i, &[vec![f64::NAN]]).is_err());
    }

    #[test]
    fn worker_context_must_match_profile_table() {
        let mut ci = WorkerContextInfo {
            context_digest: sha256(b"ctx"),
            profile_name: "ckks-v2-n16384-d2-s50".into(),
            ring_dim: 16384,
            slots: 8192,
            mult_depth: 2,
            scale_bits: 50,
            security_level_bits: 128,
            has_secret_key: true,
        };
        assert!(verify_worker_context(&ci).is_ok());
        ci.ring_dim = 8192;
        assert_eq!(
            verify_worker_context(&ci).unwrap_err().code,
            ErrorCode::ContextMismatch
        );
        ci.ring_dim = 16384;
        ci.security_level_bits = 0;
        assert!(verify_worker_context(&ci).is_err());
        ci.security_level_bits = 128;
        ci.profile_name = "FAKE".into();
        assert!(verify_worker_context(&ci).is_err());
    }
}
