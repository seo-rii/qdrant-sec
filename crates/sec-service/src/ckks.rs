//! Configured CKKS backends (spec §12, design §13).
//!
//! Production backends are OpenFHE worker pools (`sec_ckks::OpenFheWorkerBackend`): the
//! executable is pinned by SHA-256, runs sandboxed with rlimits, and its context is verified on
//! connect. The plaintext fake backend exists only with the `testing` feature and is refused
//! unless `ckks.allow_fake = true` (which itself requires `dev_mode`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use sec_ckks::{
    BackendPolicy, CkksBackend, ContextInfo, OpenFheWorkerBackend, PublicMaterial, ResourceLimits,
    WorkerPool, WorkerPoolConfig, ensure_backend_allowed,
};
use sec_protocol::ids::TenantId;
use sec_protocol::wire::CkksProfileInfo;
use sec_protocol::{Digest32, ErrorCode, SecError};

use crate::config::{CkksConfig, ConfigResult, cfg_err, parse_hex32};

/// One configured CKKS context.
pub struct CkksEntry {
    pub info: ContextInfo,
    pub backend: Arc<dyn CkksBackend>,
    pool: Option<Arc<WorkerPool>>,
    /// Tenants allowed to use the context; `None` = shared by every tenant.
    tenants: Option<BTreeSet<TenantId>>,
    /// Bytes of the exported public material (serialized context + public key), measured
    /// when the context was registered.
    public_bytes: u64,
    /// Bytes of the evaluation key files the worker loads (`eval_mult_key.bin`,
    /// `eval_sum_key.bin`); `None` for injected backends without a key directory.
    eval_key_bytes: Option<u64>,
}

/// Evaluation key files of an OpenFHE worker key directory (workers/openfhe-ckks engine).
const EVAL_KEY_FILES: [&str; 2] = ["eval_mult_key.bin", "eval_sum_key.bin"];

/// Total size of the evaluation key files in `key_dir` (missing files count 0).
fn eval_key_bytes(key_dir: &std::path::Path) -> u64 {
    EVAL_KEY_FILES
        .iter()
        .filter_map(|f| std::fs::metadata(key_dir.join(f)).ok())
        .map(|m| m.len())
        .sum()
}

impl std::fmt::Debug for CkksEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CkksEntry")
            .field("profile", &self.info.profile_name)
            .field("real_backend", &self.info.real_backend)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
pub struct CkksRegistry {
    entries: Vec<CkksEntry>,
    allow_fake: bool,
}

impl CkksRegistry {
    pub fn empty(allow_fake: bool) -> CkksRegistry {
        CkksRegistry {
            entries: Vec::new(),
            allow_fake,
        }
    }

    pub fn allow_fake(&self) -> bool {
        self.allow_fake
    }

    /// Start one worker pool per configured context and verify it.
    pub async fn start(cfg: &CkksConfig) -> ConfigResult<CkksRegistry> {
        let mut reg = CkksRegistry::empty(cfg.allow_fake);
        if cfg.contexts.is_empty() {
            return Ok(reg);
        }
        let program = cfg
            .worker_path
            .clone()
            .ok_or_else(|| cfg_err("ckks.worker_path is required"))?;
        let sha = cfg
            .worker_sha256
            .as_deref()
            .and_then(parse_hex32)
            .ok_or_else(|| cfg_err("ckks.worker_sha256 must be 64 hex characters"))?;
        for ctx in &cfg.contexts {
            let mut pc = WorkerPoolConfig::new(program.clone(), Digest32(sha), ctx.key_dir.clone());
            pc.workers = cfg.workers;
            pc.queue_capacity = cfg.queue_capacity;
            pc.request_timeout = Duration::from_millis(cfg.request_timeout_ms);
            pc.startup_timeout = Duration::from_millis(cfg.startup_timeout_ms);
            if let Some(m) = cfg.max_frame_bytes {
                pc.max_frame_bytes = m;
            }
            let d = ResourceLimits::default();
            pc.limits = ResourceLimits {
                address_space_bytes: cfg.address_space_bytes.or(d.address_space_bytes),
                cpu_seconds: cfg.cpu_seconds.or(d.cpu_seconds),
                open_files: cfg.open_files.unwrap_or(d.open_files),
            };
            let pool = Arc::new(
                WorkerPool::start(pc)
                    .await
                    .map_err(|e| cfg_err(format!("ckks worker pool: {}", e.message)))?,
            );
            let backend = match OpenFheWorkerBackend::connect(pool.clone(), None).await {
                Ok(b) => b,
                Err(e) => {
                    pool.shutdown();
                    return Err(cfg_err(format!("ckks worker: {}", e.message)));
                }
            };
            let digest = backend.context_info().await.map(|i| i.context_digest);
            reg.add(Arc::new(backend), Some(pool))
                .await
                .map_err(|e| cfg_err(format!("ckks worker: {}", e.message)))?;
            if let Ok(d) = &digest
                && let Some(e) = reg.entries.iter_mut().find(|e| &e.info.context_digest == d)
            {
                e.eval_key_bytes = Some(eval_key_bytes(&ctx.key_dir));
            }
            if let Some(tenants) = ctx.tenant_scope()? {
                let digest = digest.map_err(|e| cfg_err(format!("ckks worker: {}", e.message)))?;
                reg.restrict_to_tenants(&digest, tenants)
                    .map_err(|e| cfg_err(format!("ckks worker: {}", e.message)))?;
            }
        }
        Ok(reg)
    }

    /// Register a backend (tests inject fakes here). Fake backends need `allow_fake`.
    pub async fn add(
        &mut self,
        backend: Arc<dyn CkksBackend>,
        pool: Option<Arc<WorkerPool>>,
    ) -> Result<(), SecError> {
        let info = backend.context_info().await?;
        let policy = if self.allow_fake {
            BackendPolicy::AllowFakeForTests
        } else {
            BackendPolicy::RealOnly
        };
        ensure_backend_allowed(&info, policy)?;
        let public = backend.export_public().await?;
        let public_bytes = (public.crypto_context.len() + public.public_key.len()) as u64;
        if self
            .entries
            .iter()
            .any(|e| e.info.context_digest == info.context_digest)
        {
            return Err(SecError::new(
                ErrorCode::AlreadyExists,
                "duplicate ckks context",
            ));
        }
        self.entries.push(CkksEntry {
            info,
            backend,
            pool,
            tenants: None,
            public_bytes,
            eval_key_bytes: None,
        });
        Ok(())
    }

    /// Allow only `tenants` to use the context `context_digest` (`ckks.contexts.tenants`).
    pub fn restrict_to_tenants(
        &mut self,
        context_digest: &Digest32,
        tenants: BTreeSet<TenantId>,
    ) -> Result<(), SecError> {
        let e = self
            .entries
            .iter_mut()
            .find(|e| &e.info.context_digest == context_digest)
            .ok_or_else(|| SecError::new(ErrorCode::NotFound, "unknown ckks context"))?;
        e.tenants = Some(tenants);
        Ok(())
    }

    /// Spec §18 byte limits of a manifest against the measured material of its context:
    /// the public context (what `GET /ckks/{digest}/public` returns and clients deserialize)
    /// must fit `max_public_context_bytes`, and the evaluation keys the worker holds must fit
    /// `max_eval_key_bytes` (`LIMIT_EXCEEDED`). Unknown contexts are left to the policy.
    pub fn check_manifest_limits(
        &self,
        context_digest: &Digest32,
        limits: &sec_protocol::manifest::Limits,
    ) -> Result<(), SecError> {
        let Some(e) = self.get(context_digest) else {
            return Ok(());
        };
        if e.public_bytes > u64::from(limits.max_public_context_bytes) {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "CKKS public context exceeds the manifest's max_public_context_bytes",
            ));
        }
        if e.eval_key_bytes
            .is_some_and(|b| b > u64::from(limits.max_eval_key_bytes))
        {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "CKKS evaluation keys exceed the manifest's max_eval_key_bytes",
            ));
        }
        Ok(())
    }

    /// Tenant allowlists by context digest (contexts shared by every tenant are absent).
    pub fn tenant_scopes(&self) -> BTreeMap<Digest32, BTreeSet<TenantId>> {
        self.entries
            .iter()
            .filter_map(|e| e.tenants.clone().map(|t| (e.info.context_digest, t)))
            .collect()
    }

    /// Whether `tenant` may use `context_digest` (unknown contexts: false).
    pub fn allows(&self, context_digest: &Digest32, tenant: &TenantId) -> bool {
        self.get(context_digest)
            .is_some_and(|e| e.tenants.as_ref().is_none_or(|t| t.contains(tenant)))
    }

    /// Profiles `tenant` may use (capabilities listing).
    pub fn profiles_for(&self, tenant: &TenantId) -> Vec<CkksProfileInfo> {
        self.entries
            .iter()
            .filter(|e| e.tenants.as_ref().is_none_or(|t| t.contains(tenant)))
            .map(|e| e.info.to_profile_info())
            .collect()
    }

    pub fn get(&self, context_digest: &Digest32) -> Option<&CkksEntry> {
        self.entries
            .iter()
            .find(|e| &e.info.context_digest == context_digest)
    }

    /// Backend for a context, or `CONTEXT_MISMATCH`.
    pub fn backend(&self, context_digest: &Digest32) -> Result<Arc<dyn CkksBackend>, SecError> {
        self.get(context_digest)
            .map(|e| e.backend.clone())
            .ok_or_else(|| {
                SecError::new(
                    ErrorCode::ContextMismatch,
                    "no configured CKKS worker serves this context",
                )
            })
    }

    pub fn profiles(&self) -> Vec<CkksProfileInfo> {
        self.entries
            .iter()
            .map(|e| e.info.to_profile_info())
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub async fn public_material(
        &self,
        context_digest: &Digest32,
    ) -> Result<PublicMaterial, SecError> {
        self.backend(context_digest)?.export_public().await
    }

    /// Readiness: every configured context answers a ContextInfo round trip with its pinned
    /// digest.
    pub async fn ready(&self) -> bool {
        for e in &self.entries {
            match e.backend.context_info().await {
                Ok(i) if i.context_digest == e.info.context_digest => {}
                _ => return false,
            }
        }
        true
    }

    /// Stop every worker process this registry started.
    pub fn shutdown(&self) {
        for e in &self.entries {
            if let Some(p) = &e.pool {
                p.shutdown();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `check_manifest_limits` refuses a manifest whose `max_eval_key_bytes` is below the
    /// evaluation keys measured in the context's key directory, and one whose
    /// `max_public_context_bytes` is below the exported public material.
    #[tokio::test]
    async fn manifest_limits_cover_eval_keys_and_public_context() {
        let mut reg = CkksRegistry::empty(true);
        reg.add(Arc::new(sec_ckks::fake::FakeBackend::new(16)), None)
            .await
            .expect("add");
        let digest = reg.entries[0].info.context_digest;
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("eval_mult_key.bin"), vec![0u8; 3000]).expect("write");
        std::fs::write(dir.path().join("eval_sum_key.bin"), vec![0u8; 1000]).expect("write");
        std::fs::write(dir.path().join("public_key.bin"), vec![0u8; 9000]).expect("write");
        let measured = eval_key_bytes(dir.path());
        assert_eq!(measured, 4000, "only the evaluation key files count");
        reg.entries[0].eval_key_bytes = Some(measured);

        let mut limits = sec_protocol::manifest::Limits::default();
        reg.check_manifest_limits(&digest, &limits)
            .expect("defaults fit");
        limits.max_eval_key_bytes = 3999;
        let e = reg
            .check_manifest_limits(&digest, &limits)
            .expect_err("eval keys too large");
        assert_eq!(e.code, ErrorCode::LimitExceeded);
        assert!(e.message.contains("max_eval_key_bytes"), "{}", e.message);
        limits.max_eval_key_bytes = 4000;
        reg.check_manifest_limits(&digest, &limits)
            .expect("exact fit");

        // Injected backends without a key directory are bounded by their public context only.
        reg.entries[0].eval_key_bytes = None;
        limits.max_eval_key_bytes = 0;
        reg.check_manifest_limits(&digest, &limits)
            .expect("no measured eval keys");
        limits.max_public_context_bytes = 0;
        let e = reg
            .check_manifest_limits(&digest, &limits)
            .expect_err("public context too large");
        assert_eq!(e.code, ErrorCode::LimitExceeded);
        // Unknown contexts are left to the policy.
        reg.check_manifest_limits(&Digest32([7; 32]), &limits)
            .expect("unknown context");
    }
}
