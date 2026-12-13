//! Client-side CKKS encryption through a local OpenFHE worker in `--public-only` mode
//! (spec §12.1: the client never needs the secret key to encrypt; the worker refuses
//! `ScoreBatch` in this mode).
//!
//! Two ways to get the public material:
//!
//! - an owner key directory (e.g. from `openfhe-ckks-worker keygen`, client_ckks_storage);
//! - the service's public material for a configured context
//!   (`GET /ckks/{digest}/public`, trusted_ckks): it is written into a fresh `0700` work
//!   directory, and the context digest is **recomputed** and compared with the manifest's
//!   before anything is encrypted.
//!
//! The worker executable is pinned by its SHA-256 (as in the service).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sec_ckks::{CkksBackend, OpenFheWorkerBackend, WorkerPool, WorkerPoolConfig};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::Distance;
use sec_protocol::wire::CkksCiphertextWire;
use sec_protocol::{Digest32, ErrorCode};

use crate::error::{Result, err, integrity, invalid, io};
use crate::keys::write_private_file;
use crate::views::CkksPublicView;

/// SHA-256 of a file (to pin a worker executable).
pub fn sha256_file(path: &Path) -> Result<Digest32> {
    let bytes = fs_err::read(path).map_err(io)?;
    Ok(sec_protocol::sha256(&bytes))
}

/// Local public-only OpenFHE worker.
pub struct LocalCkksEncryptor {
    backend: OpenFheWorkerBackend,
    pool: Arc<WorkerPool>,
}

impl std::fmt::Debug for LocalCkksEncryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCkksEncryptor")
            .field("context_digest", &self.context_digest())
            .finish_non_exhaustive()
    }
}

impl LocalCkksEncryptor {
    /// Start a public-only worker on `key_dir`. `expected_digest` (e.g. the manifest's
    /// context digest) must match the digest recomputed from the exported public material.
    pub async fn start(
        worker: &Path,
        worker_sha256: Digest32,
        key_dir: &Path,
        expected_digest: Option<Digest32>,
    ) -> Result<Self> {
        let worker = absolute(worker)?;
        let key_dir = absolute(key_dir)?;
        let mut cfg = WorkerPoolConfig::new(worker, worker_sha256, key_dir);
        cfg.public_only = true;
        cfg.workers = 1;
        cfg.expected_context_digest = expected_digest;
        let pool = Arc::new(WorkerPool::start(cfg).await?);
        let backend = match OpenFheWorkerBackend::connect(pool.clone(), expected_digest).await {
            Ok(b) => b,
            Err(e) => {
                pool.shutdown();
                return Err(e);
            }
        };
        Ok(LocalCkksEncryptor { backend, pool })
    }

    /// Write the service's public material for `profile_name` into the new directory
    /// `work_dir` (created with mode `0700`) and start a public-only worker on it. The digest
    /// recomputed from the material must equal `expected_digest` (the manifest's).
    pub async fn from_public_material(
        worker: &Path,
        worker_sha256: Digest32,
        work_dir: &Path,
        profile_name: &str,
        public: &CkksPublicView,
        expected_digest: Digest32,
    ) -> Result<Self> {
        if sec_ckks::profile::find(profile_name).is_none() {
            return Err(err(ErrorCode::ContextMismatch, "unknown CKKS profile"));
        }
        let recomputed = sec_ckks::profile::context_digest(
            profile_name,
            &public.crypto_context,
            &public.public_key,
        );
        if recomputed != expected_digest || public.context_digest != expected_digest {
            return Err(err(
                ErrorCode::ContextMismatch,
                "public CKKS material does not match the expected context digest",
            ));
        }
        create_private_dir(work_dir)?;
        write_private_file(
            &work_dir.join("profile.txt"),
            format!("profile={profile_name}\n").as_bytes(),
            false,
        )?;
        write_private_file(
            &work_dir.join("crypto_context.bin"),
            &public.crypto_context,
            false,
        )?;
        write_private_file(&work_dir.join("public_key.bin"), &public.public_key, false)?;
        Self::start(worker, worker_sha256, work_dir, Some(expected_digest)).await
    }

    pub fn context_digest(&self) -> Digest32 {
        self.backend.info().context_digest
    }

    pub fn profile_name(&self) -> &str {
        &self.backend.info().profile_name
    }

    /// Largest vector dimension of the context.
    pub fn max_dimension(&self) -> u32 {
        self.backend.info().max_dimension()
    }

    /// Encrypt raw vectors (already normalized as the collection expects).
    pub async fn encrypt(&self, vectors: &[Vec<f64>]) -> Result<Vec<CkksCiphertextWire>> {
        let digest = self.context_digest();
        let cts = self.backend.encrypt(vectors).await?;
        if cts.len() != vectors.len() {
            return Err(integrity(
                "worker returned a different number of ciphertexts",
            ));
        }
        Ok(cts
            .into_iter()
            .map(|ciphertext| CkksCiphertextWire {
                context_digest: digest,
                ciphertext,
            })
            .collect())
    }

    /// Encrypt vectors for `manifest`: checks the context and dimension and L2-normalizes
    /// for cosine (as the trusted gateway does for plaintext ingest).
    pub async fn encrypt_for(
        &self,
        manifest: &SecurityManifest,
        vectors: &[Vec<f32>],
    ) -> Result<Vec<CkksCiphertextWire>> {
        if manifest.context_digest != Some(self.context_digest()) {
            return Err(err(
                ErrorCode::ContextMismatch,
                "encryptor context does not match the collection",
            ));
        }
        let mut prepared = Vec::with_capacity(vectors.len());
        for v in vectors {
            if v.len() != manifest.dimension as usize {
                return Err(invalid("vector dimension does not match the collection"));
            }
            let mut x: Vec<f64> = v.iter().map(|f| f64::from(*f)).collect();
            if x.iter().any(|f| !f.is_finite()) {
                return Err(invalid("vector contains a non-finite value"));
            }
            if manifest.distance == Distance::Cosine {
                let norm = x.iter().map(|f| f * f).sum::<f64>().sqrt();
                if norm == 0.0 {
                    return Err(invalid("zero vector cannot be normalized"));
                }
                for f in &mut x {
                    *f /= norm;
                }
            }
            prepared.push(x);
        }
        self.encrypt(&prepared).await
    }

    /// Stop the worker processes.
    pub fn shutdown(&self) {
        self.pool.shutdown();
    }
}

impl Drop for LocalCkksEncryptor {
    fn drop(&mut self) {
        self.pool.shutdown();
    }
}

fn absolute(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir().map_err(io)?.join(p))
    }
}

fn create_private_dir(dir: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            err(ErrorCode::AlreadyExists, "work directory already exists")
        } else {
            io(e)
        }
    })
}
