//! Client-side CKKS encryption through a local OpenFHE worker in `--public-only` mode
//! (spec §12.1: the client never needs the secret key to encrypt; the worker refuses
//! `ScoreBatch` in this mode).
//!
//! Three ways to get the public material, recorded as the encryptor's [`ContextOrigin`]:
//!
//! - an owner key directory (from `openfhe-ckks-worker keygen` on the owner's machine,
//!   client_ckks_storage) — [`LocalCkksEncryptor::start`];
//! - an owner's [`ClientCkksContext`] handed to a writer (public material only) —
//!   [`LocalCkksEncryptor::from_client_context`];
//! - the service's public material for a configured context (`GET /ckks/{digest}/public`,
//!   trusted_ckks) — [`LocalCkksEncryptor::from_public_material`].
//!
//! Public material is written into a fresh `0700` work directory, and the context digest is
//! **recomputed** and compared with the expected (manifest) digest before anything is
//! encrypted.
//!
//! client_ckks_storage must use the owner's own context: the service holds the secret key of
//! every context it serves, so it could decrypt every stored vector (SECURITY_MODEL §2.3).
//! [`LocalCkksEncryptor::encrypt_for`] therefore refuses to encrypt for a client_ckks_storage
//! collection with an encryptor built from the service's public material, unless the caller
//! explicitly accepted that ([`LocalCkksEncryptor::allow_service_context_for_storage`]); the
//! service itself refuses such manifests.
//!
//! The worker executable is pinned by its SHA-256 (as in the service).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sec_ckks::{CkksBackend, OpenFheWorkerBackend, WorkerPool, WorkerPoolConfig};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::{Distance, Profile};
use sec_protocol::wire::CkksCiphertextWire;
use sec_protocol::{Digest32, ErrorCode};

use crate::error::{Result, err, integrity, invalid, io};
use crate::keys::{read_bounded, write_private_file};
use crate::views::CkksPublicView;

/// SHA-256 of a file (to pin a worker executable).
pub fn sha256_file(path: &Path) -> Result<Digest32> {
    let bytes = fs_err::read(path).map_err(io)?;
    Ok(sec_protocol::sha256(&bytes))
}

/// Largest public CKKS material (crypto context + public key) the SDK reads or accepts.
pub const MAX_CKKS_PUBLIC_BYTES: u64 = 64 << 20;

/// Where an encryptor's public material came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextOrigin {
    /// An owner key directory on this machine.
    OwnerKeyDir,
    /// An owner's public material ([`ClientCkksContext`]).
    ClientPublic,
    /// The service's public material of a configured context: the service holds its secret
    /// key.
    ServiceContext,
}

/// The public part of an owner-owned CKKS context: profile, serialized crypto context and
/// public key (never a secret or evaluation key), with the context digest recomputed from
/// the bytes. It names the context in a client_ckks_storage manifest
/// ([`crate::ManifestBuilder::client_ckks_storage`]) and is what the owner hands to writers.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientCkksContext {
    profile_name: String,
    context_digest: Digest32,
    crypto_context: Vec<u8>,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for ClientCkksContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCkksContext")
            .field("profile_name", &self.profile_name)
            .field("context_digest", &self.context_digest)
            .finish_non_exhaustive()
    }
}

impl ClientCkksContext {
    /// From public material. The profile must be a known CKKS profile and the material at
    /// most [`MAX_CKKS_PUBLIC_BYTES`]; the digest is computed here.
    pub fn from_public(
        profile_name: &str,
        crypto_context: Vec<u8>,
        public_key: Vec<u8>,
    ) -> Result<Self> {
        if sec_protocol::manifest::ckks_profile_slots(profile_name).is_none()
            || sec_ckks::profile::find(profile_name).is_none()
        {
            return Err(err(ErrorCode::ContextMismatch, "unknown CKKS profile"));
        }
        if crypto_context.is_empty()
            || public_key.is_empty()
            || (crypto_context.len() + public_key.len()) as u64 > MAX_CKKS_PUBLIC_BYTES
        {
            return Err(invalid("public CKKS material is empty or too large"));
        }
        let context_digest =
            sec_ckks::profile::context_digest(profile_name, &crypto_context, &public_key);
        Ok(ClientCkksContext {
            profile_name: profile_name.to_owned(),
            context_digest,
            crypto_context,
            public_key,
        })
    }

    /// Read the public part of an owner key directory (`profile.txt`, `crypto_context.bin`,
    /// `public_key.bin`); secret and evaluation keys are not read.
    pub fn load(key_dir: &Path) -> Result<Self> {
        let profile = read_bounded(&key_dir.join("profile.txt"), 4096)?;
        let profile = std::str::from_utf8(&profile)
            .ok()
            .and_then(|t| t.lines().next())
            .and_then(|l| l.trim().strip_prefix("profile="))
            .ok_or_else(|| invalid("profile.txt must start with profile=<name>"))?
            .to_owned();
        let crypto_context =
            read_bounded(&key_dir.join("crypto_context.bin"), MAX_CKKS_PUBLIC_BYTES)?;
        let public_key = read_bounded(&key_dir.join("public_key.bin"), MAX_CKKS_PUBLIC_BYTES)?;
        Self::from_public(&profile, crypto_context, public_key)
    }

    /// From a public view (e.g. received from the owner), checked against `expected_digest`
    /// (the owner-signed manifest's context digest).
    pub fn from_view(
        profile_name: &str,
        view: &CkksPublicView,
        expected_digest: Digest32,
    ) -> Result<Self> {
        let c = Self::from_public(
            profile_name,
            view.crypto_context.clone(),
            view.public_key.clone(),
        )?;
        if c.context_digest != expected_digest || view.context_digest != expected_digest {
            return Err(err(
                ErrorCode::ContextMismatch,
                "public CKKS material does not match the expected context digest",
            ));
        }
        Ok(c)
    }

    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    pub fn context_digest(&self) -> Digest32 {
        self.context_digest
    }

    /// Largest vector dimension (slots) of the profile.
    pub fn max_dimension(&self) -> u32 {
        sec_protocol::manifest::ckks_profile_slots(&self.profile_name).unwrap_or(0)
    }

    /// The material as a public view, to hand to writers.
    pub fn public_view(&self) -> CkksPublicView {
        CkksPublicView {
            context_digest: self.context_digest,
            crypto_context: self.crypto_context.clone(),
            public_key: self.public_key.clone(),
        }
    }
}

/// Local public-only OpenFHE worker.
pub struct LocalCkksEncryptor {
    backend: OpenFheWorkerBackend,
    pool: Arc<WorkerPool>,
    origin: ContextOrigin,
    allow_service_context: bool,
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
        Ok(LocalCkksEncryptor {
            backend,
            pool,
            origin: ContextOrigin::OwnerKeyDir,
            allow_service_context: false,
        })
    }

    /// Write an owner's public material into the new directory `work_dir` (mode `0700`) and
    /// start a public-only worker on it (a writer of a client_ckks_storage collection that
    /// does not hold the owner key directory).
    pub async fn from_client_context(
        worker: &Path,
        worker_sha256: Digest32,
        work_dir: &Path,
        ctx: &ClientCkksContext,
    ) -> Result<Self> {
        let digest = ctx.context_digest();
        write_public_material(work_dir, ctx.profile_name(), &ctx.public_view())?;
        let mut e = Self::start(worker, worker_sha256, work_dir, Some(digest)).await?;
        e.origin = ContextOrigin::ClientPublic;
        Ok(e)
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
        write_public_material(work_dir, profile_name, public)?;
        let mut e = Self::start(worker, worker_sha256, work_dir, Some(expected_digest)).await?;
        e.origin = ContextOrigin::ServiceContext;
        Ok(e)
    }

    /// Where this encryptor's public material came from.
    pub fn origin(&self) -> ContextOrigin {
        self.origin
    }

    /// Accept encrypting client_ckks_storage records under a service context (whose secret
    /// key the service holds). Only for deliberate, documented exceptions: the stored vectors
    /// are then readable by the operator, and this deployment's service refuses such
    /// manifests anyway.
    pub fn allow_service_context_for_storage(&mut self) {
        self.allow_service_context = true;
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
        if manifest.profile == Profile::ClientCkksStorage
            && self.origin == ContextOrigin::ServiceContext
            && !self.allow_service_context
        {
            return Err(err(
                ErrorCode::ContextMismatch,
                "client_ckks_storage needs the owner's own CKKS context; the service holds \
                 the secret key of this one",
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

fn write_public_material(
    work_dir: &Path,
    profile_name: &str,
    public: &CkksPublicView,
) -> Result<()> {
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
    write_private_file(&work_dir.join("public_key.bin"), &public.public_key, false)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The policy checks client-owned contexts against `sec_protocol`'s profile table (it does
    /// not depend on `sec-ckks`): both tables must name the same profiles and slot counts.
    #[test]
    fn protocol_profile_table_matches_sec_ckks() {
        let ours: Vec<(&str, u32)> = sec_ckks::profile::PROFILES
            .iter()
            .map(|p| (p.name, p.slots))
            .collect();
        assert_eq!(ours, sec_protocol::manifest::CKKS_PROFILE_SLOTS);
    }

    #[test]
    fn client_context_digest_and_limits() {
        let c = ClientCkksContext::from_public("ckks-v2-n8192-d2-s50", vec![1; 4], vec![2; 4])
            .expect("context");
        assert_eq!(
            c.context_digest(),
            sec_ckks::profile::context_digest("ckks-v2-n8192-d2-s50", &[1; 4], &[2; 4])
        );
        assert_eq!(c.max_dimension(), 4096);
        let v = c.public_view();
        assert_eq!(
            ClientCkksContext::from_view(c.profile_name(), &v, c.context_digest()).expect("view"),
            c
        );
        let e = ClientCkksContext::from_view(c.profile_name(), &v, Digest32([0; 32]))
            .expect_err("other digest");
        assert_eq!(e.code, ErrorCode::ContextMismatch);
        let e = ClientCkksContext::from_public("ckks-unknown", vec![1], vec![2])
            .expect_err("unknown profile");
        assert_eq!(e.code, ErrorCode::ContextMismatch);
        assert!(ClientCkksContext::from_public("ckks-v2-n8192-d2-s50", vec![], vec![2]).is_err());
    }
}
