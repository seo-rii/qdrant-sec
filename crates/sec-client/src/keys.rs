//! Owner key material (design doc §10: never leaves the client).
//!
//! [`OwnerKeys`] holds
//!
//! - the owner Ed25519 signing key (`signing_key_id`), listed in client-keyed manifests and
//!   used for manifests, records, CKKS query authorizations and private commits/heads;
//! - the client payload AEAD master (keys derived per collection with
//!   `KdfPurpose::ClientPayload`);
//! - the private-index master (ORAM bucket, checkpoint and journal keys, derived by
//!   `sec-private-index`);
//! - the data key id/epoch that client-keyed manifests name (`manifest.key_id/key_epoch`).
//!
//! Key file: JSON (`format = "qdrant-sec-owner-keys/v1"`, secrets base64url), written
//! atomically with mode `0600` and never overwritten; loading refuses a file that is not a
//! regular file or that group/other can access. In-memory copies are zeroized on drop and
//! `Debug` never prints secrets.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use sec_crypto::SecretKey32;
use sec_crypto::sign::{
    CkksQueryAuthorization, RecordScope, SigningKey, sign_ckks_query, sign_manifest, sign_record,
};
use sec_private_index::OwnerSecrets;
use sec_protocol::ids::{KeyEpoch, KeyId, RequestId};
use sec_protocol::manifest::{SecurityManifest, Signature, SignedManifest, SigningKeyRef};
use sec_protocol::wire::{
    CkksCiphertextWire, PublicFilter, RecordWrite, SearchQuery, SearchRequest, public_filter_digest,
};
use sec_protocol::{ErrorCode, sha256};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, err, internal, invalid, io};

const FORMAT: &str = "qdrant-sec-owner-keys/v1";
/// Largest accepted key file (bounded read).
const MAX_KEY_FILE: u64 = 16 * 1024;

/// Owner secrets. See the module docs.
pub struct OwnerKeys {
    signing_key_id: KeyId,
    signing: SigningKey,
    data_key_id: KeyId,
    data_key_epoch: KeyEpoch,
    payload_master: SecretKey32,
    private_index_master: SecretKey32,
    path: Option<PathBuf>,
}

impl fmt::Debug for OwnerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerKeys")
            .field("signing_key_id", &self.signing_key_id)
            .field("data_key_id", &self.data_key_id)
            .field("data_key_epoch", &self.data_key_epoch)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    format: String,
    signing_key_id: String,
    signing_seed: String,
    data_key_id: String,
    data_key_epoch: u64,
    payload_master: String,
    private_index_master: String,
}

fn b64_secret(text: &str) -> Result<SecretKey32> {
    let bytes = Zeroizing::new(
        sec_protocol::b64::decode(text).map_err(|_| invalid("malformed owner key file"))?,
    );
    SecretKey32::from_slice(&bytes).map_err(|_| invalid("malformed owner key file"))
}

impl OwnerKeys {
    /// Fresh random keys.
    pub fn generate(
        signing_key_id: KeyId,
        data_key_id: KeyId,
        data_key_epoch: KeyEpoch,
    ) -> Result<Self> {
        Ok(OwnerKeys {
            signing_key_id,
            signing: SigningKey::generate()?,
            data_key_id,
            data_key_epoch,
            payload_master: SecretKey32::generate()?,
            private_index_master: SecretKey32::generate()?,
            path: None,
        })
    }

    /// Keys from explicit material (tests, HSM-backed derivations).
    pub fn from_parts(
        signing_key_id: KeyId,
        signing: SigningKey,
        data_key_id: KeyId,
        data_key_epoch: KeyEpoch,
        payload_master: SecretKey32,
        private_index_master: SecretKey32,
    ) -> Self {
        OwnerKeys {
            signing_key_id,
            signing,
            data_key_id,
            data_key_epoch,
            payload_master,
            private_index_master,
            path: None,
        }
    }

    /// Write a new key file (`0600`, atomic, fsynced). Refuses to overwrite an existing file.
    /// The path is remembered: the client AEAD nonce budget is stored next to it.
    pub fn save(&mut self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if fs_err::symlink_metadata(path).is_ok() {
            return Err(err(
                ErrorCode::AlreadyExists,
                "owner key file already exists",
            ));
        }
        let kf = KeyFile {
            format: FORMAT.to_owned(),
            signing_key_id: self.signing_key_id.as_str().to_owned(),
            signing_seed: sec_protocol::b64::encode(self.signing.expose_seed()),
            data_key_id: self.data_key_id.as_str().to_owned(),
            data_key_epoch: self.data_key_epoch.0,
            payload_master: sec_protocol::b64::encode(self.payload_master.expose()),
            private_index_master: sec_protocol::b64::encode(self.private_index_master.expose()),
        };
        let text = Zeroizing::new(
            serde_json::to_vec_pretty(&kf).map_err(|_| internal("cannot encode owner keys"))?,
        );
        write_private_file(path, &text, false)?;
        self.path = Some(path.to_path_buf());
        Ok(())
    }

    /// Load a key file written by [`Self::save`]. Refuses files that group/other can access.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = read_private_file(path, MAX_KEY_FILE)?;
        let kf: KeyFile =
            serde_json::from_slice(&text).map_err(|_| invalid("malformed owner key file"))?;
        if kf.format != FORMAT {
            return Err(invalid("unsupported owner key file format"));
        }
        let seed = Zeroizing::new(
            sec_protocol::b64::decode(&kf.signing_seed)
                .map_err(|_| invalid("malformed owner key file"))?,
        );
        Ok(OwnerKeys {
            signing_key_id: KeyId::new(kf.signing_key_id.as_str())
                .map_err(|_| invalid("malformed owner key file"))?,
            signing: SigningKey::from_seed_slice(&seed)?,
            data_key_id: KeyId::new(kf.data_key_id.as_str())
                .map_err(|_| invalid("malformed owner key file"))?,
            data_key_epoch: KeyEpoch(kf.data_key_epoch),
            payload_master: b64_secret(&kf.payload_master)?,
            private_index_master: b64_secret(&kf.private_index_master)?,
            path: Some(path.to_path_buf()),
        })
    }

    /// Where the keys were loaded from / saved to.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn signing_key_id(&self) -> &KeyId {
        &self.signing_key_id
    }

    /// Public reference of the owner signing key (listed in manifests).
    pub fn signing_key_ref(&self) -> SigningKeyRef {
        self.signing.key_ref(self.signing_key_id.clone())
    }

    pub fn data_key_id(&self) -> &KeyId {
        &self.data_key_id
    }

    pub fn data_key_epoch(&self) -> KeyEpoch {
        self.data_key_epoch
    }

    pub(crate) fn payload_master(&self) -> &SecretKey32 {
        &self.payload_master
    }

    /// Copies of the secrets the private-index engine needs.
    pub fn private_index_secrets(&self) -> OwnerSecrets {
        OwnerSecrets::new(
            SecretKey32::from_bytes(*self.private_index_master.expose()),
            self.signing.clone(),
            self.signing_key_id.clone(),
        )
    }

    /// Owner signature over a manifest (client-keyed profiles).
    pub fn sign_manifest(&self, manifest: SecurityManifest) -> Result<SignedManifest> {
        manifest.validate()?;
        if manifest.owner_key(&self.signing_key_id) != Some(&self.signing_key_ref()) {
            return Err(err(
                ErrorCode::PolicyMismatch,
                "the owner signing key is not listed in the manifest",
            ));
        }
        let signature = sign_manifest(&self.signing, &self.signing_key_id, &manifest);
        Ok(SignedManifest {
            manifest,
            signature,
        })
    }

    /// Sign `record` for `manifest` (`record_signing_message`) and store the signature in it.
    pub fn sign_record(&self, manifest: &SecurityManifest, record: &mut RecordWrite) -> Result<()> {
        if manifest.owner_key(&self.signing_key_id) != Some(&self.signing_key_ref()) {
            return Err(err(
                ErrorCode::PolicyMismatch,
                "the owner signing key is not listed in the manifest",
            ));
        }
        record.signature = None;
        let sig = sign_record(
            &self.signing,
            &self.signing_key_id,
            RecordScope {
                tenant: &manifest.tenant_id,
                collection: &manifest.collection_id,
                incarnation: &manifest.incarnation_id,
            },
            record,
        );
        record.signature = Some(sig);
        Ok(())
    }

    /// Build an owner-authorized search with a client-encrypted CKKS query (trusted_ckks, spec
    /// §12.3). The signature binds tenant, collection, incarnation, request id, context, the
    /// query ciphertext digest, the pinned revision, the limit, the public filter, `with_public`
    /// and the expiry, so the returned request must be sent as is. The service accepts each
    /// request id once until the expiry passes.
    pub fn ckks_search_request(
        &self,
        manifest: &SecurityManifest,
        ciphertext: CkksCiphertextWire,
        search: CkksSearch,
    ) -> Result<SearchRequest> {
        if manifest.context_digest != Some(ciphertext.context_digest) {
            return Err(err(
                ErrorCode::ContextMismatch,
                "query ciphertext context does not match the collection",
            ));
        }
        let filter_digest = public_filter_digest(search.filter.as_ref());
        let signature = self.sign_ckks_authorization(&CkksQueryAuthorization {
            tenant: &manifest.tenant_id,
            collection: &manifest.collection_id,
            incarnation: &manifest.incarnation_id,
            request_id: &search.request_id,
            context_digest: &ciphertext.context_digest,
            ciphertext_digest: &sha256(&ciphertext.ciphertext),
            revision: search.revision,
            limit: search.limit,
            filter_digest: &filter_digest,
            with_public: search.with_public,
            expires_at_unix_ms: search.expires_at_unix_ms,
        });
        Ok(SearchRequest {
            tenant_id: manifest.tenant_id.clone(),
            request_id: search.request_id,
            query: SearchQuery::Ckks {
                ciphertext,
                signature,
                expires_at_unix_ms: search.expires_at_unix_ms,
            },
            filter: search.filter,
            limit: search.limit,
            with_public: search.with_public,
            revision: search.revision,
        })
    }

    /// Owner signature of a private abandon request (`POST .../private/abandon`). The
    /// authorization is single-use and expires at `expires_at_unix_ms`; the service refuses
    /// an expiry beyond its request lifetime (15 minutes plus clock skew by default).
    pub fn sign_private_abandon(
        &self,
        manifest: &SecurityManifest,
        request_id: &RequestId,
        baseline_revision: u64,
        expires_at_unix_ms: u64,
    ) -> Signature {
        sec_crypto::sign::sign_private_abandon(
            &self.signing,
            &self.signing_key_id,
            &manifest.tenant_id,
            &manifest.collection_id,
            &manifest.incarnation_id,
            request_id,
            baseline_revision,
            expires_at_unix_ms,
        )
    }

    /// Raw CKKS query authorization signature.
    pub fn sign_ckks_authorization(&self, auth: &CkksQueryAuthorization<'_>) -> Signature {
        sign_ckks_query(&self.signing, &self.signing_key_id, auth)
    }

    /// Owner signature over a migration certificate (spec §21.2 step 7). `message` must be a
    /// canonical message of the `MIGRATION_CERTIFICATE` domain (built by `sec-migrate`); any
    /// other message is refused so this cannot sign manifests, records or commits.
    pub fn sign_migration_certificate(&self, message: &[u8]) -> Result<Signature> {
        let prefix = sec_protocol::canonical::CanonicalWriter::new(
            sec_protocol::domains::MIGRATION_CERTIFICATE,
        )
        .finish();
        if message.len() <= prefix.len() || !message.starts_with(&prefix) {
            return Err(invalid("not a migration certificate message"));
        }
        Ok(self.signing.sign_message(&self.signing_key_id, message))
    }
}

/// Read a private file (key file, budget file): opened once without following a symlink
/// (`O_NOFOLLOW`, `O_NONBLOCK`), then the open descriptor must be a regular file without
/// group/other permissions, owned by the effective user (or root), at most `max` bytes. The
/// content comes from that descriptor, so the checked file is the file read. The parent
/// directory is checked too ([`check_parent_dir`]): nobody else can swap the file.
pub fn read_private_file(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    check_parent_dir(path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return err(
                ErrorCode::PermissionDenied,
                "key file must be a regular file (not a symbolic link)",
            );
        }
        io(e)
    })?;
    let md = f.metadata().map_err(io)?;
    if !md.file_type().is_file() {
        return Err(err(
            ErrorCode::PermissionDenied,
            "key file must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.permissions().mode() & 0o077 != 0 {
            return Err(err(
                ErrorCode::PermissionDenied,
                "key file must not be accessible by group or others (use mode 0600)",
            ));
        }
        let euid = rustix::process::geteuid().as_raw();
        if md.uid() != euid && md.uid() != 0 {
            return Err(err(
                ErrorCode::PermissionDenied,
                "key file must be owned by the current user",
            ));
        }
    }
    if md.len() > max {
        return Err(err(ErrorCode::LimitExceeded, "local file too large"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(md.len() as usize + 1));
    f.take(max + 1).read_to_end(&mut out).map_err(io)?;
    if out.len() as u64 > max {
        return Err(err(ErrorCode::LimitExceeded, "local file too large"));
    }
    Ok(out)
}

pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = fs_err::File::open(path).map_err(io)?;
    let mut out = Vec::new();
    f.take(max + 1).read_to_end(&mut out).map_err(io)?;
    if out.len() as u64 > max {
        return Err(err(ErrorCode::LimitExceeded, "local file too large"));
    }
    Ok(out)
}

/// Atomic `0600` write: temp file in the same directory, fsync, rename, fsync directory.
/// With `replace = false` an existing target is an error.
pub(crate) fn write_private_file(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| invalid("invalid key file path"))?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(".{name}.tmp-{}", uuid::Uuid::new_v4().simple()));
    {
        let mut opts = fs_err::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use fs_err::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    let res = if replace {
        fs_err::rename(&tmp, path).map_err(io)
    } else {
        // `hard_link` fails if the target exists: no silent overwrite of a key file.
        match fs_err::hard_link(&tmp, path) {
            Ok(()) => fs_err::remove_file(&tmp).map_err(io),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(err(
                ErrorCode::AlreadyExists,
                "owner key file already exists",
            )),
            Err(e) => Err(io(e)),
        }
    };
    if res.is_err() {
        let _ = fs_err::remove_file(&tmp);
        return res;
    }
    if let Ok(d) = fs_err::File::open(&dir) {
        d.sync_all().map_err(io)?;
    }
    Ok(())
}

/// Everything an owner-authorized CKKS search binds besides the ciphertext
/// ([`OwnerKeys::ckks_search_request`]).
#[derive(Debug, Clone)]
pub struct CkksSearch {
    pub request_id: RequestId,
    pub filter: Option<PublicFilter>,
    pub limit: u32,
    pub with_public: bool,
    pub revision: Option<u64>,
    /// Unix ms after which the service refuses the authorization (at most the service's
    /// request TTL ahead).
    pub expires_at_unix_ms: u64,
}

impl CkksSearch {
    /// Default validity of an authorization built by [`CkksSearch::new`].
    pub const DEFAULT_VALIDITY_MS: u64 = 60_000;

    /// No filter, no public fields, latest revision, valid for one minute.
    pub fn new(request_id: RequestId, limit: u32) -> Self {
        CkksSearch {
            request_id,
            filter: None,
            limit,
            with_public: false,
            revision: None,
            expires_at_unix_ms: crate::meta::now_unix_ms()
                .saturating_add(Self::DEFAULT_VALIDITY_MS),
        }
    }
}

/// The parent directory of a secret file: owned by the current user (or root) and not
/// writable by group/other unless sticky (as `/tmp`).
pub fn check_parent_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => std::path::PathBuf::from("."),
        };
        let md = std::fs::metadata(&parent).map_err(io)?;
        if !md.is_dir() {
            return Err(err(
                ErrorCode::PermissionDenied,
                "the parent of a key file must be a directory",
            ));
        }
        let euid = rustix::process::geteuid().as_raw();
        if md.uid() != euid && md.uid() != 0 {
            return Err(err(
                ErrorCode::PermissionDenied,
                "the directory of a key file must be owned by the current user",
            ));
        }
        let mode = md.permissions().mode();
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Err(err(
                ErrorCode::PermissionDenied,
                "the directory of a key file must not be writable by group or others",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kid(s: &str) -> KeyId {
        KeyId::new(s).unwrap()
    }

    #[test]
    fn save_load_round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner.keys");
        let mut k = OwnerKeys::generate(kid("owner-1"), kid("data-1"), KeyEpoch(3)).unwrap();
        k.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let l = OwnerKeys::load(&path).unwrap();
        assert_eq!(l.signing_key_ref(), k.signing_key_ref());
        assert_eq!(l.data_key_id(), k.data_key_id());
        assert_eq!(l.data_key_epoch(), KeyEpoch(3));
        assert_eq!(l.payload_master().expose(), k.payload_master().expose());
        // Never overwritten.
        let mut other = OwnerKeys::generate(kid("owner-2"), kid("data-1"), KeyEpoch(1)).unwrap();
        assert_eq!(
            other.save(&path).unwrap_err().code,
            ErrorCode::AlreadyExists
        );
        assert_eq!(
            OwnerKeys::load(&path).unwrap().signing_key_ref(),
            k.signing_key_ref()
        );
    }

    /// A key file in a directory others can write could be swapped after the check: the
    /// directory must belong to the user and be closed to group/other writes (or sticky).
    #[cfg(unix)]
    #[test]
    fn load_refuses_a_key_file_in_a_writable_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("keys");
        std::fs::create_dir(&sub).unwrap();
        let path = sub.join("owner.keys");
        let mut k = OwnerKeys::generate(kid("owner-1"), kid("data-1"), KeyEpoch(1)).unwrap();
        k.save(&path).unwrap();
        OwnerKeys::load(&path).expect("private directory");
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = OwnerKeys::load(&path).unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        assert!(e.message.contains("directory"), "{}", e.message);
        // Sticky like /tmp: others cannot rename or replace the user's file.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o1777)).unwrap();
        OwnerKeys::load(&path).expect("sticky directory");
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_group_or_world_readable_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner.keys");
        let mut k = OwnerKeys::generate(kid("owner-1"), kid("data-1"), KeyEpoch(1)).unwrap();
        k.save(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            OwnerKeys::load(&path).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        let link = dir.path().join("link.keys");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(
            OwnerKeys::load(&link).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        // A symlink to a correctly protected file is refused too (no check-then-reopen).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(OwnerKeys::load(&path).is_ok());
        assert_eq!(
            OwnerKeys::load(&link).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        // Bounded read.
        let big = dir.path().join("big.keys");
        std::fs::write(&big, vec![b' '; MAX_KEY_FILE as usize + 1]).unwrap();
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            OwnerKeys::load(&big).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
        // Owned by another user (checkable only as root).
        if rustix::process::geteuid().is_root() {
            std::os::unix::fs::chown(&path, Some(65534), Some(65534)).unwrap();
            assert_eq!(
                OwnerKeys::load(&path).unwrap_err().code,
                ErrorCode::PermissionDenied
            );
        }
    }

    #[test]
    fn debug_is_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner.keys");
        let mut k = OwnerKeys::generate(kid("owner-1"), kid("data-1"), KeyEpoch(1)).unwrap();
        k.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let dbg = format!("{k:?}");
        for field in ["signing_seed", "payload_master", "private_index_master"] {
            let secret = v[field].as_str().unwrap();
            assert!(!dbg.contains(secret), "{field} leaked into Debug");
        }
        assert!(dbg.contains("owner-1"));
    }
}
