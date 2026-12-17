//! Encrypted client checkpoint (design doc §7, §12.4; spec §13.3, §15).
//!
//! ```text
//! header (= AAD) = canonical(CHECKPOINT_AAD; u8 1, u32 version, uuid collection_id,
//!                  uuid incarnation_id, digest32 manifest_digest, str key_id, u64 key_epoch,
//!                  u64 access_revision)
//! file           = u32be(len(header)) || header || nonce(12) || AES-256-GCM(plaintext) || tag
//! key            = HKDF(owner private-index master, purpose = Checkpoint)
//! commitment     = SHA256(canonical(CHECKPOINT; bytes file))
//! ```
//!
//! The plaintext holds both position maps, both stashes **padded to `max_stash_blocks`** (so
//! the file length does not reveal the stash size), the entry node, roots, revisions and the
//! AEAD usage counters of the bucket and checkpoint keys. `max_stash_blocks` is a soft bound:
//! a stash that outgrew it after a search (whose reads the server has already seen) is stored
//! whole, without padding, so the operation can still commit; only then does the file length
//! show the overflow. A stash can never hold more blocks than the tree, which bounds decoding. The nonce comes from the operation's
//! seeded RNG so a replayed operation produces the identical checkpoint.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use sec_crypto::aead::{self, AeadKey, ClientNonceBudget, NONCE_LEN, Nonce, TAG_LEN};
use sec_protocol::canonical::{CanonicalReader, CanonicalWriter};
use sec_protocol::head::{RootEntry, validate_root_set};
use sec_protocol::ids::{IndexName, KeyEpoch, KeyId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::{Digest32, domains};

use crate::codec::EMPTY;
use crate::error::{Result, code, integrity, internal, io_at};
use crate::oram::{OramGeometry, OramState, StashEntry};

const MAGIC: &[u8; 4] = b"QCP2";
const VERSION: u32 = 1;
const KIND_CHECKPOINT: u8 = 1;

/// Complete client state of one private collection.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientState {
    pub manifest_digest: Digest32,
    pub access_revision: u64,
    pub data_generation: u64,
    /// Sorted by index name: `hnsw`, `result`.
    pub roots: Vec<RootEntry>,
    pub node_count: u32,
    pub entry_node: u32,
    pub entry_level: u8,
    pub hnsw: OramState,
    pub result: OramState,
    pub hnsw_nonces: ClientNonceBudget,
    pub result_nonces: ClientNonceBudget,
    pub checkpoint_nonces: ClientNonceBudget,
}

impl fmt::Debug for ClientState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientState")
            .field("access_revision", &self.access_revision)
            .field("data_generation", &self.data_generation)
            .field("node_count", &self.node_count)
            .finish_non_exhaustive()
    }
}

impl ClientState {
    pub fn root(&self, index: &IndexName) -> Option<Digest32> {
        self.roots
            .iter()
            .find(|r| &r.index == index)
            .map(|r| r.root)
    }
}

/// Everything needed to seal/open checkpoints of one collection.
pub struct CheckpointCodec {
    pub manifest: SecurityManifest,
    pub manifest_digest: Digest32,
    pub hnsw_geom: OramGeometry,
    pub result_geom: OramGeometry,
    pub max_stash: u32,
    key: AeadKey,
}

impl fmt::Debug for CheckpointCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckpointCodec").finish_non_exhaustive()
    }
}

/// A sealed checkpoint and its commitment.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedCheckpoint {
    pub bytes: Vec<u8>,
    pub commitment: Digest32,
}

impl fmt::Debug for SealedCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedCheckpoint")
            .field("len", &self.bytes.len())
            .field("commitment", &self.commitment)
            .finish()
    }
}

/// `SHA256(canonical(CHECKPOINT; bytes file))`.
pub fn commitment(file: &[u8]) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::CHECKPOINT);
    w.bytes(file);
    w.digest_sha256()
}

fn budget_from(
    key_id: &KeyId,
    epoch: KeyEpoch,
    used: u64,
    limit: u64,
) -> Result<ClientNonceBudget> {
    let mut b = ClientNonceBudget::with_limit(key_id.clone(), epoch, limit)
        .map_err(|_| integrity("malformed checkpoint"))?;
    b.reserve(used)
        .map_err(|_| integrity("malformed checkpoint"))?;
    Ok(b)
}

impl CheckpointCodec {
    pub fn new(
        manifest: &SecurityManifest,
        hnsw_geom: OramGeometry,
        result_geom: OramGeometry,
        key: AeadKey,
    ) -> Self {
        CheckpointCodec {
            manifest_digest: manifest.manifest_digest(),
            manifest: manifest.clone(),
            hnsw_geom,
            result_geom,
            max_stash: manifest.limits.max_stash_blocks,
            key,
        }
    }

    fn header(&self, access_revision: u64) -> Vec<u8> {
        let m = &self.manifest;
        let mut w = CanonicalWriter::new(domains::CHECKPOINT_AAD);
        w.u8(KIND_CHECKPOINT)
            .u32(VERSION)
            .uuid(m.collection_id.as_uuid())
            .uuid(m.incarnation_id.as_uuid())
            .digest(&self.manifest_digest)
            .str(m.key_id.as_str())
            .u64(m.key_epoch.0)
            .u64(access_revision);
        w.finish()
    }

    fn max_plaintext(&self) -> usize {
        let cap = self
            .manifest
            .private_index
            .as_ref()
            .map_or(0, |p| p.capacity) as usize;
        // An overflowed stash is stored whole (at most every block of the tree).
        let entries = (self.max_stash as usize).max(cap);
        let stash = |g: &OramGeometry| entries * (8 + g.block_size as usize);
        4096 + 8 * cap + stash(&self.hnsw_geom) + stash(&self.result_geom)
    }

    fn encode_oram(&self, w: &mut CanonicalWriter, g: &OramGeometry, s: &OramState) -> Result<()> {
        if s.stash.len() > s.pos.len() {
            return Err(internal("stash holds more blocks than the tree"));
        }
        w.u32(g.height).u32(g.bucket_size).u32(g.block_size);
        w.list(s.pos.iter(), |w, l| {
            w.u32(*l);
        });
        w.u32(s.stash.len() as u32);
        for (id, e) in &s.stash {
            if e.data.len() != g.block_size as usize {
                return Err(internal("stash block has wrong size"));
            }
            w.u32(*id).u32(e.leaf).fixed(&e.data);
        }
        let zero = vec![0u8; g.block_size as usize];
        for _ in s.stash.len()..self.max_stash as usize {
            w.u32(EMPTY).u32(0).fixed(&zero);
        }
        Ok(())
    }

    fn decode_oram(
        &self,
        r: &mut CanonicalReader<'_>,
        g: &OramGeometry,
        node_count: u32,
    ) -> Result<OramState> {
        let bad = || integrity("malformed checkpoint");
        if r.u32()? != g.height || r.u32()? != g.bucket_size || r.u32()? != g.block_size {
            return Err(bad());
        }
        let pos = r.list(node_count, |r| r.u32())?;
        if pos.len() != node_count as usize || pos.iter().any(|l| u64::from(*l) >= g.leaf_count()) {
            return Err(bad());
        }
        let n_stash = r.u32()?;
        if n_stash > node_count {
            return Err(bad());
        }
        let mut stash = BTreeMap::new();
        for i in 0..self.max_stash.max(n_stash) {
            let id = r.u32()?;
            let leaf = r.u32()?;
            let data = r.fixed(g.block_size as usize)?;
            if i < n_stash {
                if pos.get(id as usize) != Some(&leaf)
                    || stash
                        .insert(
                            id,
                            StashEntry {
                                leaf,
                                data: data.to_vec(),
                            },
                        )
                        .is_some()
                {
                    return Err(bad());
                }
            } else if id != EMPTY || leaf != 0 || data.iter().any(|b| *b != 0) {
                return Err(bad());
            }
        }
        Ok(OramState { pos, stash })
    }

    fn encode_plaintext(&self, s: &ClientState) -> Result<Vec<u8>> {
        let mut w = CanonicalWriter::nested();
        w.fixed(MAGIC)
            .u32(VERSION)
            .digest(&s.manifest_digest)
            .u64(s.access_revision)
            .u64(s.data_generation);
        sec_protocol::head::encode_root_set(&mut w, &s.roots);
        w.u32(s.node_count).u32(s.entry_node).u8(s.entry_level);
        self.encode_oram(&mut w, &self.hnsw_geom, &s.hnsw)?;
        self.encode_oram(&mut w, &self.result_geom, &s.result)?;
        for b in [&s.hnsw_nonces, &s.result_nonces, &s.checkpoint_nonces] {
            w.u64(b.used()).u64(b.limit());
        }
        Ok(w.finish())
    }

    fn decode_plaintext(&self, pt: &[u8], access_revision: u64) -> Result<ClientState> {
        let bad = || integrity("malformed checkpoint");
        let mut r = CanonicalReader::nested(pt);
        if r.fixed(4)? != MAGIC || r.u32()? != VERSION {
            return Err(bad());
        }
        let manifest_digest = r.digest()?;
        let rev = r.u64()?;
        let data_generation = r.u64()?;
        let roots = r.list(4, |r| {
            let index = IndexName::new(r.str(32)?)?;
            Ok(RootEntry {
                index,
                root: r.digest()?,
            })
        })?;
        let node_count = r.u32()?;
        let entry_node = r.u32()?;
        let entry_level = r.u8()?;
        let hnsw = self.decode_oram(&mut r, &self.hnsw_geom, node_count)?;
        let result = self.decode_oram(&mut r, &self.result_geom, node_count)?;
        let (kid, ep) = (&self.manifest.key_id, self.manifest.key_epoch);
        let mut budgets = Vec::with_capacity(3);
        for _ in 0..3 {
            let used = r.u64()?;
            let limit = r.u64()?;
            budgets.push(budget_from(kid, ep, used, limit)?);
        }
        r.finish()?;
        if manifest_digest != self.manifest_digest
            || rev != access_revision
            || node_count == 0
            || entry_node >= node_count
            || validate_root_set(&roots).is_err()
            || roots.iter().map(|r| r.index.as_str()).collect::<Vec<_>>()
                != [crate::HNSW_INDEX, crate::RESULT_INDEX]
        {
            return Err(bad());
        }
        let checkpoint_nonces = budgets.pop().ok_or_else(bad)?;
        let result_nonces = budgets.pop().ok_or_else(bad)?;
        let hnsw_nonces = budgets.pop().ok_or_else(bad)?;
        Ok(ClientState {
            manifest_digest,
            access_revision: rev,
            data_generation,
            roots,
            node_count,
            entry_node,
            entry_level,
            hnsw,
            result,
            hnsw_nonces,
            result_nonces,
            checkpoint_nonces,
        })
    }

    /// Seal `state` with `nonce`. The caller has already charged `state.checkpoint_nonces`.
    pub fn seal(&self, state: &ClientState, nonce: &Nonce) -> Result<SealedCheckpoint> {
        let header = self.header(state.access_revision);
        let pt = zeroize::Zeroizing::new(self.encode_plaintext(state)?);
        let ct = aead::seal(&self.key, nonce, &header, &pt)?;
        let mut bytes = Vec::with_capacity(4 + header.len() + NONCE_LEN + ct.len());
        bytes.extend_from_slice(&(header.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&nonce.0);
        bytes.extend_from_slice(&ct);
        Ok(SealedCheckpoint {
            commitment: commitment(&bytes),
            bytes,
        })
    }

    /// Open a checkpoint file; strict on identity, sizes and content.
    pub fn open(&self, bytes: &[u8]) -> Result<ClientState> {
        let bad = || integrity("malformed checkpoint");
        if bytes.len() < 4 || bytes.len() > 4 + 1024 + NONCE_LEN + TAG_LEN + self.max_plaintext() {
            return Err(bad());
        }
        let hlen = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if hlen > 1024 || bytes.len() < 4 + hlen + NONCE_LEN + TAG_LEN {
            return Err(bad());
        }
        let header = &bytes[4..4 + hlen];
        let mut r = CanonicalReader::new(header, domains::CHECKPOINT_AAD).map_err(|_| bad())?;
        let m = &self.manifest;
        let ok = r.u8()? == KIND_CHECKPOINT
            && r.u32()? == VERSION
            && r.uuid()? == *m.collection_id.as_uuid()
            && r.uuid()? == *m.incarnation_id.as_uuid()
            && r.digest()? == self.manifest_digest
            && r.str(128)? == m.key_id.as_str()
            && r.u64()? == m.key_epoch.0;
        if !ok {
            return Err(sec_protocol::SecError::new(
                sec_protocol::ErrorCode::ContextMismatch,
                "checkpoint belongs to another collection or key",
            ));
        }
        let access_revision = r.u64()?;
        r.finish()?;
        let nonce = Nonce::from_slice(&bytes[4 + hlen..4 + hlen + NONCE_LEN])?;
        let pt = aead::open(&self.key, &nonce, header, &bytes[4 + hlen + NONCE_LEN..])?;
        self.decode_plaintext(pt.expose(), access_revision)
    }
}

/// Atomically replace `dir/name`: write a uniquely named temp file, fsync it, rename,
/// fsync the directory. The temp name carries the process id and a random suffix, so two
/// writers can never interleave in one temp file (the state directory lock,
/// [`StateDirLock`], already keeps a second client away).
pub fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut r = [0u8; 8];
    sec_crypto::random_bytes(&mut r)?;
    let suffix: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(
        "{name}.{}.{suffix}{TMP_SUFFIX}",
        std::process::id()
    ));
    let dst = dir.join(name);
    let res = (|| {
        let mut f = fs_err::File::create(&tmp).map_err(io_at("temp file create"))?;
        f.write_all(bytes).map_err(io_at("temp file write"))?;
        f.sync_all().map_err(io_at("temp file sync"))?;
        drop(f);
        fs_err::rename(&tmp, &dst).map_err(io_at("rename"))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res?;
    sync_dir(dir)
}

/// Suffix of [`write_atomic`]'s temp files.
pub const TMP_SUFFIX: &str = ".tmp";

/// Remove `dir/name` (if present) and fsync the directory.
pub fn remove_durable(dir: &Path, name: &str) -> Result<()> {
    match fs_err::remove_file(dir.join(name)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_at("remove")(e)),
    }
    sync_dir(dir)
}

fn sync_dir(dir: &Path) -> Result<()> {
    fs_err::File::open(dir)
        .map_err(io_at("directory open"))?
        .sync_all()
        .map_err(io_at("directory sync"))
}

/// Read `dir/name` if it exists.
pub fn read_optional(dir: &Path, name: &str) -> Result<Option<Vec<u8>>> {
    match fs_err::read(dir.join(name)) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_at("read")(e)),
    }
}

/// File name of the state directory lock.
pub const LOCK_FILE: &str = "state.lock";

/// State directories locked by this process (canonical paths). The OS lock below already
/// conflicts between two opens in one process on Linux (`flock` is per open file
/// description), but not on every platform; this set makes the in-process rule explicit.
static LOCKED_DIRS: std::sync::Mutex<std::collections::BTreeSet<std::path::PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Exclusive ownership of one state directory for the lifetime of a client: an OS advisory
/// lock (`flock`) on `state.lock` against other processes, plus a process-wide registry
/// against a second client object in the same process. Exactly one client may own the
/// checkpoint and the journal at a time (PRIVATE_INDEX §10, RECOVERY §2): a second one could
/// overwrite a journal that holds reads.
#[derive(Debug)]
pub struct StateDirLock {
    _file: std::fs::File,
    dir: std::path::PathBuf,
}

fn in_use() -> sec_protocol::SecError {
    code(
        sec_protocol::ErrorCode::Unavailable,
        "the private index state directory is in use by another client",
    )
}

impl StateDirLock {
    /// Take the lock without waiting (`UNAVAILABLE` when another client holds it), then
    /// delete temp files left by an interrupted [`write_atomic`].
    pub fn acquire(dir: &Path) -> Result<Self> {
        let canonical = fs_err::canonicalize(dir).map_err(io_at("state directory"))?;
        {
            let mut set = LOCKED_DIRS.lock().unwrap_or_else(|p| p.into_inner());
            if !set.insert(canonical.clone()) {
                return Err(in_use());
            }
        }
        let release = |c: &Path| {
            LOCKED_DIRS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(c);
        };
        let file = match std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(canonical.join(LOCK_FILE))
        {
            Ok(f) => f,
            Err(e) => {
                release(&canonical);
                return Err(io_at("lock file open")(e));
            }
        };
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                release(&canonical);
                return Err(in_use());
            }
            Err(std::fs::TryLockError::Error(e)) => {
                release(&canonical);
                return Err(io_at("lock")(e));
            }
        }
        let lock = StateDirLock {
            _file: file,
            dir: canonical,
        };
        lock.remove_stale_temp_files()?;
        Ok(lock)
    }

    fn remove_stale_temp_files(&self) -> Result<()> {
        let entries = fs_err::read_dir(&self.dir).map_err(io_at("state directory list"))?;
        for e in entries {
            let e = e.map_err(io_at("state directory list"))?;
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(TMP_SUFFIX) && e.file_type().is_ok_and(|t| t.is_file()) {
                fs_err::remove_file(e.path()).map_err(io_at("stale temp file remove"))?;
            }
        }
        Ok(())
    }
}

impl Drop for StateDirLock {
    fn drop(&mut self) {
        // The OS lock goes with the file handle.
        LOCKED_DIRS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.dir);
    }
}
