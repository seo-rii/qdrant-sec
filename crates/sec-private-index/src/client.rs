//! `PrivateIndexClient`: genesis bulk load, fixed-budget search and crash recovery
//! (design doc §12.2–§12.4; spec §13–§15).
//!
//! Operation life cycle (one operation at a time, one active session per collection):
//!
//! 1. `op_seed` (OS RNG) and the intent are journaled (fsync) **before** any session request.
//! 2. The session grant is verified (service signature, identity, baseline = trusted
//!    checkpoint) and journaled.
//! 3. Each window's leaves are journaled before the window is sent. Every response is checked
//!    (exact bucket id set/order, frontier, Merkle root against the checkpoint's trusted root,
//!    collection/incarnation/session/seq/index/baseline/window-digest echoes) **before** any
//!    bucket is decrypted.
//! 4. Eviction, writeback ciphertext, new roots (computed locally, never taken from the
//!    server) and the new checkpoint are derived deterministically from `op_seed`; the exact
//!    commit request and the new checkpoint are journaled (fsync) before sending.
//! 5. The receipt is verified (fields + service authority signature), the checkpoint is
//!    promoted atomically, the operation is acknowledged, and only then results are returned.
//!
//! [`PrivateIndexClient::recover`] finishes an interrupted operation from the journal:
//! receipt → promote + ack; prepared → resend the identical request (or query the operation,
//! or complete it under a recovery session); reads without prepared → recovery session that
//! deterministically replays the same windows; intent only → abort. No new operation starts
//! while a journal exists.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use sec_crypto::aead::ClientNonceBudget;
use sec_crypto::merkle::{
    children, frontier as frontier_of, full_tree, node_hash, recompute_root_with_updates,
    union_of_paths,
};
use sec_crypto::sign::{
    sign_head, sign_private_abandon, sign_private_commit, sign_private_open,
    signed_session_grant_digest, verify_receipt, verify_session_grant, verify_signed_manifest,
};
use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::head::{RootEntry, SignedStateHead, StateHead};
use sec_protocol::ids::{IndexName, LogicalId, RequestId, TenantId};
use sec_protocol::manifest::{
    AuthorityRef, PrivateIndexParams, SecurityManifest, SignedManifest, SigningKeyRef,
};
use sec_protocol::profile::Operation;
use sec_protocol::request::{OperationStatus, SignedReceipt};
use sec_protocol::wire::{
    AbandonSessionRequest, AbandonSessionResponse, AbortSessionRequest, AckRequest, BucketWire,
    IndexedBucket, OpenSessionRequest, PrivateCommitBinding, PrivateCommitRequest,
    ReadWindowRequest, SessionKind, SignedSessionGrant, StageBucketsRequest,
    read_transcript_digest, window_digest, writeback_digest,
};
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};

use crate::bucket::BucketCipher;
use crate::checkpoint::{
    CheckpointCodec, ClientState, StateDirLock, read_optional, remove_durable, write_atomic,
};
use crate::codec::{NodeBlock, NodeLayout, ResultRecord, Slot, decode_bucket, encode_bucket};
use crate::error::{Result, code, integrity, internal, invalid, unreplayable};
use crate::geometry::path;
use crate::hnsw::{HnswGraph, prepare_vector};
use crate::journal::{
    Journal, JournalCodec, JournalHit, JournalOp, JournalWindow, PendingAbandon, Prepared,
    decode_query, encode_query,
};
use crate::keys::{DerivedKeys, OwnerSecrets};
use crate::oram::{OramGeometry, OramSession, OramState};
use crate::rng::{self, OpSeed, purpose};
use crate::search::{SearchConfig, SearchPlanner};
use crate::transport::PrivateTransport;

/// File name of the promoted checkpoint inside `state_dir`.
pub const CHECKPOINT_FILE: &str = "checkpoint.qcp";
/// File name of the operation journal inside `state_dir`.
pub const JOURNAL_FILE: &str = "journal.qj";

/// Static configuration of a client for one private collection.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub tenant_id: TenantId,
    /// The owner-signed manifest of the collection.
    pub manifest: SignedManifest,
    /// Service authority key that signs session grants and receipts.
    pub service_key: SigningKeyRef,
    /// Directory holding the checkpoint and the journal (owner-controlled storage).
    pub state_dir: PathBuf,
    pub session_ttl_ms: u64,
    /// Writebacks with more buckets than this are staged in chunks before the commit.
    pub stage_chunk_buckets: usize,
    /// Most bucket ciphertext bytes in one stage request or inline commit. Requests carry the
    /// ciphertexts base64-encoded (x4/3) plus JSON framing, so keep this at most about 60% of
    /// the service's `limits.max_request_bytes`.
    pub stage_chunk_bytes: usize,
}

/// Lifetime of an owner open authorization (well inside the service's default request
/// lifetime of 15 minutes; a service refuses a configured request lifetime below it).
pub const OPEN_AUTHORIZATION_TTL_MS: u64 = sec_protocol::wire::OWNER_AUTHORIZATION_TTL_MS;

/// An open authorization closer than this to its expiry is re-signed rather than resent.
const OPEN_AUTHORIZATION_MARGIN_MS: u64 = 60_000;

/// One logical point of the bulk load.
#[derive(Clone)]
pub struct BulkRecord {
    pub logical_id: LogicalId,
    pub vector: Vec<f32>,
    /// Opaque client payload envelope (e.g. `SealedEnvelope::to_bytes`), stored only inside
    /// the result ORAM.
    pub payload: Option<Vec<u8>>,
}

impl fmt::Debug for BulkRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkRecord").finish_non_exhaustive()
    }
}

/// One search hit.
#[derive(Clone, PartialEq)]
pub struct PrivateHit {
    pub logical_id: LogicalId,
    pub score: f32,
    pub payload: Option<Vec<u8>>,
}

impl fmt::Debug for PrivateHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateHit").finish_non_exhaustive()
    }
}

/// What [`PrivateIndexClient::recover`] did.
#[derive(Debug, Clone, PartialEq)]
pub enum RecoveryOutcome {
    /// No pending operation.
    Clean,
    /// An operation without any read was abandoned.
    Aborted { request_id: RequestId },
    /// The pending operation was completed (committed, promoted, acknowledged). `hits` are
    /// the results of a completed search (empty for a bulk load).
    Completed {
        request_id: RequestId,
        hits: Vec<PrivateHit>,
    },
    /// The positions revealed by an abandoned operation were re-randomized (a refresh
    /// committed, RECOVERY §7.2).
    Refreshed { request_id: RequestId },
}

/// Errors after which retrying [`PrivateIndexClient::recover`] may succeed (the service is
/// unreachable, the outcome is not known yet, the original lease still runs, or local storage
/// or the service failed: `INTERNAL`). Anything else fails the same way on every deterministic
/// retry; in particular a replay that disagrees with the journal or a journal that does not
/// belong to the checkpoint is `RECOVERY_REQUIRED`, so [`PrivateIndexClient::abandon_unresolved`]
/// abandons the operation.
pub fn recovery_transient(e: &SecError) -> bool {
    matches!(
        e.code,
        ErrorCode::Unavailable
            | ErrorCode::OutcomePending
            | ErrorCode::LeaseFenced
            | ErrorCode::Internal
    )
}

/// Counters for tests and diagnostics (no ids, leaves or contents).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientStats {
    pub windows_read: u64,
    /// Bucket ciphertexts received in read windows (buckets already served earlier in the
    /// same session are not sent again).
    pub buckets_received: u64,
    pub buckets_opened: u64,
    pub commits_sent: u64,
    pub searches_completed: u64,
    /// Owner abandons answered by the service.
    pub abandons_sent: u64,
    /// Refreshes of revealed positions committed (RECOVERY §7.2).
    pub refreshes_completed: u64,
}

/// Plaintext trace of the last search (client-side only; for behaviour-equality tests).
#[derive(Clone, PartialEq)]
pub struct SearchTrace {
    pub rounds: Vec<Vec<u32>>,
    pub evaluated: BTreeSet<u32>,
    pub top: Vec<(u32, f64)>,
}

impl fmt::Debug for SearchTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchTrace")
            .field("rounds", &self.rounds.len())
            .finish_non_exhaustive()
    }
}

/// Session parameters an operation runs under.
#[derive(Debug, Clone)]
struct SessionCtx {
    session_id: sec_protocol::ids::SessionId,
    fence: sec_protocol::ids::FenceToken,
    lease_generation: u64,
    baseline_revision: u64,
    kind: SessionKind,
    /// Session that started the operation; window digests bind it.
    origin: sec_protocol::ids::SessionId,
    recovery_grant_digest: Option<Digest32>,
}

impl SessionCtx {
    fn from_grant(g: &SignedSessionGrant, origin: sec_protocol::ids::SessionId) -> Self {
        let recovery_grant_digest = matches!(g.grant.kind, SessionKind::Recovery { .. })
            .then(|| signed_session_grant_digest(g));
        SessionCtx {
            session_id: g.grant.session_id,
            fence: g.grant.fence,
            lease_generation: g.grant.lease_generation,
            baseline_revision: g.grant.baseline_revision,
            kind: g.grant.kind.clone(),
            origin,
            recovery_grant_digest,
        }
    }
}

/// The client-side private ANN driver.
pub struct PrivateIndexClient<T> {
    cfg: ClientConfig,
    manifest: SecurityManifest,
    manifest_digest: Digest32,
    pi: PrivateIndexParams,
    secrets: OwnerSecrets,
    transport: T,
    hnsw_idx: IndexName,
    result_idx: IndexName,
    hnsw_cipher: BucketCipher,
    result_cipher: BucketCipher,
    layout: NodeLayout,
    hnsw_geom: OramGeometry,
    result_geom: OramGeometry,
    ckpt: CheckpointCodec,
    jcodec: JournalCodec,
    state: Option<ClientState>,
    commitment: Option<Digest32>,
    journal: Option<Journal>,
    stats: ClientStats,
    last_trace: Option<SearchTrace>,
    next_op_seed: Option<[u8; 32]>,
    _lock: StateDirLock,
}

impl<T> fmt::Debug for PrivateIndexClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateIndexClient")
            .field("collection_id", &self.manifest.collection_id)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

fn session_gone(e: &SecError) -> bool {
    matches!(
        e.code,
        ErrorCode::LeaseFenced | ErrorCode::NotFound | ErrorCode::RecoveryRequired
    )
}

fn new_request_id() -> Result<RequestId> {
    let mut b = [0u8; 16];
    sec_crypto::random_bytes(&mut b)?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    RequestId::new(format!("pi-{hex}")).map_err(|_| internal("request id generation failed"))
}

impl<T: PrivateTransport> PrivateIndexClient<T> {
    /// Open the client: verifies the manifest, derives keys, loads the checkpoint and the
    /// journal from `state_dir` (creating the directory if needed).
    pub fn open(cfg: ClientConfig, secrets: OwnerSecrets, transport: T) -> Result<Self> {
        let signed = &cfg.manifest;
        verify_signed_manifest(signed)?;
        let manifest = signed.manifest.clone();
        manifest.validate()?;
        if !manifest.profile.is_private() || manifest.authority != AuthorityRef::Owner {
            return Err(code(ErrorCode::PolicyMismatch, "not a private collection"));
        }
        if manifest.tenant_id != cfg.tenant_id {
            return Err(code(ErrorCode::PolicyMismatch, "tenant mismatch"));
        }
        let pi = manifest.private_index.clone().ok_or(code(
            ErrorCode::PolicyMismatch,
            "missing private index parameters",
        ))?;
        if manifest.owner_key(secrets.signing_key_id()) != Some(&secrets.signing_key_ref()) {
            return Err(code(
                ErrorCode::PermissionDenied,
                "owner signing key is not listed in the manifest",
            ));
        }
        if cfg.stage_chunk_buckets == 0 || cfg.stage_chunk_bytes == 0 || cfg.session_ttl_ms == 0 {
            return Err(invalid("invalid client configuration"));
        }
        let hnsw_idx = crate::hnsw_index();
        let result_idx = crate::result_index();
        let keys = DerivedKeys::derive(&secrets, &manifest, &hnsw_idx, &result_idx)?;
        let layout = NodeLayout::new(manifest.dimension, &pi.hnsw, &pi.hnsw_oram)?;
        if pi.result_oram.block_size_bytes < 16 {
            return Err(invalid("result block too small"));
        }
        let hnsw_geom = OramGeometry::from_params(&pi.hnsw_oram)?;
        let result_geom = OramGeometry::from_params(&pi.result_oram)?;
        let hnsw_cipher =
            BucketCipher::new(keys.hnsw_bucket, &manifest, hnsw_idx.clone(), &pi.hnsw_oram)?;
        let result_cipher = BucketCipher::new(
            keys.result_bucket,
            &manifest,
            result_idx.clone(),
            &pi.result_oram,
        )?;
        let ckpt = CheckpointCodec::new(&manifest, hnsw_geom, result_geom, keys.checkpoint);
        let jcodec = JournalCodec::new(&manifest, keys.journal);
        fs_err::create_dir_all(&cfg.state_dir)
            .map_err(crate::error::io_at("state directory create"))?;
        // Exclusive owner of the checkpoint and the journal from here on (held until drop).
        let lock = StateDirLock::acquire(&cfg.state_dir)?;
        let (state, commitment) = match read_optional(&cfg.state_dir, CHECKPOINT_FILE)? {
            Some(bytes) => {
                let s = ckpt.open(&bytes)?;
                (Some(s), Some(crate::checkpoint::commitment(&bytes)))
            }
            None => (None, None),
        };
        let journal = match read_optional(&cfg.state_dir, JOURNAL_FILE)? {
            Some(bytes) => Some(jcodec.open(&bytes)?),
            None => None,
        };
        Ok(PrivateIndexClient {
            manifest_digest: manifest.manifest_digest(),
            cfg,
            manifest,
            pi,
            secrets,
            transport,
            hnsw_idx,
            result_idx,
            hnsw_cipher,
            result_cipher,
            layout,
            hnsw_geom,
            result_geom,
            ckpt,
            jcodec,
            state,
            commitment,
            journal,
            stats: ClientStats::default(),
            last_trace: None,
            next_op_seed: None,
            _lock: lock,
        })
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Promoted client state (after bulk load).
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }

    /// Commitment of the promoted checkpoint.
    pub fn checkpoint_commitment(&self) -> Option<Digest32> {
        self.commitment
    }

    /// True while an interrupted operation must be finished with [`Self::recover`].
    /// True when a stash of the promoted state exceeds `max_stash_blocks` (a soft bound after a
    /// search; the checkpoint then stores the stash unpadded). Later searches drain it; an
    /// index that stays over the bound should get a larger bound or bucket size on rebuild.
    pub fn stash_over_bound(&self) -> bool {
        let max = self.manifest.limits.max_stash_blocks as usize;
        self.state
            .as_ref()
            .is_some_and(|s| s.hnsw.stash.len() > max || s.result.stash.len() > max)
    }

    pub fn needs_recovery(&self) -> bool {
        self.journal.is_some()
    }

    /// Worst-case AES-GCM seals of one search writeback per tree: every bucket on the read
    /// paths, `min(2^(h+1) - 1, windows * paths * (h + 1))`.
    fn worst_case_seals(&self) -> (u64, u64) {
        let b = &self.pi.budget;
        let per = |geom: &OramGeometry, windows: u32, paths: u32| {
            (u64::from(windows) * u64::from(paths) * u64::from(geom.height + 1))
                .min(geom.bucket_count())
        };
        (
            per(&self.hnsw_geom, b.hnsw_rounds(), b.paths_per_round),
            per(&self.result_geom, b.result_rounds, b.result_paths_per_round),
        )
    }

    /// Refuse an operation whose worst-case writeback does not fit the remaining per-key
    /// usage budgets of the promoted checkpoint (`BUDGET_EXCEEDED`, before any session).
    fn check_seal_budget(&self) -> Result<()> {
        if self.searches_remaining() == Some(0) {
            return Err(code(
                ErrorCode::BudgetExceeded,
                "private index key usage budget exhausted; rebuild the index",
            ));
        }
        Ok(())
    }

    /// How many more searches (worst case) the promoted checkpoint's per-key AES-GCM usage
    /// budgets allow (`None` before the bulk load). Private indexes have no key rotation: at 0
    /// every search is refused before it reads, and the index must be rebuilt under a new
    /// collection (PRIVATE_INDEX §9).
    pub fn searches_remaining(&self) -> Option<u64> {
        let s = self.state.as_ref()?;
        let (h, r) = self.worst_case_seals();
        let per = |remaining: u64, need: u64| remaining.checked_div(need).unwrap_or(u64::MAX);
        Some(
            per(s.hnsw_nonces.remaining(), h)
                .min(per(s.result_nonces.remaining(), r))
                .min(s.checkpoint_nonces.remaining()),
        )
    }

    /// Spend key usage budget of the in-memory promoted state (tests: exhaustion without
    /// billions of searches). The checkpoint on disk is not changed.
    #[cfg(feature = "testing")]
    pub fn consume_nonce_budget_for_tests(&mut self, leave_hnsw: u64) -> Result<()> {
        let s = self.state.as_mut().ok_or(internal("no state"))?;
        let n = s.hnsw_nonces.remaining().saturating_sub(leave_hnsw);
        s.hnsw_nonces.reserve(n)?;
        Ok(())
    }

    pub fn stats(&self) -> ClientStats {
        self.stats
    }

    pub fn last_search_trace(&self) -> Option<&SearchTrace> {
        self.last_trace.as_ref()
    }

    /// Fix the next operation's seed (tests: reproduce an operation exactly).
    #[cfg(feature = "testing")]
    pub fn set_next_op_seed(&mut self, seed: [u8; 32]) {
        self.next_op_seed = Some(seed);
    }

    /// Change the pending journal and persist it (tests: a journal written by another client
    /// version).
    #[cfg(feature = "testing")]
    pub fn rewrite_journal_for_tests(&mut self, f: impl FnOnce(&mut Journal)) -> Result<()> {
        let mut j = self.journal.take().ok_or(internal("no journal"))?;
        f(&mut j);
        let res = self.write_journal(&j);
        self.journal = Some(j);
        res
    }

    fn take_op_seed(&mut self) -> Result<OpSeed> {
        match self.next_op_seed.take() {
            Some(s) => Ok(OpSeed::from_bytes(s)),
            None => OpSeed::random(),
        }
    }

    fn write_journal(&self, j: &Journal) -> Result<()> {
        let bytes = self.jcodec.seal(j)?;
        write_atomic(&self.cfg.state_dir, JOURNAL_FILE, &bytes)
    }

    fn ensure_no_pending(&self) -> Result<()> {
        if self.journal.is_some() {
            return Err(code(
                ErrorCode::RecoveryRequired,
                "an interrupted operation must be recovered first",
            ));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Bulk load (genesis)
    // -----------------------------------------------------------------------------------------

    /// Build the HNSW graph and both ORAM trees and commit them as the genesis state.
    /// `build_seed` fixes the HNSW level draws (default: derived from the operation seed).
    pub async fn bulk_load(
        &mut self,
        records: Vec<BulkRecord>,
        build_seed: Option<[u8; 32]>,
    ) -> Result<SignedReceipt> {
        self.ensure_no_pending()?;
        if self.state.is_some() {
            return Err(code(ErrorCode::AlreadyExists, "collection already loaded"));
        }
        if records.is_empty() || records.len() > self.pi.capacity as usize {
            return Err(invalid("record count outside the manifest capacity"));
        }
        let ids: BTreeSet<&str> = records.iter().map(|r| r.logical_id.as_str()).collect();
        if ids.len() != records.len() {
            return Err(invalid("duplicate logical id"));
        }
        let mut vectors = Vec::with_capacity(records.len());
        for r in &records {
            vectors.push(prepare_vector(
                self.manifest.distance,
                self.manifest.dimension,
                &r.vector,
            )?);
        }
        let seed = self.take_op_seed()?;
        let request_id = new_request_id()?;
        let mut j = Journal::new(
            request_id,
            JournalOp::Genesis,
            *seed.expose(),
            0,
            Vec::new(),
            None,
        );
        j.open_expires_at_unix_ms = Some(
            self.transport
                .now_unix_ms()
                .saturating_add(OPEN_AUTHORIZATION_TTL_MS),
        );
        self.write_journal(&j)?;
        let res = self
            .drive_genesis(&mut j, &seed, records, vectors, build_seed)
            .await;
        self.settle(j, res).map(|(receipt, _)| receipt)
    }

    /// Keep the journal (in memory and on disk) when the operation did not finish.
    fn settle<R>(&mut self, j: Journal, res: Result<R>) -> Result<R> {
        match res {
            Ok(v) => {
                self.journal = None;
                Ok(v)
            }
            Err(e) => {
                self.journal = Some(j);
                Err(e)
            }
        }
    }

    async fn drive_genesis(
        &mut self,
        j: &mut Journal,
        seed: &OpSeed,
        records: Vec<BulkRecord>,
        vectors: Vec<Vec<f32>>,
        build_seed: Option<[u8; 32]>,
    ) -> Result<(SignedReceipt, Vec<PrivateHit>)> {
        let sess = self.open_session(j, SessionKind::Genesis).await?;
        let build_seed = match build_seed {
            Some(s) => s,
            None => seed.derive_bytes(&self.manifest, purpose::HNSW_BUILD)?,
        };
        let graph = HnswGraph::build(&self.pi.hnsw, vectors, build_seed)?;
        let n = graph.len() as u32;
        let mut node_blocks = Vec::with_capacity(graph.len());
        for i in 0..n {
            node_blocks.push(graph.node_block(i).encode(&self.layout)?);
        }
        let (entry_node, entry_level) = (graph.entry, graph.entry_level());
        // Peak memory: the encoded blocks hold everything the graph held.
        drop(graph);
        let mut result_blocks = Vec::with_capacity(records.len());
        for (i, r) in records.into_iter().enumerate() {
            result_blocks.push(
                ResultRecord {
                    node_id: i as u32,
                    logical_id: r.logical_id,
                    payload: r.payload,
                }
                .encode(self.pi.result_oram.block_size_bytes)?,
            );
        }
        let max_stash = self.manifest.limits.max_stash_blocks as usize;
        let (hstate, htree) = OramState::genesis(
            &self.hnsw_geom,
            node_blocks,
            &mut seed.rng(&self.manifest, purpose::GENESIS_HNSW_LEAVES)?,
            max_stash,
        )?;
        let (rstate, rtree) = OramState::genesis(
            &self.result_geom,
            result_blocks,
            &mut seed.rng(&self.manifest, purpose::GENESIS_RESULT_LEAVES)?,
            max_stash,
        )?;
        let kid = &self.manifest.key_id;
        let ep = self.manifest.key_epoch;
        let mut state = ClientState {
            manifest_digest: self.manifest_digest,
            access_revision: 1,
            data_generation: 1,
            roots: Vec::new(),
            node_count: n,
            entry_node,
            entry_level,
            hnsw: hstate,
            result: rstate,
            hnsw_nonces: ClientNonceBudget::new(kid.clone(), ep),
            result_nonces: ClientNonceBudget::new(kid.clone(), ep),
            checkpoint_nonces: ClientNonceBudget::new(kid.clone(), ep),
        };
        let (hw, hroot) = self.seal_buckets(
            true,
            &htree,
            &BTreeMap::new(),
            1,
            seed,
            &mut state.hnsw_nonces,
        )?;
        let (rw, rroot) = self.seal_buckets(
            false,
            &rtree,
            &BTreeMap::new(),
            1,
            seed,
            &mut state.result_nonces,
        )?;
        // The plaintext trees are not needed once sealed (they were a third full copy of the
        // collection next to the sealed buckets and the staged chunks).
        drop((htree, rtree));
        state.roots = vec![
            RootEntry {
                index: self.hnsw_idx.clone(),
                root: hroot,
            },
            RootEntry {
                index: self.result_idx.clone(),
                root: rroot,
            },
        ];
        let buckets = self.indexed(hw, rw);
        let prepared = self.prepare_commit(j, &sess, seed, state, buckets, &[], 1, Vec::new())?;
        j.set_prepared(prepared);
        self.write_journal(j)?;
        let receipt = self.send_prepared(j).await?;
        self.finish_after_receipt(j, receipt).await
    }

    // -----------------------------------------------------------------------------------------
    // Search
    // -----------------------------------------------------------------------------------------

    /// Fixed-budget private search. Results are returned only after the receipt was verified,
    /// the checkpoint promoted and the operation acknowledged.
    pub async fn search(&mut self, query: &[f32], k: usize) -> Result<Vec<PrivateHit>> {
        self.ensure_no_pending()?;
        let (baseline_revision, baseline_roots) = match &self.state {
            Some(s) => (s.access_revision, s.roots.clone()),
            None => return Err(code(ErrorCode::NotFound, "collection not loaded")),
        };
        if k == 0
            || k > self.pi.budget.fixed_result_k as usize
            || k > self.manifest.limits.max_top_k as usize
        {
            return Err(invalid("k outside the fixed result budget"));
        }
        prepare_vector(self.manifest.distance, self.manifest.dimension, query)?;
        // Before anything reaches the server: the writeback of this search must fit the key
        // usage budgets, or the search would fail after its reads (and so would every
        // deterministic replay), leaving the collection `recovery_required` for good.
        self.check_seal_budget()?;
        let seed = self.take_op_seed()?;
        let request_id = new_request_id()?;
        let mut j = Journal::new(
            request_id,
            JournalOp::Search {
                query: encode_query(query),
                k: k as u32,
            },
            *seed.expose(),
            baseline_revision,
            baseline_roots,
            self.commitment,
        );
        j.open_expires_at_unix_ms = Some(
            self.transport
                .now_unix_ms()
                .saturating_add(OPEN_AUTHORIZATION_TTL_MS),
        );
        self.write_journal(&j)?;
        let res = self.drive_search(&mut j).await;
        self.settle(j, res).map(|(_, hits)| hits)
    }

    async fn drive_search(&mut self, j: &mut Journal) -> Result<(SignedReceipt, Vec<PrivateHit>)> {
        let sess = self.open_session(j, SessionKind::Search).await?;
        let prepared = self.execute_op(j, &sess).await?;
        j.set_prepared(prepared);
        self.write_journal(j)?;
        let receipt = self.send_prepared(j).await?;
        self.finish_after_receipt(j, receipt).await
    }

    /// Run (or deterministically replay) the windows of a search-kind operation (search or
    /// refresh), then prepare the commit.
    async fn execute_op(&mut self, j: &mut Journal, sess: &SessionCtx) -> Result<Prepared> {
        match j.op {
            JournalOp::Search { .. } => self.execute_search(j, sess).await,
            JournalOp::Refresh { .. } => self.execute_refresh(j, sess).await,
            JournalOp::Genesis => Err(internal("genesis has no read windows")),
        }
    }

    /// Run (or deterministically replay) the windows of a search, then prepare the commit.
    async fn execute_search(&mut self, j: &mut Journal, sess: &SessionCtx) -> Result<Prepared> {
        let state = self
            .state
            .clone()
            .ok_or(internal("no checkpoint for search"))?;
        if state.access_revision != j.baseline_revision || state.roots != j.baseline_roots {
            return Err(unreplayable("journal does not match the checkpoint"));
        }
        let JournalOp::Search { query, k } = &j.op else {
            return Err(internal("journal is not a search"));
        };
        let raw = decode_query(query)?;
        let k = *k as usize;
        let q = prepare_vector(self.manifest.distance, self.manifest.dimension, &raw)?;
        let seed = OpSeed::from_bytes(j.op_seed()?);
        let cfg = SearchConfig::from_params(&self.pi, k);
        let p = cfg.paths_per_round;
        let mut planner = SearchPlanner::new(cfg, q, state.entry_node, state.entry_level)?;
        let mut hs = OramSession::new(
            self.hnsw_geom,
            state.hnsw.clone(),
            seed.rng(&self.manifest, purpose::HNSW_ACCESS)?,
        );
        let mut rs = OramSession::new(
            self.result_geom,
            state.result.clone(),
            seed.rng(&self.manifest, purpose::RESULT_ACCESS)?,
        );
        let mut digests = Vec::with_capacity(self.pi.budget.total_windows() as usize);
        let hnsw_rounds = self.pi.budget.hnsw_rounds();
        for seq in 0..hnsw_rounds {
            let real = planner.next_round()?;
            let leaves = hs.plan(&real, p)?;
            self.window(j, sess, &state, seq, true, &leaves, &mut hs, &mut digests)
                .await?;
            for (id, data) in real.iter().zip(hs.finish_access(&real)?) {
                let block = NodeBlock::decode(&data, &self.layout, state.node_count)?;
                if block.node_id != *id {
                    return Err(integrity("node block id mismatch"));
                }
                planner.deliver(block)?;
            }
        }
        let outcome = planner.finish()?;
        let mut queue: std::collections::VecDeque<u32> = outcome.top.iter().map(|s| s.id).collect();
        let pr = self.pi.budget.result_paths_per_round as usize;
        let rb = self.pi.result_oram.block_size_bytes;
        let mut records: BTreeMap<u32, ResultRecord> = BTreeMap::new();
        for r in 0..self.pi.budget.result_rounds {
            let seq = hnsw_rounds + r;
            let real: Vec<u32> = (0..pr).filter_map(|_| queue.pop_front()).collect();
            let leaves = rs.plan(&real, pr)?;
            self.window(j, sess, &state, seq, false, &leaves, &mut rs, &mut digests)
                .await?;
            for (id, data) in real.iter().zip(rs.finish_access(&real)?) {
                records.insert(*id, ResultRecord::decode(&data, rb, *id)?);
            }
        }
        if !queue.is_empty() {
            return Err(unreplayable("result budget too small"));
        }
        let mut hits = Vec::with_capacity(outcome.top.len());
        for s in &outcome.top {
            let rec = records
                .get(&s.id)
                .ok_or(internal("result record missing"))?;
            hits.push(JournalHit {
                logical_id: rec.logical_id.as_str().to_owned(),
                score_bits: (s.score as f32).to_bits(),
                payload: rec.payload.clone(),
            });
        }
        self.last_trace = Some(SearchTrace {
            rounds: outcome.rounds.clone(),
            evaluated: outcome.evaluated.clone(),
            top: outcome.top.iter().map(|s| (s.id, s.score)).collect(),
        });
        self.prepare_writeback(j, sess, &seed, &state, hs, rs, &digests, hits)
    }

    /// Writeback over the union of all read paths of a search-kind session (search or
    /// refresh), from the final overlays: evict, seal, recompute the roots, prepare the
    /// commit.
    #[allow(clippy::too_many_arguments)]
    fn prepare_writeback(
        &self,
        j: &Journal,
        sess: &SessionCtx,
        seed: &OpSeed,
        state: &ClientState,
        hs: OramSession,
        rs: OramSession,
        digests: &[Digest32],
        hits: Vec<JournalHit>,
    ) -> Result<Prepared> {
        let new_rev = state.access_revision + 1;
        let hw = hs.finish()?;
        let rw = rs.finish()?;
        // `max_stash_blocks` is a soft bound here. The reads are already on the server, and a
        // deterministic recovery replay would hit the same overflow, so failing would leave the
        // collection `recovery_required` for good. Path ORAM's stash is unbounded in principle;
        // the overflow is kept (the checkpoint stores it unpadded) and later writebacks drain
        // it. See `stash_over_bound` and PRIVATE_INDEX §9.
        let mut new_state = state.clone();
        new_state.access_revision = new_rev;
        new_state.hnsw = hw.state;
        new_state.result = rw.state;
        let (hb, hroot) = self.seal_buckets(
            true,
            &hw.buckets,
            &hw.frontier,
            new_rev,
            seed,
            &mut new_state.hnsw_nonces,
        )?;
        let (rb, rroot) = self.seal_buckets(
            false,
            &rw.buckets,
            &rw.frontier,
            new_rev,
            seed,
            &mut new_state.result_nonces,
        )?;
        new_state.roots = vec![
            RootEntry {
                index: self.hnsw_idx.clone(),
                root: hroot,
            },
            RootEntry {
                index: self.result_idx.clone(),
                root: rroot,
            },
        ];
        let bytes: usize = hb.iter().chain(&rb).map(|b| b.ciphertext.len()).sum();
        if bytes > self.manifest.limits.private_writeback_bytes as usize {
            return Err(code(
                ErrorCode::LimitExceeded,
                "writeback exceeds the manifest limit",
            ));
        }
        let buckets = self.indexed(hb, rb);
        let data_generation = state.data_generation;
        self.prepare_commit(
            j,
            sess,
            seed,
            new_state,
            buckets,
            digests,
            data_generation,
            hits,
        )
    }

    /// Journal, send, verify and absorb one window.
    #[allow(clippy::too_many_arguments)]
    async fn window(
        &mut self,
        j: &mut Journal,
        sess: &SessionCtx,
        state: &ClientState,
        seq: u32,
        hnsw: bool,
        leaves: &[u64],
        oram: &mut OramSession,
        digests: &mut Vec<Digest32>,
    ) -> Result<()> {
        let index = if hnsw {
            self.hnsw_idx.clone()
        } else {
            self.result_idx.clone()
        };
        match j.windows.get(seq as usize) {
            Some(w) => {
                if w.seq != seq || w.index != index || w.leaves != leaves {
                    return Err(unreplayable("replay diverged from the journal"));
                }
            }
            None => {
                if j.windows.len() != seq as usize {
                    return Err(unreplayable("journal window out of order"));
                }
                j.windows.push(JournalWindow {
                    seq,
                    index: index.clone(),
                    leaves: leaves.to_vec(),
                });
                self.write_journal(j)?;
            }
        }
        let req = ReadWindowRequest {
            tenant_id: self.cfg.tenant_id.clone(),
            session_id: sess.session_id,
            fence: sess.fence,
            seq,
            index: index.clone(),
            leaves: leaves.to_vec(),
        };
        let resp = self.transport.read_window(&req).await?;
        let collection = self.manifest.collection_id;
        let expected_digest = window_digest(&collection, &sess.origin, seq, &index, leaves);
        if resp.collection_id != collection
            || resp.incarnation_id != self.manifest.incarnation_id
            || resp.session_id != sess.session_id
            || resp.seq != seq
            || resp.index != index
            || resp.baseline_revision != sess.baseline_revision
            || resp.window_digest != expected_digest
        {
            return Err(integrity("read window response does not match the request"));
        }
        let root = state.root(&index).ok_or(internal("missing trusted root"))?;
        let geom = *oram.geometry();
        let cipher = if hnsw {
            &self.hnsw_cipher
        } else {
            &self.result_cipher
        };
        if resp.buckets.iter().any(|b| {
            b.ciphertext.len() != cipher.ciphertext_len()
                || b.write_revision > sess.baseline_revision
        }) {
            return Err(integrity("bucket has wrong size or revision"));
        }
        verify_elided_window(
            &index,
            geom.height,
            leaves,
            &resp.buckets,
            &resp.frontier,
            &root,
            oram,
        )?;
        self.stats.windows_read += 1;
        self.stats.buckets_received += resp.buckets.len() as u64;
        for b in &resp.buckets {
            oram.record_served(b.bucket_id, b.write_revision, sha256(&b.ciphertext));
        }
        // Verified: only now decrypt the buckets this session has not drained yet (every
        // bucket the server sends is one, since it elides those already served).
        for b in &resp.buckets {
            if oram.needs_bucket(b.bucket_id) {
                let pt = cipher.open(b.bucket_id, b.write_revision, &b.ciphertext)?;
                self.stats.buckets_opened += 1;
                let slots = decode_bucket(pt.expose(), geom.bucket_size, geom.block_size)?;
                oram.absorb_bucket(b.bucket_id, slots)?;
            }
        }
        let frontier: Vec<(u64, Digest32)> = resp
            .frontier
            .iter()
            .map(|f| (f.bucket_id, f.hash))
            .collect();
        oram.record_window(leaves, &frontier);
        digests.push(expected_digest);
        Ok(())
    }

    fn indexed(&self, h: Vec<BucketWire>, r: Vec<BucketWire>) -> Vec<IndexedBucket> {
        h.into_iter()
            .map(|bucket| IndexedBucket {
                index: self.hnsw_idx.clone(),
                bucket,
            })
            .chain(r.into_iter().map(|bucket| IndexedBucket {
                index: self.result_idx.clone(),
                bucket,
            }))
            .collect()
    }

    /// Seal every bucket (ascending id, nonces from the seeded stream) and compute the new
    /// root locally from the new contents plus verified frontier hashes.
    fn seal_buckets(
        &self,
        hnsw: bool,
        buckets: &BTreeMap<u64, Vec<Slot>>,
        frontier: &BTreeMap<u64, Digest32>,
        write_revision: u64,
        seed: &OpSeed,
        budget: &mut ClientNonceBudget,
    ) -> Result<(Vec<BucketWire>, Digest32)> {
        let (cipher, geom, p) = if hnsw {
            (
                &self.hnsw_cipher,
                &self.hnsw_geom,
                purpose::HNSW_WRITEBACK_NONCES,
            )
        } else {
            (
                &self.result_cipher,
                &self.result_geom,
                purpose::RESULT_WRITEBACK_NONCES,
            )
        };
        budget.reserve(buckets.len() as u64)?;
        let mut nonces = seed.rng(&self.manifest, p)?;
        let mut out = Vec::with_capacity(buckets.len());
        for (id, slots) in buckets {
            let pt =
                zeroize::Zeroizing::new(encode_bucket(geom.bucket_size, geom.block_size, slots)?);
            let nonce = rng::nonce(&mut nonces);
            out.push(BucketWire {
                bucket_id: *id,
                write_revision,
                ciphertext: cipher.seal(*id, write_revision, &nonce, &pt)?,
            });
        }
        let index = cipher.index();
        let update = if out.len() as u64 == geom.bucket_count() {
            full_tree(index, geom.height, &out)
        } else {
            recompute_root_with_updates(index, geom.height, &out, |c| frontier.get(&c).copied())
        }
        .map_err(|e| integrity(e.0))?;
        Ok((out, update.root))
    }

    /// Seal the new checkpoint and build the signed commit request (binding + new head).
    #[allow(clippy::too_many_arguments)]
    fn prepare_commit(
        &self,
        j: &Journal,
        sess: &SessionCtx,
        seed: &OpSeed,
        mut new_state: ClientState,
        buckets: Vec<IndexedBucket>,
        window_digests: &[Digest32],
        new_data_generation: u64,
        hits: Vec<JournalHit>,
    ) -> Result<Prepared> {
        new_state.checkpoint_nonces.reserve(1)?;
        let nonce = rng::nonce(&mut seed.rng(&self.manifest, purpose::CHECKPOINT_NONCE)?);
        let sealed = self.ckpt.seal(&new_state, &nonce)?;
        let mut entries: Vec<(IndexName, u64, Digest32)> = buckets
            .iter()
            .map(|b| {
                (
                    b.index.clone(),
                    b.bucket.bucket_id,
                    sha256(&b.bucket.ciphertext),
                )
            })
            .collect();
        entries.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        let binding = PrivateCommitBinding {
            tenant_id: self.cfg.tenant_id.clone(),
            collection_id: self.manifest.collection_id,
            incarnation_id: self.manifest.incarnation_id,
            request_id: j.request_id.clone(),
            session_id: sess.session_id,
            kind: sess.kind.clone(),
            lease_generation: sess.lease_generation,
            fence: sess.fence,
            old_access_revision: j.baseline_revision,
            old_root_set: j.baseline_roots.clone(),
            new_access_revision: new_state.access_revision,
            new_data_generation,
            new_root_set: new_state.roots.clone(),
            read_transcript_digest: read_transcript_digest(window_digests),
            writeback_digest: writeback_digest(&entries),
            checkpoint_commitment: sealed.commitment,
            recovery_grant_digest: sess.recovery_grant_digest,
        };
        self.sign_commit(binding, buckets, sealed.bytes, sealed.commitment, hits)
    }

    fn sign_commit(
        &self,
        binding: PrivateCommitBinding,
        buckets: Vec<IndexedBucket>,
        checkpoint: Vec<u8>,
        checkpoint_commitment: Digest32,
        hits: Vec<JournalHit>,
    ) -> Result<Prepared> {
        let sk = self.secrets.signing_key();
        let kid = self.secrets.signing_key_id();
        let binding_digest = binding.canonical_digest();
        let signature = sign_private_commit(sk, kid, &binding);
        let head = StateHead {
            collection_id: self.manifest.collection_id,
            incarnation_id: self.manifest.incarnation_id,
            manifest_digest: self.manifest_digest,
            data_generation: binding.new_data_generation,
            access_revision: binding.new_access_revision,
            root_set: binding.new_root_set.clone(),
            client_checkpoint_commitment: Some(checkpoint_commitment),
            last_request_digest: Some(binding_digest),
        };
        let head_sig = sign_head(sk, kid, &head);
        Ok(Prepared {
            commit: PrivateCommitRequest {
                binding,
                signature,
                new_head: SignedStateHead {
                    head,
                    signature: head_sig,
                },
                buckets,
            },
            binding_digest,
            checkpoint,
            checkpoint_commitment,
            hits,
        })
    }

    /// Same writeback, roots and checkpoint under a new session (recovery / new genesis
    /// session after the original lease died).
    fn rebind(&self, p: &Prepared, sess: &SessionCtx) -> Result<Prepared> {
        let mut binding = p.commit.binding.clone();
        binding.session_id = sess.session_id;
        binding.kind = sess.kind.clone();
        binding.lease_generation = sess.lease_generation;
        binding.fence = sess.fence;
        binding.recovery_grant_digest = sess.recovery_grant_digest;
        self.sign_commit(
            binding,
            p.commit.buckets.clone(),
            p.checkpoint.clone(),
            p.checkpoint_commitment,
            p.hits.clone(),
        )
    }

    // -----------------------------------------------------------------------------------------
    // Sessions, commit, receipt, promotion
    // -----------------------------------------------------------------------------------------

    /// Owner-signed open request at the journal's baseline (the trusted checkpoint's head),
    /// authorized until `expires_at_unix_ms` (see [`Self::open_expiry`]).
    fn open_request(
        &self,
        j: &Journal,
        kind: &SessionKind,
        expires_at_unix_ms: u64,
    ) -> OpenSessionRequest {
        let kid = self.secrets.signing_key_id();
        let owner_signature = sign_private_open(
            self.secrets.signing_key(),
            kid,
            &self.cfg.tenant_id,
            &self.manifest.collection_id,
            &self.manifest.incarnation_id,
            &j.request_id,
            kind,
            self.cfg.session_ttl_ms,
            j.baseline_revision,
            expires_at_unix_ms,
        );
        OpenSessionRequest {
            tenant_id: self.cfg.tenant_id.clone(),
            request_id: j.request_id.clone(),
            kind: kind.clone(),
            ttl_ms: self.cfg.session_ttl_ms,
            owner_key_id: kid.clone(),
            baseline_revision: j.baseline_revision,
            expires_at_unix_ms,
            owner_signature,
        }
    }

    /// Expiry of the owner open authorization for `kind`. The service opens at most one
    /// session per signed open, so a captured one cannot open another.
    ///
    /// Until the operation's first session is granted, its open is a resend of the one
    /// journaled when the operation started (expiring [`OPEN_AUTHORIZATION_TTL_MS`] after the
    /// transport's clock), so it is byte-identical and the service returns the same session;
    /// once that is (nearly) past it is re-signed. Every other open (a recovery, or a new
    /// session for a genesis whose session died) opens a new session, so it signs a later
    /// expiry than any earlier open of the operation, recorded in the journal before it is
    /// sent.
    fn open_expiry(&self, j: &mut Journal, kind: &SessionKind) -> Result<u64> {
        let now = self.transport.now_unix_ms();
        let resend = j.session.is_none() && !matches!(kind, SessionKind::Recovery { .. });
        if resend
            && let Some(e) = j.open_expires_at_unix_ms
            && e > now.saturating_add(OPEN_AUTHORIZATION_MARGIN_MS)
        {
            return Ok(e);
        }
        let fresh = now.saturating_add(OPEN_AUTHORIZATION_TTL_MS);
        let e = j
            .open_expires_at_unix_ms
            .map_or(fresh, |prev| fresh.max(prev.saturating_add(1)));
        j.open_expires_at_unix_ms = Some(e);
        self.write_journal(j)?;
        Ok(e)
    }

    async fn open_session(&mut self, j: &mut Journal, kind: SessionKind) -> Result<SessionCtx> {
        let expires = self.open_expiry(j, &kind)?;
        let req = self.open_request(j, &kind, expires);
        let grant = self.transport.open_session(&req).await?;
        self.check_grant(j, &grant, &kind)?;
        let origin = match &kind {
            SessionKind::Recovery {
                original_session_id,
            } => *original_session_id,
            _ => grant.grant.session_id,
        };
        match kind {
            SessionKind::Recovery { .. } => j.recovery = Some(grant.clone()),
            _ => j.session = Some(grant.clone()),
        }
        self.write_journal(j)?;
        Ok(SessionCtx::from_grant(&grant, origin))
    }

    /// Signature and identity of a grant (enough to abort a session that never read).
    fn check_grant_identity(&self, g: &SignedSessionGrant, kind: &SessionKind) -> Result<()> {
        verify_session_grant(&self.cfg.service_key, g)?;
        let grant = &g.grant;
        if grant.collection_id != self.manifest.collection_id
            || grant.incarnation_id != self.manifest.incarnation_id
            || &grant.kind != kind
        {
            return Err(integrity("session grant does not match the request"));
        }
        Ok(())
    }

    fn check_grant(&self, j: &Journal, g: &SignedSessionGrant, kind: &SessionKind) -> Result<()> {
        self.check_grant_identity(g, kind)?;
        let grant = &g.grant;
        if grant.baseline_revision > j.baseline_revision {
            return Err(code(
                ErrorCode::StaleRevision,
                "server state is newer than the trusted checkpoint",
            ));
        }
        if grant.baseline_revision < j.baseline_revision || grant.baseline_roots != j.baseline_roots
        {
            return Err(integrity(
                "server state does not match the trusted checkpoint",
            ));
        }
        match kind {
            SessionKind::Recovery {
                original_session_id,
            } => {
                let origin = j
                    .session
                    .as_ref()
                    .map(|s| s.grant.session_id)
                    .ok_or(internal("recovery without an original session"))?;
                if *original_session_id != origin || grant.recorded_windows.len() > j.windows.len()
                {
                    return Err(integrity("recovery grant does not match the journal"));
                }
                for (rw, jw) in grant.recorded_windows.iter().zip(&j.windows) {
                    let d = window_digest(
                        &self.manifest.collection_id,
                        &origin,
                        jw.seq,
                        &jw.index,
                        &jw.leaves,
                    );
                    if rw.seq != jw.seq
                        || rw.index != jw.index
                        || rw.leaves != jw.leaves
                        || rw.window_digest != d
                    {
                        return Err(integrity("recovery grant does not match the journal"));
                    }
                }
                if let Some(d) = grant.original_commit_digest {
                    // The server saw a prepared commit: it must be one we journaled.
                    if !j.prepared_history.contains(&d) {
                        return Err(integrity("recovery grant names an unknown commit"));
                    }
                }
            }
            _ => {
                if !grant.recorded_windows.is_empty() || grant.original_commit_digest.is_some() {
                    return Err(integrity("session grant does not match the request"));
                }
            }
        }
        Ok(())
    }

    /// Send the prepared request: stage in chunks if large, then commit; verify the receipt.
    async fn send_prepared(&mut self, j: &Journal) -> Result<SignedReceipt> {
        let p = j.prepared.as_ref().ok_or(internal("nothing prepared"))?;
        let commit = &p.commit;
        let total_bytes: usize = commit
            .buckets
            .iter()
            .map(|b| b.bucket.ciphertext.len())
            .sum();
        let req = if commit.buckets.len() > self.cfg.stage_chunk_buckets
            || total_bytes > self.cfg.stage_chunk_bytes
        {
            let mut chunk_seq = 0u32;
            for index in [&self.hnsw_idx, &self.result_idx] {
                let of_index: Vec<BucketWire> = commit
                    .buckets
                    .iter()
                    .filter(|b| &b.index == index)
                    .map(|b| b.bucket.clone())
                    .collect();
                for chunk in byte_chunks(
                    &of_index,
                    self.cfg.stage_chunk_buckets,
                    self.cfg.stage_chunk_bytes,
                ) {
                    let stage = StageBucketsRequest {
                        tenant_id: self.cfg.tenant_id.clone(),
                        session_id: commit.binding.session_id,
                        fence: commit.binding.fence,
                        index: index.clone(),
                        chunk_seq,
                        buckets: chunk.to_vec(),
                    };
                    let resp = self.transport.stage_buckets(&stage).await?;
                    if resp.chunk_seq != chunk_seq {
                        return Err(integrity("stage response does not match the request"));
                    }
                    chunk_seq += 1;
                }
            }
            PrivateCommitRequest {
                buckets: Vec::new(),
                ..commit.clone()
            }
        } else {
            commit.clone()
        };
        self.stats.commits_sent += 1;
        let receipt = self.transport.commit(&req).await?;
        self.check_receipt(p, &receipt)?;
        Ok(receipt)
    }

    fn check_receipt(&self, p: &Prepared, r: &SignedReceipt) -> Result<()> {
        verify_receipt(&self.cfg.service_key, r)?;
        let b = &p.commit.binding;
        let expected_op = match b.kind {
            SessionKind::Genesis => Operation::PrivateBulkLoad,
            SessionKind::Search => Operation::PrivateCommit,
            SessionKind::Recovery { .. } => Operation::PrivateRecover,
        };
        let rc = &r.receipt;
        if rc.tenant_id != b.tenant_id
            || rc.collection_id != b.collection_id
            || rc.incarnation_id != b.incarnation_id
            || rc.request_id != b.request_id
            || rc.request_digest != p.binding_digest
            || rc.operation != expected_op
            || rc.status != OperationStatus::Committed
            || rc.data_generation != b.new_data_generation
            || rc.access_revision != b.new_access_revision
            || rc.root_set != b.new_root_set
            || rc.checkpoint_commitment != Some(p.checkpoint_commitment)
        {
            return Err(integrity("receipt does not match the prepared commit"));
        }
        Ok(())
    }

    /// Durable receipt → atomic checkpoint promotion → ACK → journal removal.
    async fn finish_after_receipt(
        &mut self,
        j: &mut Journal,
        receipt: SignedReceipt,
    ) -> Result<(SignedReceipt, Vec<PrivateHit>)> {
        let p = j
            .prepared
            .clone()
            .ok_or(internal("receipt without a prepared commit"))?;
        if j.receipt.is_none() {
            j.receipt = Some(receipt.clone());
            // The writeback is applied: the journal no longer needs its ciphertexts (the
            // receipt, the checkpoint and the hits finish the operation). Dropping them keeps
            // the two journal writes that follow small instead of rewriting the whole
            // writeback each time.
            if let Some(p) = j.prepared.as_mut() {
                p.commit.buckets = Vec::new();
            }
            self.write_journal(j)?;
        }
        if !j.promoted {
            let state = self.ckpt.open(&p.checkpoint)?;
            write_atomic(&self.cfg.state_dir, CHECKPOINT_FILE, &p.checkpoint)?;
            self.state = Some(state);
            self.commitment = Some(p.checkpoint_commitment);
            j.promoted = true;
            self.write_journal(j)?;
        } else if self.commitment != Some(p.checkpoint_commitment) {
            return Err(internal("promoted checkpoint does not match the journal"));
        }
        let ack = AckRequest {
            tenant_id: self.cfg.tenant_id.clone(),
            collection_id: self.manifest.collection_id,
            request_digest: p.binding_digest,
            checkpoint_commitment: Some(p.checkpoint_commitment),
        };
        match self.transport.ack(&j.request_id, &ack).await {
            Ok(()) => {}
            // The receipt is verified and the checkpoint promoted: the ACK only records that on
            // the service. A service that no longer has the operation (a repeated ACK after
            // its response was lost, answered by a service that collected the acknowledged
            // operation; it never collects an unacknowledged one) has nothing left to record,
            // and keeping the journal would block every later operation.
            Err(e) if e.code == ErrorCode::NotFound => {}
            Err(e) => return Err(e),
        }
        // A refresh that left revealed leaves for the next one hands over to it in the same
        // atomic journal write that ends this one (a crash before it repeats this tail).
        let rest = self.refresh_rest(j)?;
        let successor = if rest.is_empty() {
            remove_durable(&self.cfg.state_dir, JOURNAL_FILE)?;
            None
        } else {
            let next = self.refresh_journal(rest)?;
            self.write_journal(&next)?;
            Some(next)
        };
        let mut hits = Vec::with_capacity(p.hits.len());
        for h in &p.hits {
            hits.push(PrivateHit {
                logical_id: LogicalId::new(h.logical_id.clone())
                    .map_err(|_| integrity("malformed journal"))?,
                score: f32::from_bits(h.score_bits),
                payload: h.payload.clone(),
            });
        }
        match j.op {
            JournalOp::Search { .. } => self.stats.searches_completed += 1,
            JournalOp::Refresh { .. } => self.stats.refreshes_completed += 1,
            JournalOp::Genesis => {}
        }
        if let Some(next) = successor {
            *j = next;
        }
        Ok((receipt, hits))
    }

    // -----------------------------------------------------------------------------------------
    // Recovery
    // -----------------------------------------------------------------------------------------

    /// Finish (or, before any read, abandon) the journaled operation. Must succeed before any
    /// new operation can start.
    pub async fn recover(&mut self) -> Result<RecoveryOutcome> {
        let Some(mut j) = self.journal.take() else {
            return Ok(RecoveryOutcome::Clean);
        };
        let res = self.recover_journal(&mut j).await;
        self.settle(j, res)
    }

    async fn recover_journal(&mut self, j: &mut Journal) -> Result<RecoveryOutcome> {
        let request_id = j.request_id.clone();
        let completed = |hits| RecoveryOutcome::Completed {
            request_id: request_id.clone(),
            hits,
        };
        if j.abandon.is_some() {
            // An abandon was journaled but not answered: resend it, then refresh.
            self.send_abandon(j).await?;
            self.drive_refresh(j).await?;
            return Ok(RecoveryOutcome::Refreshed { request_id });
        }
        let refresh = matches!(j.op, JournalOp::Refresh { .. });
        if let Some(r) = j.receipt.clone() {
            let (_, hits) = self.finish_after_receipt(j, r).await?;
            self.continue_refresh(j).await?;
            return Ok(if refresh {
                RecoveryOutcome::Refreshed { request_id }
            } else {
                completed(hits)
            });
        }
        if refresh && j.prepared.is_none() && !j.has_reads() {
            // Nothing of the refresh was read yet: start it afresh under a new request id
            // (a session the old one may have opened expires without reads, which needs no
            // recovery). The new journal replaces the old one in one atomic write.
            let JournalOp::Refresh { revealed } = &j.op else {
                return Err(internal("not a refresh"));
            };
            let mut fresh = self.refresh_journal(revealed.clone())?;
            self.write_journal(&fresh)?;
            std::mem::swap(j, &mut fresh);
            let request_id = j.request_id.clone();
            self.drive_refresh(j).await?;
            return Ok(RecoveryOutcome::Refreshed { request_id });
        }
        if j.prepared.is_some() {
            let receipt = match self.send_prepared(j).await {
                Ok(r) => r,
                Err(e) if session_gone(&e) => self.resolve_dead_session(j).await?,
                Err(e) => return Err(e),
            };
            let (_, hits) = self.finish_after_receipt(j, receipt).await?;
            self.continue_refresh(j).await?;
            return Ok(if refresh {
                RecoveryOutcome::Refreshed { request_id }
            } else {
                completed(hits)
            });
        }
        if j.has_reads() {
            let origin = j
                .session
                .as_ref()
                .map(|s| s.grant.session_id)
                .ok_or(internal("reads without a session"))?;
            let sess = self
                .open_session(
                    j,
                    SessionKind::Recovery {
                        original_session_id: origin,
                    },
                )
                .await?;
            let prepared = self.execute_op(j, &sess).await?;
            j.set_prepared(prepared);
            self.write_journal(j)?;
            let receipt = self.send_prepared(j).await?;
            let (_, hits) = self.finish_after_receipt(j, receipt).await?;
            self.continue_refresh(j).await?;
            return Ok(if refresh {
                RecoveryOutcome::Refreshed { request_id }
            } else {
                completed(hits)
            });
        }
        self.abort_journal(j).await?;
        Ok(RecoveryOutcome::Aborted { request_id })
    }

    /// The prepared commit's session is gone: use an existing outcome, or finish the same
    /// writeback under a new session.
    async fn resolve_dead_session(&mut self, j: &mut Journal) -> Result<SignedReceipt> {
        let p = j.prepared.clone().ok_or(internal("nothing prepared"))?;
        match self.transport.get_operation(&j.request_id).await {
            Ok(view) => {
                if view.status == OperationStatus::Committed {
                    let r = view
                        .receipt
                        .ok_or(integrity("committed operation without a receipt"))?;
                    self.check_receipt(&p, &r)?;
                    return Ok(r);
                }
            }
            Err(e) if e.code == ErrorCode::NotFound => {}
            Err(e) => return Err(e),
        }
        let sess = match &j.op {
            JournalOp::Genesis => self.open_session(j, SessionKind::Genesis).await?,
            JournalOp::Search { .. } | JournalOp::Refresh { .. } => {
                let origin = j
                    .session
                    .as_ref()
                    .map(|s| s.grant.session_id)
                    .ok_or(internal("prepared without a session"))?;
                self.open_session(
                    j,
                    SessionKind::Recovery {
                        original_session_id: origin,
                    },
                )
                .await?
            }
        };
        let rebound = self.rebind(&p, &sess)?;
        j.set_prepared(rebound);
        self.write_journal(j)?;
        self.send_prepared(j).await
    }

    async fn abort_journal(&mut self, j: &mut Journal) -> Result<()> {
        let grant = match j.session.clone() {
            Some(g) => Some(g),
            None => {
                // The open request may have reached the server; re-open idempotently.
                let kind = match j.op {
                    JournalOp::Genesis => SessionKind::Genesis,
                    JournalOp::Search { .. } | JournalOp::Refresh { .. } => SessionKind::Search,
                };
                let expires = self.open_expiry(j, &kind)?;
                let req = self.open_request(j, &kind, expires);
                // The open is idempotent per request id: a live session of this request is
                // returned as is. If instead the head already moved past the journal's
                // baseline (STALE_REVISION; an open session pins the head) or another
                // operation is unresolved (RECOVERY_REQUIRED; no session could have opened
                // while it was, and this one never read), or this signed open was already
                // used by a session that is no longer open (REPLAY_CONFLICT), no session of
                // this request is open and there is nothing to abort.
                match self.transport.open_session(&req).await {
                    Ok(g) => {
                        // Only aborted, never read from.
                        self.check_grant_identity(&g, &kind)?;
                        Some(g)
                    }
                    Err(e)
                        if matches!(
                            e.code,
                            ErrorCode::StaleRevision
                                | ErrorCode::RecoveryRequired
                                | ErrorCode::ReplayConflict
                        ) =>
                    {
                        None
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        if let Some(g) = grant {
            let req = AbortSessionRequest {
                tenant_id: self.cfg.tenant_id.clone(),
                fence: g.grant.fence,
            };
            match self
                .transport
                .abort_session(&g.grant.session_id, &req)
                .await
            {
                Ok(()) => {}
                Err(e) if matches!(e.code, ErrorCode::NotFound | ErrorCode::LeaseFenced) => {}
                Err(e) => return Err(e),
            }
        }
        remove_durable(&self.cfg.state_dir, JOURNAL_FILE)
    }

    // -----------------------------------------------------------------------------------------
    // Abandon and refresh (RECOVERY §7)
    // -----------------------------------------------------------------------------------------

    /// Owner-signed abandon of the unresolved operation(s) at the checkpoint's revision, then a
    /// refresh of every position they revealed.
    ///
    /// 1. A journaled operation of this client is recovered first. If that fails with an error
    ///    that every deterministic retry repeats (not [`recovery_transient`]; for example a
    ///    writeback over the manifest limit), the operation is abandoned instead: its windows
    ///    become the refresh's revealed set. An operation the service committed is never
    ///    abandoned.
    /// 2. The abandon is journaled (one atomic write that replaces the old journal) and sent;
    ///    the service answers with every window the abandoned operations recorded (that is how
    ///    an operation whose journal was lost is covered).
    /// 3. Refresh: search-shaped sessions read the revealed leaves (as many per session as the
    ///    writeback limit allows; [`refresh_split`]) and give every block whose position is one
    ///    of them a fresh uniform leaf, then commit. Until the last one commits, no search may
    ///    start, so no later access reuses a position the abandoned operation showed (position
    ///    reuse would link the abandoned query to later ones).
    ///
    /// The service refuses the abandon (`LEASE_FENCED`) while a session other than a recovery
    /// of the abandoned operation is live; the recovery session a replay in step 1 leaves open
    /// is abandoned with the operation. Once journaled, a retry (or [`Self::recover`]) resends
    /// the abandon without another replay.
    pub async fn abandon_unresolved(&mut self) -> Result<AbandonSessionResponse> {
        let mut carried: Vec<JournalWindow> = Vec::new();
        if self.journal.as_ref().is_some_and(|j| j.abandon.is_none()) {
            match self.recover().await {
                Ok(_) => {}
                Err(e) if recovery_transient(&e) => return Err(e),
                Err(e) => {
                    let j = self.journal.take().ok_or(e.clone())?;
                    if let Err(refused) = self.check_abandonable(&j).await {
                        self.journal = Some(j);
                        return Err(refused);
                    }
                    carried = revealed_by(&j);
                    // Kept in memory until the refresh journal below replaces it on disk.
                    self.journal = Some(j);
                }
            }
        }
        let mut j = match self.journal.take() {
            Some(j) if j.abandon.is_some() => j,
            old => {
                let mut fresh = self.refresh_journal(carried)?;
                fresh.abandon = Some(PendingAbandon {
                    request_id: new_request_id()?,
                    expires_at_unix_ms: self
                        .transport
                        .now_unix_ms()
                        .saturating_add(OPEN_AUTHORIZATION_TTL_MS),
                });
                if let Err(e) = self.write_journal(&fresh) {
                    self.journal = old;
                    return Err(e);
                }
                fresh
            }
        };
        let res = async {
            let resp = self.send_abandon(&mut j).await?;
            self.drive_refresh(&mut j).await?;
            Ok(resp)
        }
        .await;
        self.settle(j, res)
    }

    /// An operation may be abandoned unless the service may have applied it.
    async fn check_abandonable(&self, j: &Journal) -> Result<()> {
        if j.receipt.is_some() {
            return Err(code(
                ErrorCode::RecoveryRequired,
                "the operation was committed; finish it with recover",
            ));
        }
        if matches!(j.op, JournalOp::Genesis) {
            return Err(code(
                ErrorCode::RecoveryRequired,
                "a bulk load cannot be abandoned",
            ));
        }
        if j.prepared.is_some() {
            match self.transport.get_operation(&j.request_id).await {
                Ok(v) if v.status == OperationStatus::Committed => {
                    return Err(integrity(
                        "the service committed the operation; it cannot be abandoned",
                    ));
                }
                Ok(_) => {}
                Err(e) if e.code == ErrorCode::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// A refresh journal at the promoted checkpoint.
    fn refresh_journal(&mut self, revealed: Vec<JournalWindow>) -> Result<Journal> {
        let (revision, roots) = match &self.state {
            Some(s) => (s.access_revision, s.roots.clone()),
            None => return Err(code(ErrorCode::NotFound, "collection not loaded")),
        };
        let seed = self.take_op_seed()?;
        Ok(Journal::new(
            new_request_id()?,
            JournalOp::Refresh { revealed },
            *seed.expose(),
            revision,
            roots,
            self.commitment,
        ))
    }

    /// Send the journaled abandon (re-signed under a new request id once its authorization
    /// is about to expire), merge the windows the service reports into the refresh, and
    /// journal that the abandon was answered.
    async fn send_abandon(&mut self, j: &mut Journal) -> Result<AbandonSessionResponse> {
        let mut pa = j.abandon.clone().ok_or(internal("no abandon pending"))?;
        let now = self.transport.now_unix_ms();
        if pa.expires_at_unix_ms <= now.saturating_add(OPEN_AUTHORIZATION_MARGIN_MS) {
            pa = PendingAbandon {
                request_id: new_request_id()?,
                expires_at_unix_ms: now.saturating_add(OPEN_AUTHORIZATION_TTL_MS),
            };
            j.abandon = Some(pa.clone());
            self.write_journal(j)?;
        }
        let owner_signature = sign_private_abandon(
            self.secrets.signing_key(),
            self.secrets.signing_key_id(),
            &self.cfg.tenant_id,
            &self.manifest.collection_id,
            &self.manifest.incarnation_id,
            &pa.request_id,
            j.baseline_revision,
            pa.expires_at_unix_ms,
        );
        let req = AbandonSessionRequest {
            tenant_id: self.cfg.tenant_id.clone(),
            request_id: pa.request_id.clone(),
            baseline_revision: j.baseline_revision,
            expires_at_unix_ms: pa.expires_at_unix_ms,
            owner_signature,
        };
        let resp = self.transport.abandon(&req).await?;
        let JournalOp::Refresh { revealed } = &mut j.op else {
            return Err(internal("abandon outside a refresh"));
        };
        for w in &resp.revealed_windows {
            let geom = if w.index == self.hnsw_idx {
                &self.hnsw_geom
            } else if w.index == self.result_idx {
                &self.result_geom
            } else {
                return Err(integrity("abandon response names an unknown index"));
            };
            if w.leaves.iter().any(|l| *l >= geom.leaf_count()) {
                return Err(integrity("abandon response leaf out of range"));
            }
            revealed.push(JournalWindow {
                seq: w.seq,
                index: w.index.clone(),
                leaves: w.leaves.clone(),
            });
        }
        j.abandon = None;
        self.write_journal(j)?;
        self.stats.abandons_sent += 1;
        Ok(resp)
    }

    /// Run the refresh of a journal whose abandon was answered, and every refresh it hands
    /// over to (nothing to do, and the journal is removed, when no position was revealed).
    async fn drive_refresh(&mut self, j: &mut Journal) -> Result<()> {
        let JournalOp::Refresh { revealed } = &j.op else {
            return Err(internal("not a refresh"));
        };
        if revealed.is_empty() {
            return remove_durable(&self.cfg.state_dir, JOURNAL_FILE);
        }
        loop {
            let sess = self.open_session(j, SessionKind::Search).await?;
            let prepared = self.execute_op(j, &sess).await?;
            j.set_prepared(prepared);
            self.write_journal(j)?;
            let receipt = self.send_prepared(j).await?;
            self.finish_after_receipt(j, receipt).await?;
            if j.receipt.is_some() {
                return Ok(());
            }
            // `finish_after_receipt` installed the next refresh: run it.
        }
    }

    /// After a refresh finished during recovery: run the refresh it handed over to, if any.
    async fn continue_refresh(&mut self, j: &mut Journal) -> Result<()> {
        if matches!(j.op, JournalOp::Refresh { .. }) && j.receipt.is_none() {
            self.drive_refresh(j).await?;
        }
        Ok(())
    }

    /// Distinct revealed leaves per index (hnsw, result).
    fn revealed_leaves(
        &self,
        revealed: &[JournalWindow],
    ) -> Result<(BTreeSet<u64>, BTreeSet<u64>)> {
        let (mut h, mut r) = (BTreeSet::new(), BTreeSet::new());
        for w in revealed {
            let (set, geom) = if w.index == self.hnsw_idx {
                (&mut h, &self.hnsw_geom)
            } else if w.index == self.result_idx {
                (&mut r, &self.result_geom)
            } else {
                return Err(integrity("revealed window names an unknown index"));
            };
            for l in &w.leaves {
                if *l >= geom.leaf_count() {
                    return Err(integrity("revealed leaf out of range"));
                }
                set.insert(*l);
            }
        }
        Ok((h, r))
    }

    /// This refresh's share of the revealed leaves (hnsw, result) and what is left for the
    /// next one; see [`refresh_split`].
    fn refresh_chunks(&self, revealed: &[JournalWindow]) -> Result<(RefreshChunk, RefreshChunk)> {
        let (rh, rr) = self.revealed_leaves(revealed)?;
        let b = &self.pi.budget;
        let caps = (
            b.hnsw_rounds() as usize * b.paths_per_round as usize,
            b.result_rounds as usize * b.result_paths_per_round as usize,
        );
        refresh_split(
            &rh,
            &rr,
            (self.hnsw_geom.height, self.result_geom.height),
            caps,
            (
                self.hnsw_cipher.ciphertext_len(),
                self.result_cipher.ciphertext_len(),
            ),
            self.manifest.limits.private_writeback_bytes as usize,
        )
    }

    /// The revealed windows a refresh leaves for the next one (empty: none needed).
    fn refresh_rest(&self, j: &Journal) -> Result<Vec<JournalWindow>> {
        let JournalOp::Refresh { revealed } = &j.op else {
            return Ok(Vec::new());
        };
        let (h, r) = self.refresh_chunks(revealed)?;
        let mut rest = Vec::new();
        for (index, chunk) in [(&self.hnsw_idx, h), (&self.result_idx, r)] {
            if !chunk.rest.is_empty() {
                rest.push(JournalWindow {
                    seq: 0,
                    index: index.clone(),
                    leaves: chunk.rest,
                });
            }
        }
        Ok(rest)
    }

    /// The refresh's windows: its share of the revealed leaves (ascending, so the order says
    /// nothing), padded to the search shape by repeating them (so the writeback is exactly the
    /// union of the revealed paths and fits the manifest limit whenever one revealed path
    /// does; a refresh with no leaf left in one index reads one uniform dummy path there).
    /// Every block whose position is one of these leaves gets a fresh uniform leaf, and the
    /// union of the read paths is written back like after a search. The server learns nothing
    /// it did not know: it already saw every revealed leaf, and the dummies and the new
    /// positions are fresh uniform values.
    async fn execute_refresh(&mut self, j: &mut Journal, sess: &SessionCtx) -> Result<Prepared> {
        let state = self
            .state
            .clone()
            .ok_or(internal("no checkpoint for refresh"))?;
        if state.access_revision != j.baseline_revision || state.roots != j.baseline_roots {
            return Err(unreplayable("journal does not match the checkpoint"));
        }
        let JournalOp::Refresh { revealed } = &j.op else {
            return Err(internal("journal is not a refresh"));
        };
        let (ch, cr) = self.refresh_chunks(revealed)?;
        let seed = OpSeed::from_bytes(j.op_seed()?);
        let b = &self.pi.budget;
        let (p, pr) = (
            b.paths_per_round as usize,
            b.result_paths_per_round as usize,
        );
        let (hnsw_rounds, result_rounds) = (b.hnsw_rounds(), b.result_rounds);
        let mut hs = OramSession::new(
            self.hnsw_geom,
            state.hnsw.clone(),
            seed.rng(&self.manifest, purpose::HNSW_ACCESS)?,
        );
        let mut rs = OramSession::new(
            self.result_geom,
            state.result.clone(),
            seed.rng(&self.manifest, purpose::RESULT_ACCESS)?,
        );
        let hl = refresh_slots(&ch.now, hnsw_rounds as usize * p, &mut hs)?;
        let rl = refresh_slots(&cr.now, result_rounds as usize * pr, &mut rs)?;
        let mut digests = Vec::with_capacity(b.total_windows() as usize);
        for seq in 0..hnsw_rounds {
            let s = seq as usize * p;
            let leaves = hl[s..s + p].to_vec();
            self.window(j, sess, &state, seq, true, &leaves, &mut hs, &mut digests)
                .await?;
        }
        for r in 0..result_rounds {
            let s = r as usize * pr;
            let leaves = rl[s..s + pr].to_vec();
            self.window(
                j,
                sess,
                &state,
                hnsw_rounds + r,
                false,
                &leaves,
                &mut rs,
                &mut digests,
            )
            .await?;
        }
        hs.remap_revealed(&ch.now.iter().copied().collect())?;
        rs.remap_revealed(&cr.now.iter().copied().collect())?;
        self.prepare_writeback(j, sess, &seed, &state, hs, rs, &digests, Vec::new())
    }

    /// Abandon the pending operation. Allowed only before its first read; after a read the
    /// operation must be completed with [`Self::recover`] (spec §15).
    pub async fn abort_pending(&mut self) -> Result<()> {
        let Some(mut j) = self.journal.take() else {
            return Ok(());
        };
        if j.has_reads()
            || j.prepared.is_some()
            || j.receipt.is_some()
            || matches!(j.op, JournalOp::Refresh { .. })
        {
            self.journal = Some(j);
            return Err(code(
                ErrorCode::RecoveryRequired,
                "a read was sent (or revealed positions await a refresh); the operation must be \
                 recovered",
            ));
        }
        let res = self.abort_journal(&mut j).await;
        self.settle(j, res)
    }
    /// Test/diagnostic audit of the complete server tree against the promoted state: every
    /// bucket present with the exact size, the Merkle root equals the trusted root, every
    /// bucket decrypts and decodes, the Path ORAM invariant holds (each block exactly once,
    /// on its path or in the stash) and every block decodes. Inputs map bucket id →
    /// `(write_revision, ciphertext)`.
    #[cfg(feature = "testing")]
    pub fn audit(
        &self,
        hnsw: &BTreeMap<u64, (u64, Vec<u8>)>,
        result: &BTreeMap<u64, (u64, Vec<u8>)>,
    ) -> Result<()> {
        let state = self.state.as_ref().ok_or(internal("no state"))?;
        for (is_hnsw, tree) in [(true, hnsw), (false, result)] {
            let (cipher, geom, oram, index) = if is_hnsw {
                (
                    &self.hnsw_cipher,
                    &self.hnsw_geom,
                    &state.hnsw,
                    &self.hnsw_idx,
                )
            } else {
                (
                    &self.result_cipher,
                    &self.result_geom,
                    &state.result,
                    &self.result_idx,
                )
            };
            let rows: Vec<(u64, u64, Vec<u8>)> =
                tree.iter().map(|(b, (r, c))| (*b, *r, c.clone())).collect();
            let root = full_tree(index, geom.height, &rows)
                .map_err(|e| integrity(e.0))?
                .root;
            if Some(root) != state.root(index) {
                return Err(integrity("server tree does not match the trusted root"));
            }
            let mut slots = BTreeMap::new();
            for (b, rev, ct) in &rows {
                let pt = cipher.open(*b, *rev, ct)?;
                slots.insert(
                    *b,
                    decode_bucket(pt.expose(), geom.bucket_size, geom.block_size)?,
                );
            }
            oram.check_tree(geom, &slots)?;
            let blocks = slots
                .values()
                .flatten()
                .map(|s| (s.block_id, s.data.clone()))
                .chain(oram.stash.iter().map(|(id, e)| (*id, e.data.clone())));
            for (id, data) in blocks {
                if is_hnsw {
                    let n = NodeBlock::decode(&data, &self.layout, state.node_count)?;
                    if n.node_id != id {
                        return Err(integrity("node block id mismatch"));
                    }
                } else {
                    ResultRecord::decode(&data, self.pi.result_oram.block_size_bytes, id)?;
                }
            }
        }
        Ok(())
    }
}

/// Split buckets into consecutive chunks of at most `max_count` buckets and `max_bytes`
/// ciphertext bytes (a single larger bucket forms its own chunk).
/// One index's revealed leaves, split into this refresh's share and the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RefreshChunk {
    now: Vec<u64>,
    rest: Vec<u64>,
}

/// Split the revealed leaves (ascending) into what one refresh reads and what is left for
/// the next: as many leaves as the window shape holds, in ascending order (hnsw first), while
/// the union of their paths (an index with no leaf counts one dummy path) stays within the
/// manifest writeback limit. Deterministic, so a replayed refresh reads the same leaves. A
/// refresh that cannot take a single leaf is refused with `LIMIT_EXCEEDED` (a manifest whose
/// limit is below one path per index; rebuild the index).
fn refresh_split(
    rh: &BTreeSet<u64>,
    rr: &BTreeSet<u64>,
    heights: (u32, u32),
    caps: (usize, usize),
    ciphertext_lens: (usize, usize),
    limit: usize,
) -> Result<(RefreshChunk, RefreshChunk)> {
    let mut sets: [BTreeSet<u64>; 2] = [BTreeSet::new(), BTreeSet::new()];
    let mut now: [Vec<u64>; 2] = [Vec::new(), Vec::new()];
    let hs = [heights.0, heights.1];
    let lens = [ciphertext_lens.0, ciphertext_lens.1];
    let cost = |sets: &[BTreeSet<u64>; 2]| -> usize {
        (0..2)
            .map(|i| {
                let n = if sets[i].is_empty() {
                    hs[i] as usize + 1
                } else {
                    sets[i].len()
                };
                n.saturating_mul(lens[i])
            })
            .sum()
    };
    'outer: for (i, (leaves, cap)) in [(rh, caps.0), (rr, caps.1)].into_iter().enumerate() {
        for &leaf in leaves {
            if now[i].len() == cap {
                break;
            }
            let mut next = sets.clone();
            next[i].extend(path(leaf, hs[i])?);
            if cost(&next) > limit {
                break 'outer;
            }
            sets = next;
            now[i].push(leaf);
        }
    }
    if now[0].is_empty() && now[1].is_empty() && !(rh.is_empty() && rr.is_empty()) {
        return Err(code(
            ErrorCode::LimitExceeded,
            "the writeback limit is below one refresh path; rebuild the index",
        ));
    }
    let split = |all: &BTreeSet<u64>, now: Vec<u64>| RefreshChunk {
        rest: all.iter().copied().filter(|l| !now.contains(l)).collect(),
        now,
    };
    let [nh, nr] = now;
    Ok((split(rh, nh), split(rr, nr)))
}

/// `width` window slots for a refresh: `leaves` repeated in order, or one uniform dummy leaf
/// (repeated) when there is none.
fn refresh_slots(leaves: &[u64], width: usize, oram: &mut OramSession) -> Result<Vec<u64>> {
    let base = if leaves.is_empty() {
        oram.plan(&[], 1)?
    } else {
        leaves.to_vec()
    };
    Ok(base.iter().copied().cycle().take(width).collect())
}

/// Every window an operation journal shows was (or may have been) sent, including the
/// revealed set of a refresh that is itself being abandoned.
fn revealed_by(j: &Journal) -> Vec<JournalWindow> {
    let mut out = match &j.op {
        JournalOp::Refresh { revealed } => revealed.clone(),
        _ => Vec::new(),
    };
    out.extend(j.windows.iter().cloned());
    out
}

/// Verify one read window against the trusted root when the server elides the buckets it
/// already served earlier in the session (spec §14.1). `buckets` must be exactly the buckets of
/// the union of the requested paths that this session has not received yet (ascending id);
/// the others are taken from the session's record of verified ciphertext hashes. The frontier
/// is unchanged (children of union buckets outside the union). Everything is recomputed up to
/// the root, so a substituted, missing or extra bucket is detected.
fn verify_elided_window(
    index: &IndexName,
    height: u32,
    leaves: &[u64],
    buckets: &[BucketWire],
    frontier_hashes: &[sec_protocol::wire::FrontierHash],
    expected_root: &Digest32,
    oram: &OramSession,
) -> Result<()> {
    if leaves.is_empty() {
        return Err(integrity("empty read window"));
    }
    let union = union_of_paths(leaves, height).map_err(|e| integrity(e.0))?;
    let expected: Vec<u64> = union
        .iter()
        .copied()
        .filter(|b| oram.served(*b).is_none())
        .collect();
    if buckets.len() != expected.len()
        || buckets
            .iter()
            .zip(&expected)
            .any(|(b, id)| b.bucket_id != *id)
    {
        return Err(integrity(
            "window bucket set does not match the requested paths",
        ));
    }
    let expected_frontier = frontier_of(&union, height);
    if frontier_hashes.len() != expected_frontier.len()
        || frontier_hashes
            .iter()
            .zip(&expected_frontier)
            .any(|(f, id)| f.bucket_id != *id)
    {
        return Err(integrity(
            "window frontier does not match the requested paths",
        ));
    }
    let sent: BTreeMap<u64, (u64, Digest32)> = buckets
        .iter()
        .map(|b| (b.bucket_id, (b.write_revision, sha256(&b.ciphertext))))
        .collect();
    let mut hashes: BTreeMap<u64, Digest32> = frontier_hashes
        .iter()
        .map(|f| (f.bucket_id, f.hash))
        .collect();
    // Descending ids: children (larger ids) before their parent.
    for id in union.iter().rev() {
        let (rev, ct_hash) = match sent.get(id) {
            Some(x) => *x,
            None => oram
                .served(*id)
                .ok_or(internal("elided bucket not served"))?,
        };
        let (left, right) = match children(*id, height) {
            None => (Digest32::ZERO, Digest32::ZERO),
            Some((l, r)) => (
                *hashes.get(&l).ok_or(integrity("missing child hash"))?,
                *hashes.get(&r).ok_or(integrity("missing child hash"))?,
            ),
        };
        hashes.insert(*id, node_hash(index, *id, rev, &ct_hash, &left, &right));
    }
    if hashes.get(&0) != Some(expected_root) {
        return Err(integrity("window does not match trusted root"));
    }
    Ok(())
}

fn byte_chunks(buckets: &[BucketWire], max_count: usize, max_bytes: usize) -> Vec<&[BucketWire]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut bytes = 0usize;
    for (i, b) in buckets.iter().enumerate() {
        let len = b.ciphertext.len();
        if i > start && (i - start >= max_count || bytes + len > max_bytes) {
            out.push(&buckets[start..i]);
            start = i;
            bytes = 0;
        }
        bytes += len;
    }
    if start < buckets.len() {
        out.push(&buckets[start..]);
    }
    out
}
