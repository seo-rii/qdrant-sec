//! In-memory fake private ORAM server (feature `testing`).
//!
//! It implements [`PrivateTransport`] with the server-side checks of design doc §12.5 for one
//! collection: one active session, fences and expiry, fixed window shape per the manifest
//! budget, durable-before-answer window records with `(seq, digest)` idempotency, recovery
//! sessions bound to the original operation, writeback set == union of read paths (genesis:
//! every bucket), exact bucket sizes and revisions, writeback digest, server-side root
//! recomputation, owner signatures over binding and head, signed grants and receipts,
//! request-id idempotency, ACK.
//!
//! Test hooks: one-shot faults (fail before a step, crash after validating a commit, apply a
//! step and drop its response), response tampering, a manual clock, a transcript recorder and
//! [`FakeServer::fork`] to replay the same state twice.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use sec_crypto::merkle::{
    bucket_count, frontier, full_tree, recompute_root_with_updates, union_of_paths,
};
use sec_crypto::sign::{
    SigningKey, sign_receipt, sign_session_grant, signed_session_grant_digest,
    verify_private_abandon, verify_private_commit, verify_private_open, verify_signed_head,
    verify_signed_manifest,
};
use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::head::{RootEntry, StateHead};
use sec_protocol::ids::{FenceToken, IndexName, KeyId, RequestId, SessionId, TenantId};
use sec_protocol::manifest::{PrivateIndexParams, SecurityManifest, SignedManifest, SigningKeyRef};
use sec_protocol::profile::Operation;
use sec_protocol::request::{OperationStatus, OperationView, Receipt, SignedReceipt};
use sec_protocol::wire::{
    AbandonSessionRequest, AbandonSessionResponse, AbortSessionRequest, AckRequest, BucketWire,
    FrontierHash, OpenSessionRequest, PrivateCommitRequest, ReadWindowRequest, ReadWindowResponse,
    RecordedWindow, SessionGrant, SessionKind, SignedSessionGrant, StageBucketsRequest,
    StageBucketsResponse, private_open_request_digest, read_transcript_digest, window_digest,
    writeback_digest,
};
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};

use crate::transport::PrivateTransport;

/// Where a fault fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    OpenSession,
    /// Read window with this sequence number (any session).
    ReadWindow(u32),
    Stage,
    Commit,
    Abort,
    GetOperation,
    Ack,
    Abandon,
}

/// What a fault does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// Crash before the step: nothing applied, `UNAVAILABLE` returned.
    FailBefore,
    /// Commit only: the request is validated, then the server crashes before applying it.
    /// Like the service, nothing is recorded as prepared (`prepare_commit` is reserved), so a
    /// recovery may commit a different writeback (RECOVERY.md).
    CrashBeforeApply,
    /// The step is applied durably, then the response is lost (`UNAVAILABLE`).
    DropResponse,
}

/// Response tampering for integrity tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    BucketByte,
    FrontierHash,
    SwapBuckets,
    DuplicateBucket,
    DropBucket,
    /// Serve the whole union and frontier as of the previous revision (valid old tree).
    StaleRoot,
    WrongCollection,
    WrongIncarnation,
    WrongSession,
    WrongSeq,
    WrongIndex,
    WrongBaseline,
    WrongWindowDigest,
    /// Corrupt the signature of the returned session grant.
    GrantSignature,
    /// Corrupt the signature of the returned receipt (the stored receipt stays valid).
    ReceiptSignature,
    /// Return a validly signed receipt with a different root set.
    ReceiptRoot,
}

/// One recorded transport call (what a network observer / the server sees).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptEvent {
    Open {
        kind: &'static str,
    },
    Read {
        seq: u32,
        index: String,
        leaves: Vec<u64>,
        /// Bucket ciphertexts sent.
        buckets: usize,
        /// Buckets of the union of the requested paths not sent because an earlier window of
        /// the same transcript already served them (`buckets + elided` = union size).
        elided: usize,
        frontier: usize,
        /// Distinct ciphertext lengths in the response.
        ciphertext_lens: BTreeSet<usize>,
    },
    Stage {
        index: String,
        buckets: usize,
        ciphertext_lens: BTreeSet<usize>,
    },
    Commit {
        /// `(index, bucket count)` of the full writeback (staged + inline).
        writeback: Vec<(String, usize)>,
        ciphertext_lens: BTreeSet<usize>,
        /// SHA-256 over the actual writeback ciphertexts (sorted by index, bucket id).
        ciphertext_digest: Digest32,
        binding_digest: Digest32,
        applied: bool,
    },
    Abort,
    Ack,
}

#[derive(Clone)]
struct BucketVersion {
    write_revision: u64,
    ciphertext: Vec<u8>,
    node_hash: Digest32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Active,
    Fenced,
    Committed,
    Aborted,
}

#[derive(Clone)]
struct Session {
    grant: SignedSessionGrant,
    grant_digest: Digest32,
    request_id: RequestId,
    kind: SessionKind,
    fence: FenceToken,
    expires_at: u64,
    /// Lease length; every accepted read or stage restarts the lease (like the service).
    ttl_ms: u64,
    status: Status,
    /// The session that started the operation (itself unless recovery).
    origin: SessionId,
    // Operation-level state, kept on the origin session.
    windows: Vec<RecordedWindow>,
    // Per-session staging.
    staged: BTreeMap<(IndexName, u64), BucketWire>,
    staged_chunks: BTreeMap<u32, Digest32>,
}

#[derive(Clone)]
struct OpRecord {
    request_digest: Digest32,
    operation: Operation,
    receipt: SignedReceipt,
    acked: bool,
}

#[derive(Clone)]
struct Inner {
    tenant: TenantId,
    manifest: SecurityManifest,
    manifest_digest: Digest32,
    pi: PrivateIndexParams,
    service_key: SigningKey,
    service_key_id: KeyId,
    head: StateHead,
    trees: BTreeMap<IndexName, BTreeMap<u64, Vec<BucketVersion>>>,
    sessions: BTreeMap<SessionId, Session>,
    ops: BTreeMap<RequestId, OpRecord>,
    next_fence: u64,
    now_ms: u64,
    faults: Vec<(FaultPoint, FaultAction)>,
    tamper: Option<(Tamper, Option<u32>)>,
    transcript: Vec<TranscriptEvent>,
    /// Request body limit like the service's `max_request_bytes` (base64 ciphertexts).
    max_request_bytes: Option<usize>,
    /// Consumed owner open authorizations (digest of the signed message → session opened).
    consumed_opens: BTreeMap<Digest32, SessionId>,
    /// Executed owner abandons (digest of the signed message).
    /// Digest of an executed abandon and the windows it revealed.
    consumed_abandons: BTreeMap<Digest32, Vec<RecordedWindow>>,
    /// Simulated transfer time: the clock advances by this much before every read.
    read_clock_step_ms: u64,
}

/// In-memory server for one private collection.
pub struct FakeServer {
    inner: Mutex<Inner>,
}

fn err(code: ErrorCode, msg: &'static str) -> SecError {
    SecError::new(code, msg)
}

fn unavailable() -> SecError {
    err(ErrorCode::Unavailable, "service unavailable")
}

fn kind_name(k: &SessionKind) -> &'static str {
    match k {
        SessionKind::Genesis => "genesis",
        SessionKind::Search => "search",
        SessionKind::Recovery { .. } => "recovery",
    }
}

impl FakeServer {
    /// A collection at genesis. The manifest must be a valid, owner-signed private manifest.
    pub fn new(
        tenant: TenantId,
        manifest: SignedManifest,
        service_key: SigningKey,
        service_key_id: KeyId,
    ) -> Result<Self, SecError> {
        verify_signed_manifest(&manifest)?;
        let m = manifest.manifest;
        m.validate()?;
        let pi = m
            .private_index
            .clone()
            .ok_or(err(ErrorCode::PolicyMismatch, "not a private collection"))?;
        if m.tenant_id != tenant {
            return Err(err(ErrorCode::PolicyMismatch, "tenant mismatch"));
        }
        let manifest_digest = m.manifest_digest();
        let head = StateHead::genesis(m.collection_id, m.incarnation_id, manifest_digest);
        let mut trees = BTreeMap::new();
        trees.insert(crate::hnsw_index(), BTreeMap::new());
        trees.insert(crate::result_index(), BTreeMap::new());
        Ok(FakeServer {
            inner: Mutex::new(Inner {
                tenant,
                manifest: m,
                manifest_digest,
                pi,
                service_key,
                service_key_id,
                head,
                trees,
                sessions: BTreeMap::new(),
                ops: BTreeMap::new(),
                next_fence: 1,
                now_ms: 1_000_000,
                faults: Vec::new(),
                tamper: None,
                transcript: Vec::new(),
                max_request_bytes: None,
                consumed_opens: BTreeMap::new(),
                consumed_abandons: BTreeMap::new(),
                read_clock_step_ms: 0,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Independent copy of the complete server state (same keys, same clock).
    pub fn fork(&self) -> FakeServer {
        FakeServer {
            inner: Mutex::new(self.lock().clone()),
        }
    }

    pub fn service_key_ref(&self) -> SigningKeyRef {
        let g = self.lock();
        g.service_key.key_ref(g.service_key_id.clone())
    }

    /// Arm a one-shot fault.
    pub fn inject(&self, point: FaultPoint, action: FaultAction) {
        self.lock().faults.push((point, action));
    }

    pub fn clear_faults(&self) {
        self.lock().faults.clear();
    }

    /// Tamper with responses (`seq = None`: every window) until cleared.
    pub fn set_tamper(&self, tamper: Option<Tamper>, seq: Option<u32>) {
        self.lock().tamper = tamper.map(|t| (t, seq));
    }

    /// Refuse stage and commit requests whose encoded size (base64 ciphertexts plus framing)
    /// exceeds `max` with `LIMIT_EXCEEDED`, like the service's request body limit.
    pub fn set_max_request_bytes(&self, max: Option<usize>) {
        self.lock().max_request_bytes = max;
    }

    pub fn advance_clock(&self, ms: u64) {
        self.lock().now_ms += ms;
    }

    /// Advance the clock by `ms` before every read window (a slow link or a large window).
    pub fn set_read_clock_step(&self, ms: u64) {
        self.lock().read_clock_step_ms = ms;
    }

    pub fn head(&self) -> StateHead {
        self.lock().head.clone()
    }

    pub fn transcript(&self) -> Vec<TranscriptEvent> {
        self.lock().transcript.clone()
    }

    pub fn clear_transcript(&self) {
        self.lock().transcript.clear();
    }

    /// Number of committed operations.
    pub fn committed_operations(&self) -> usize {
        self.lock().ops.len()
    }

    pub fn operation(&self, request_id: &RequestId) -> Option<OperationView> {
        self.lock().ops.get(request_id).map(|o| o.view(request_id))
    }

    /// Delete every acknowledged operation (history GC of a service that does not keep
    /// acknowledged receipts); returns how many were deleted.
    pub fn forget_acked_operations(&self) -> usize {
        let mut g = self.lock();
        let before = g.ops.len();
        g.ops.retain(|_, o| !o.acked);
        before - g.ops.len()
    }

    /// Whether every committed operation was acknowledged.
    pub fn all_acked(&self) -> bool {
        self.lock().ops.values().all(|o| o.acked)
    }

    /// Latest ciphertext of every bucket of `index` (for leakage/shape checks).
    pub fn bucket_ciphertexts(&self, index: &IndexName) -> BTreeMap<u64, Vec<u8>> {
        self.lock()
            .trees
            .get(index)
            .map(|t| {
                t.iter()
                    .filter_map(|(b, v)| v.last().map(|x| (*b, x.ciphertext.clone())))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Latest `(write_revision, ciphertext)` of every bucket of `index`.
    pub fn bucket_versions(&self, index: &IndexName) -> BTreeMap<u64, (u64, Vec<u8>)> {
        self.lock()
            .trees
            .get(index)
            .map(|t| {
                t.iter()
                    .filter_map(|(b, v)| {
                        v.last()
                            .map(|x| (*b, (x.write_revision, x.ciphertext.clone())))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Most stored versions of any one bucket (old versions are collected after each commit).
    pub fn max_versions_per_bucket(&self) -> usize {
        self.lock()
            .trees
            .values()
            .flat_map(|t| t.values().map(Vec::len))
            .max()
            .unwrap_or(0)
    }

    /// True when a session is active and unexpired.
    pub fn has_active_session(&self) -> bool {
        let g = self.lock();
        g.sessions
            .values()
            .any(|s| s.status == Status::Active && g.now_ms < s.expires_at)
    }

    fn take_fault(g: &mut Inner, point: FaultPoint) -> Option<FaultAction> {
        let i = g.faults.iter().position(|(p, _)| *p == point)?;
        Some(g.faults.remove(i).1)
    }
}

impl OpRecord {
    fn view(&self, request_id: &RequestId) -> OperationView {
        OperationView {
            request_id: request_id.clone(),
            request_digest: self.request_digest,
            operation: self.operation,
            status: OperationStatus::Committed,
            receipt: Some(self.receipt.clone()),
            acked: self.acked,
        }
    }
}

impl Inner {
    fn schedule(&self, seq: u32) -> Option<(IndexName, usize)> {
        let b = &self.pi.budget;
        if seq < b.hnsw_rounds() {
            Some((crate::hnsw_index(), b.paths_per_round as usize))
        } else if seq < b.total_windows() {
            Some((crate::result_index(), b.result_paths_per_round as usize))
        } else {
            None
        }
    }

    fn height(&self, index: &IndexName) -> Option<u32> {
        if index.as_str() == crate::HNSW_INDEX {
            Some(self.pi.hnsw_oram.tree_height)
        } else if index.as_str() == crate::RESULT_INDEX {
            Some(self.pi.result_oram.tree_height)
        } else {
            None
        }
    }

    fn ct_len(&self, index: &IndexName) -> Option<usize> {
        let p = if index.as_str() == crate::HNSW_INDEX {
            &self.pi.hnsw_oram
        } else if index.as_str() == crate::RESULT_INDEX {
            &self.pi.result_oram
        } else {
            return None;
        };
        sec_crypto::envelope::bucket_ciphertext_len(p.bucket_size, p.block_size_bytes).ok()
    }

    /// Unresolved operation: an origin session with reads that is neither committed nor aborted.
    /// An operation that sent reads and has not finished (design §8: such an operation blocks
    /// every other session with `RECOVERY_REQUIRED`). A genesis operation never reads.
    fn unresolved_origin(&self) -> Option<SessionId> {
        self.sessions.iter().find_map(|(id, s)| {
            (s.origin == *id
                && matches!(s.status, Status::Active | Status::Fenced)
                && !s.windows.is_empty())
            .then_some(*id)
        })
    }

    fn active_session(
        &mut self,
        id: &SessionId,
        fence: FenceToken,
    ) -> Result<&mut Session, SecError> {
        let now = self.now_ms;
        let s = self
            .sessions
            .get_mut(id)
            .ok_or(err(ErrorCode::NotFound, "unknown session"))?;
        if s.status != Status::Active || s.fence != fence || now >= s.expires_at {
            return Err(err(ErrorCode::LeaseFenced, "session is not active"));
        }
        Ok(s)
    }

    /// Lease renewal by progress (like the service's state store): an accepted read or
    /// stage of a live session restarts its lease.
    fn renew_lease(&mut self, id: &SessionId) {
        let now = self.now_ms;
        if let Some(s) = self.sessions.get_mut(id)
            && s.status == Status::Active
            && now < s.expires_at
        {
            s.expires_at = s.expires_at.max(now + s.ttl_ms);
        }
    }

    /// Drop what no request can reach any more, like the service's GC:
    ///
    /// - bucket versions: readers see `baseline` (active sessions) or `baseline − 1` (the
    ///   `StaleRoot` tamper), so per bucket everything older than its newest version at or
    ///   below `min(head, oldest active baseline) − 1` goes;
    /// - staged buckets of sessions that are no longer active (their chunk digests stay for
    ///   replay checks).
    ///
    /// Without this the fake server kept every version and every staged copy of every
    /// writeback (genesis included), and the grid's peak RSS grew by about twice the writeback
    /// size per query (≈ 200 MiB per query at N = 10k, d = 768).
    fn collect_garbage(&mut self, head: u64) {
        for s in self.sessions.values_mut() {
            if s.status != Status::Active {
                s.staged.clear();
            }
        }
        let floor = self
            .sessions
            .values()
            .filter(|s| s.status == Status::Active)
            .map(|s| s.grant.grant.baseline_revision)
            .fold(head, u64::min)
            .saturating_sub(1);
        for tree in self.trees.values_mut() {
            for versions in tree.values_mut() {
                if let Some(keep) = versions.iter().rposition(|v| v.write_revision <= floor) {
                    versions.drain(..keep);
                }
            }
        }
    }

    fn version_at(&self, index: &IndexName, bucket: u64, max_rev: u64) -> Option<&BucketVersion> {
        self.trees
            .get(index)?
            .get(&bucket)?
            .iter()
            .rev()
            .find(|v| v.write_revision <= max_rev)
    }

    fn open(&mut self, req: &OpenSessionRequest) -> Result<SignedSessionGrant, SecError> {
        let now = self.now_ms;
        if req.tenant_id != self.tenant {
            return Err(err(ErrorCode::NotFound, "unknown collection"));
        }
        let Some(owner) = self.manifest.owner_key(&req.owner_key_id).cloned() else {
            return Err(err(ErrorCode::PermissionDenied, "unknown owner key"));
        };
        // Like sec-policy: only the checkpoint owner opens, at the current head.
        verify_private_open(
            &owner,
            &self.manifest.collection_id,
            &self.manifest.incarnation_id,
            req,
        )
        .map_err(|_| err(ErrorCode::SignatureInvalid, "open signature is invalid"))?;
        if req.baseline_revision != self.head.access_revision {
            return Err(err(
                ErrorCode::StaleRevision,
                "open baseline is not the current head",
            ));
        }
        // Like sec-policy and the state store: a signed open is accepted until its expiry
        // (bounded by the 15 min request lifetime) and only once, apart from the idempotent
        // re-open of the session it opened.
        if now >= req.expires_at_unix_ms || req.expires_at_unix_ms > now + 15 * 60_000 {
            return Err(err(
                ErrorCode::InvalidArgument,
                "open authorization expired",
            ));
        }
        let digest = private_open_request_digest(
            &self.manifest.collection_id,
            &self.manifest.incarnation_id,
            req,
        );
        let live = |s: &Session| s.status == Status::Active && now < s.expires_at;
        if let Some(sid) = self.consumed_opens.get(&digest)
            && !self.sessions.get(sid).is_some_and(live)
        {
            return Err(err(
                ErrorCode::ReplayConflict,
                "open authorization already used",
            ));
        }
        // Idempotent re-open of the same live session.
        if let Some((sid, s)) = self
            .sessions
            .iter()
            .find(|(_, s)| s.request_id == req.request_id && s.kind == req.kind && live(s))
        {
            let grant = s.grant.clone();
            self.consumed_opens.insert(digest, *sid);
            return Ok(grant);
        }
        let unresolved = self.unresolved_origin();
        let (origin, recorded, original_commit) = match &req.kind {
            SessionKind::Recovery {
                original_session_id,
            } => {
                let orig = self
                    .sessions
                    .get(original_session_id)
                    .ok_or(err(ErrorCode::NotFound, "unknown original session"))?;
                if orig.origin != *original_session_id
                    || !matches!(orig.status, Status::Active | Status::Fenced)
                    || orig.request_id != req.request_id
                {
                    return Err(err(ErrorCode::InvalidArgument, "nothing to recover"));
                }
                if unresolved.is_some_and(|u| u != *original_session_id) {
                    return Err(err(
                        ErrorCode::RecoveryRequired,
                        "another operation is unresolved",
                    ));
                }
                // Fence every live session of this operation.
                for s in self.sessions.values_mut() {
                    if s.origin == *original_session_id && s.status == Status::Active {
                        s.status = Status::Fenced;
                    }
                }
                let orig = &self.sessions[original_session_id];
                (
                    Some(*original_session_id),
                    orig.windows.clone(),
                    // The service records no prepared commit (prepare_commit is reserved).
                    None,
                )
            }
            kind => {
                if unresolved.is_some() {
                    return Err(err(
                        ErrorCode::RecoveryRequired,
                        "an operation must be recovered",
                    ));
                }
                if self
                    .sessions
                    .values()
                    .any(|s| s.status == Status::Active && now < s.expires_at)
                {
                    return Err(err(ErrorCode::LeaseFenced, "another session is active"));
                }
                match kind {
                    SessionKind::Genesis if self.head.access_revision != 0 => {
                        return Err(err(ErrorCode::AlreadyExists, "collection already loaded"));
                    }
                    SessionKind::Search if self.head.access_revision == 0 => {
                        return Err(err(ErrorCode::InvalidArgument, "collection not loaded"));
                    }
                    _ => {}
                }
                (None, Vec::new(), None)
            }
        };
        if self
            .sessions
            .values()
            .any(|s| s.status == Status::Active && now < s.expires_at)
        {
            return Err(err(ErrorCode::LeaseFenced, "another session is active"));
        }
        let fence = FenceToken(self.next_fence);
        self.next_fence += 1;
        let session_id = SessionId::new_random();
        let grant = SessionGrant {
            session_id,
            collection_id: self.manifest.collection_id,
            incarnation_id: self.manifest.incarnation_id,
            kind: req.kind.clone(),
            lease_generation: fence.0,
            fence,
            baseline_revision: self.head.access_revision,
            baseline_roots: self.head.root_set.clone(),
            expires_at_unix_ms: now + req.ttl_ms.min(3_600_000),
            recorded_windows: recorded,
            original_commit_digest: original_commit,
        };
        let signed = sign_session_grant(&self.service_key, &self.service_key_id, grant);
        self.sessions.insert(
            session_id,
            Session {
                grant_digest: signed_session_grant_digest(&signed),
                grant: signed.clone(),
                request_id: req.request_id.clone(),
                kind: req.kind.clone(),
                fence,
                expires_at: now + req.ttl_ms.min(3_600_000),
                ttl_ms: req.ttl_ms.min(3_600_000),
                status: Status::Active,
                origin: origin.unwrap_or(session_id),
                windows: Vec::new(),
                staged: BTreeMap::new(),
                staged_chunks: BTreeMap::new(),
            },
        );
        self.consumed_opens.insert(digest, session_id);
        self.transcript.push(TranscriptEvent::Open {
            kind: kind_name(&req.kind),
        });
        Ok(signed)
    }

    /// Owner abandon (like the service): resolves every unresolved operation at the head
    /// without a commit and reports the windows they recorded; an exact retry answers 0 and
    /// the same windows.
    fn abandon(&mut self, req: &AbandonSessionRequest) -> Result<AbandonSessionResponse, SecError> {
        if req.tenant_id != self.tenant {
            return Err(err(ErrorCode::NotFound, "unknown collection"));
        }
        verify_private_abandon(
            &self.manifest.owner_signing_keys,
            &self.manifest.collection_id,
            &self.manifest.incarnation_id,
            req,
        )
        .map_err(|_| err(ErrorCode::SignatureInvalid, "abandon signature is invalid"))?;
        let digest = sec_protocol::wire::private_abandon_request_digest(
            &self.manifest.collection_id,
            &self.manifest.incarnation_id,
            req,
        );
        let done = |abandoned, revealed_windows| AbandonSessionResponse {
            abandoned,
            status: sec_protocol::wire::CollectionStatus::Active,
            revealed_windows,
        };
        if let Some(revealed) = self.consumed_abandons.get(&digest) {
            return Ok(done(0, revealed.clone()));
        }
        let now = self.now_ms;
        // Like the service: a live session fences the abandon, except a recovery of an
        // operation whose own session is gone (it is abandoned with that operation).
        let blocking = self.sessions.iter().any(|(id, s)| {
            let recovery_of_dead_origin = s.origin != *id
                && self
                    .sessions
                    .get(&s.origin)
                    .is_some_and(|o| o.status == Status::Fenced || now >= o.expires_at);
            s.status == Status::Active && now < s.expires_at && !recovery_of_dead_origin
        });
        if blocking {
            return Err(err(ErrorCode::LeaseFenced, "another session is active"));
        }
        if req.baseline_revision != self.head.access_revision {
            return Err(err(
                ErrorCode::StaleRevision,
                "baseline revision does not match the head",
            ));
        }
        let mut abandoned = 0;
        let mut revealed = Vec::new();
        while let Some(origin) = self.unresolved_origin() {
            abandoned += 1;
            revealed.extend(self.sessions[&origin].windows.iter().cloned());
            for s in self.sessions.values_mut() {
                if s.origin == origin && matches!(s.status, Status::Active | Status::Fenced) {
                    s.status = Status::Aborted;
                }
            }
        }
        self.consumed_abandons.insert(digest, revealed.clone());
        Ok(done(abandoned, revealed))
    }

    fn read(&mut self, req: &ReadWindowRequest) -> Result<ReadWindowResponse, SecError> {
        if req.tenant_id != self.tenant {
            return Err(err(ErrorCode::NotFound, "unknown collection"));
        }
        let (index, width) = self
            .schedule(req.seq)
            .ok_or(err(ErrorCode::BudgetExceeded, "read budget exhausted"))?;
        let height = self
            .height(&index)
            .ok_or(err(ErrorCode::InvalidArgument, "unknown index"))?;
        if req.index != index || req.leaves.len() != width {
            return Err(err(
                ErrorCode::InvalidArgument,
                "window shape does not match the budget",
            ));
        }
        if req.leaves.iter().any(|l| *l >= (1u64 << height)) {
            return Err(err(ErrorCode::InvalidArgument, "leaf out of range"));
        }
        let collection = self.manifest.collection_id;
        self.now_ms += self.read_clock_step_ms;
        let s = self.active_session(&req.session_id, req.fence)?;
        if s.kind == SessionKind::Genesis {
            return Err(err(
                ErrorCode::InvalidArgument,
                "genesis sessions do not read",
            ));
        }
        let origin_id = s.origin;
        let baseline = s.grant.grant.baseline_revision;
        let digest = window_digest(&collection, &origin_id, req.seq, &req.index, &req.leaves);
        let origin = self
            .sessions
            .get_mut(&origin_id)
            .ok_or(err(ErrorCode::Internal, "origin session missing"))?;
        match origin.windows.get(req.seq as usize) {
            Some(w) if w.window_digest == digest => {}
            Some(_) => {
                return Err(err(
                    ErrorCode::ReplayConflict,
                    "window differs from the record",
                ));
            }
            None if origin.windows.len() == req.seq as usize => {
                origin.windows.push(RecordedWindow {
                    seq: req.seq,
                    index: req.index.clone(),
                    leaves: req.leaves.clone(),
                    window_digest: digest,
                });
            }
            None => return Err(err(ErrorCode::InvalidArgument, "window out of order")),
        }
        self.renew_lease(&req.session_id);
        let stale =
            matches!(self.tamper, Some((Tamper::StaleRoot, s)) if s.is_none_or(|x| x == req.seq));
        let rev = if stale {
            baseline.saturating_sub(1)
        } else {
            baseline
        };
        let union = union_of_paths(&req.leaves, height)
            .map_err(|_| err(ErrorCode::InvalidArgument, "leaf out of range"))?;
        // Buckets already served by an earlier window of this transcript (same index) are
        // not sent again: the client holds their verified ciphertext hashes. The set is a
        // function of the recorded leaves only, which the server already knows.
        let mut served = BTreeSet::new();
        if let Some(o) = self.sessions.get(&origin_id) {
            for w in o
                .windows
                .iter()
                .filter(|w| w.seq < req.seq && w.index == req.index)
            {
                served.extend(
                    union_of_paths(&w.leaves, height)
                        .map_err(|_| err(ErrorCode::Internal, "recorded leaf out of range"))?,
                );
            }
        }
        let mut buckets = Vec::with_capacity(union.len());
        for b in union.iter().filter(|b| !served.contains(*b)) {
            let v = self
                .version_at(&index, *b, rev)
                .ok_or(err(ErrorCode::Internal, "bucket missing"))?;
            buckets.push(BucketWire {
                bucket_id: *b,
                write_revision: v.write_revision,
                ciphertext: v.ciphertext.clone(),
            });
        }
        let mut front = Vec::new();
        for b in frontier(&union, height) {
            let v = self
                .version_at(&index, b, rev)
                .ok_or(err(ErrorCode::Internal, "bucket missing"))?;
            front.push(FrontierHash {
                bucket_id: b,
                hash: v.node_hash,
            });
        }
        let mut resp = ReadWindowResponse {
            collection_id: collection,
            incarnation_id: self.manifest.incarnation_id,
            session_id: req.session_id,
            seq: req.seq,
            index: req.index.clone(),
            baseline_revision: baseline,
            window_digest: digest,
            buckets,
            frontier: front,
        };
        self.transcript.push(TranscriptEvent::Read {
            seq: req.seq,
            index: req.index.as_str().to_owned(),
            leaves: req.leaves.clone(),
            buckets: resp.buckets.len(),
            elided: union.len() - resp.buckets.len(),
            frontier: resp.frontier.len(),
            ciphertext_lens: resp.buckets.iter().map(|b| b.ciphertext.len()).collect(),
        });
        if let Some((t, s)) = self.tamper
            && s.is_none_or(|x| x == req.seq)
        {
            tamper_window(&mut resp, t);
        }
        Ok(resp)
    }

    fn check_body_size<'a>(&self, cts: impl Iterator<Item = &'a [u8]>) -> Result<(), SecError> {
        let Some(max) = self.max_request_bytes else {
            return Ok(());
        };
        let encoded: usize = cts.map(|c| c.len().div_ceil(3) * 4 + 32).sum::<usize>() + 1024;
        if encoded > max {
            return Err(err(ErrorCode::LimitExceeded, "request body too large"));
        }
        Ok(())
    }

    fn stage(&mut self, req: &StageBucketsRequest) -> Result<StageBucketsResponse, SecError> {
        self.check_body_size(req.buckets.iter().map(|b| b.ciphertext.as_slice()))?;
        if req.tenant_id != self.tenant {
            return Err(err(ErrorCode::NotFound, "unknown collection"));
        }
        // The session is checked first: a stage on a finished session is fenced, whatever
        // its contents.
        self.active_session(&req.session_id, req.fence)?;
        let height = self
            .height(&req.index)
            .ok_or(err(ErrorCode::InvalidArgument, "unknown index"))?;
        let ct_len = self
            .ct_len(&req.index)
            .ok_or(err(ErrorCode::InvalidArgument, "unknown index"))?;
        let new_rev = self.head.access_revision + 1;
        let mut w =
            sec_protocol::canonical::CanonicalWriter::new(sec_protocol::domains::PRIVATE_COMMIT);
        w.u8(0x5C).str(req.index.as_str());
        for b in &req.buckets {
            if b.bucket_id >= bucket_count(height)
                || b.ciphertext.len() != ct_len
                || b.write_revision != new_rev
            {
                return Err(err(ErrorCode::InvalidArgument, "invalid staged bucket"));
            }
            w.u64(b.bucket_id).digest(&sha256(&b.ciphertext));
        }
        let chunk_digest = w.digest_sha256();
        let s = self.active_session(&req.session_id, req.fence)?;
        match s.staged_chunks.get(&req.chunk_seq) {
            Some(d) if *d == chunk_digest => {}
            Some(_) => {
                return Err(err(
                    ErrorCode::ReplayConflict,
                    "chunk differs from the staged one",
                ));
            }
            None => {
                for b in &req.buckets {
                    if let Some(prev) = s.staged.get(&(req.index.clone(), b.bucket_id))
                        && prev != b
                    {
                        return Err(err(ErrorCode::ReplayConflict, "bucket staged twice"));
                    }
                }
                for b in &req.buckets {
                    s.staged.insert((req.index.clone(), b.bucket_id), b.clone());
                }
                s.staged_chunks.insert(req.chunk_seq, chunk_digest);
            }
        }
        self.renew_lease(&req.session_id);
        self.transcript.push(TranscriptEvent::Stage {
            index: req.index.as_str().to_owned(),
            buckets: req.buckets.len(),
            ciphertext_lens: req.buckets.iter().map(|b| b.ciphertext.len()).collect(),
        });
        Ok(StageBucketsResponse {
            chunk_seq: req.chunk_seq,
            staged_buckets: s_len(&self.sessions[&req.session_id]),
        })
    }

    /// Validate a commit (design doc §12.5 steps 1–7). Returns the writeback, new node hashes
    /// per index and the expected operation.
    #[allow(clippy::type_complexity)]
    fn validate_commit(
        &self,
        req: &PrivateCommitRequest,
        digest: &Digest32,
    ) -> Result<
        (
            BTreeMap<IndexName, Vec<BucketWire>>,
            BTreeMap<IndexName, Vec<(u64, Digest32)>>,
            Operation,
        ),
        SecError,
    > {
        let b = &req.binding;
        let m = &self.manifest;
        // 1. session
        let s = self
            .sessions
            .get(&b.session_id)
            .ok_or(err(ErrorCode::NotFound, "unknown session"))?;
        if s.status != Status::Active || s.fence != b.fence || self.now_ms >= s.expires_at {
            return Err(err(ErrorCode::LeaseFenced, "session is not active"));
        }
        // 2. identity
        if b.tenant_id != self.tenant
            || b.collection_id != m.collection_id
            || b.incarnation_id != m.incarnation_id
            || b.request_id != s.request_id
            || b.kind != s.kind
            || b.lease_generation != s.grant.grant.lease_generation
        {
            return Err(err(
                ErrorCode::InvalidArgument,
                "commit binding does not match the session",
            ));
        }
        // 3. revisions and roots
        let h = &self.head;
        if b.old_access_revision != h.access_revision
            || b.old_root_set != h.root_set
            || b.new_access_revision != h.access_revision + 1
        {
            return Err(err(
                ErrorCode::StaleRevision,
                "commit is not based on the current head",
            ));
        }
        let operation = match &b.kind {
            SessionKind::Genesis => {
                if h.access_revision != 0 || b.new_data_generation != 1 {
                    return Err(err(ErrorCode::InvalidArgument, "invalid genesis commit"));
                }
                Operation::PrivateBulkLoad
            }
            SessionKind::Search | SessionKind::Recovery { .. } => {
                if b.new_data_generation != h.data_generation {
                    return Err(err(
                        ErrorCode::InvalidArgument,
                        "search commits keep the data generation",
                    ));
                }
                if matches!(b.kind, SessionKind::Search) {
                    Operation::PrivateCommit
                } else {
                    Operation::PrivateRecover
                }
            }
        };
        let origin = &self.sessions[&s.origin];
        if let SessionKind::Recovery { .. } = b.kind {
            if b.recovery_grant_digest != Some(s.grant_digest) {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "recovery grant digest mismatch",
                ));
            }
        } else if b.recovery_grant_digest.is_some() {
            return Err(err(
                ErrorCode::InvalidArgument,
                "unexpected recovery grant digest",
            ));
        }
        // 4. transcript shape
        let expected_windows = if b.kind == SessionKind::Genesis {
            0
        } else {
            self.pi.budget.total_windows() as usize
        };
        if origin.windows.len() != expected_windows {
            return Err(err(
                ErrorCode::InvalidArgument,
                "read transcript is incomplete",
            ));
        }
        for (i, w) in origin.windows.iter().enumerate() {
            let (idx, width) = self
                .schedule(i as u32)
                .ok_or(err(ErrorCode::Internal, "schedule"))?;
            if w.seq != i as u32 || w.index != idx || w.leaves.len() != width {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "read transcript shape mismatch",
                ));
            }
        }
        let digests: Vec<Digest32> = origin.windows.iter().map(|w| w.window_digest).collect();
        if read_transcript_digest(&digests) != b.read_transcript_digest {
            return Err(err(
                ErrorCode::InvalidArgument,
                "read transcript digest mismatch",
            ));
        }
        // 5. writeback set == union of read paths (genesis: every bucket)
        let mut wb: BTreeMap<IndexName, BTreeMap<u64, BucketWire>> = BTreeMap::new();
        for ((idx, id), bw) in &s.staged {
            wb.entry(idx.clone()).or_default().insert(*id, bw.clone());
        }
        for ib in &req.buckets {
            let e = wb.entry(ib.index.clone()).or_default();
            if let Some(prev) = e.get(&ib.bucket.bucket_id)
                && prev != &ib.bucket
            {
                return Err(err(ErrorCode::InvalidArgument, "bucket written twice"));
            }
            e.insert(ib.bucket.bucket_id, ib.bucket.clone());
        }
        let mut entries = Vec::new();
        let mut node_hashes = BTreeMap::new();
        let mut out = BTreeMap::new();
        let mut roots = Vec::new();
        for idx in [crate::hnsw_index(), crate::result_index()] {
            let height = self.height(&idx).ok_or(err(ErrorCode::Internal, "index"))?;
            let ct_len = self.ct_len(&idx).ok_or(err(ErrorCode::Internal, "index"))?;
            let expected: Vec<u64> = if b.kind == SessionKind::Genesis {
                (0..bucket_count(height)).collect()
            } else {
                let leaves: Vec<u64> = origin
                    .windows
                    .iter()
                    .filter(|w| w.index == idx)
                    .flat_map(|w| w.leaves.iter().copied())
                    .collect();
                union_of_paths(&leaves, height).map_err(|_| err(ErrorCode::Internal, "union"))?
            };
            let got: Vec<BucketWire> = wb.remove(&idx).unwrap_or_default().into_values().collect();
            if got.iter().map(|x| x.bucket_id).collect::<Vec<_>>() != expected {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "writeback set does not match the read set",
                ));
            }
            for g in &got {
                if g.ciphertext.len() != ct_len || g.write_revision != b.new_access_revision {
                    return Err(err(ErrorCode::InvalidArgument, "invalid writeback bucket"));
                }
                entries.push((idx.clone(), g.bucket_id, sha256(&g.ciphertext)));
            }
            // 6. server-side root recomputation
            let update = if b.kind == SessionKind::Genesis {
                full_tree(&idx, height, &got)
            } else {
                recompute_root_with_updates(&idx, height, &got, |c| {
                    self.version_at(&idx, c, h.access_revision)
                        .map(|v| v.node_hash)
                })
            }
            .map_err(|_| {
                err(
                    ErrorCode::IntegrityViolation,
                    "writeback does not form a valid tree",
                )
            })?;
            roots.push(RootEntry {
                index: idx.clone(),
                root: update.root,
            });
            node_hashes.insert(idx.clone(), update.node_hashes);
            out.insert(idx, got);
        }
        if !wb.is_empty() {
            return Err(err(
                ErrorCode::InvalidArgument,
                "writeback names an unknown index",
            ));
        }
        if writeback_digest(&entries) != b.writeback_digest {
            return Err(err(ErrorCode::InvalidArgument, "writeback digest mismatch"));
        }
        if roots != b.new_root_set {
            return Err(err(
                ErrorCode::IntegrityViolation,
                "new root set does not match the writeback",
            ));
        }
        // 7. owner signatures and the new head
        let owner = m
            .owner_key(&req.signature.key_id)
            .ok_or(err(ErrorCode::SignatureInvalid, "unknown owner key"))?;
        verify_private_commit(owner, b, &req.signature)?;
        let head_owner = m
            .owner_key(&req.new_head.signature.key_id)
            .ok_or(err(ErrorCode::SignatureInvalid, "unknown owner key"))?;
        verify_signed_head(head_owner, &req.new_head)?;
        let nh = &req.new_head.head;
        if nh.collection_id != m.collection_id
            || nh.incarnation_id != m.incarnation_id
            || nh.manifest_digest != self.manifest_digest
            || nh.data_generation != b.new_data_generation
            || nh.access_revision != b.new_access_revision
            || nh.root_set != b.new_root_set
            || nh.client_checkpoint_commitment != Some(b.checkpoint_commitment)
            || nh.last_request_digest != Some(*digest)
        {
            return Err(err(
                ErrorCode::InvalidArgument,
                "new head does not match the binding",
            ));
        }
        Ok((out, node_hashes, operation))
    }

    fn commit(&mut self, req: &PrivateCommitRequest) -> Result<SignedReceipt, SecError> {
        self.check_body_size(req.buckets.iter().map(|b| b.bucket.ciphertext.as_slice()))?;
        let digest = req.binding.canonical_digest();
        if let Some(op) = self.ops.get(&req.binding.request_id) {
            if op.request_digest == digest {
                return Ok(op.receipt.clone());
            }
            return Err(err(
                ErrorCode::ReplayConflict,
                "request id reused with different content",
            ));
        }
        let (writeback, node_hashes, operation) = self.validate_commit(req, &digest)?;
        let mut all: Vec<(String, u64, Digest32)> = Vec::new();
        let mut lens = BTreeSet::new();
        for (idx, bs) in &writeback {
            for b in bs {
                all.push((idx.as_str().to_owned(), b.bucket_id, sha256(&b.ciphertext)));
                lens.insert(b.ciphertext.len());
            }
        }
        let mut w = sec_protocol::canonical::CanonicalWriter::nested();
        for (i, b, d) in &all {
            w.str(i).u64(*b).digest(d);
        }
        let ct_digest = w.digest_sha256();
        let writeback_shape: Vec<(String, usize)> = writeback
            .iter()
            .map(|(i, b)| (i.as_str().to_owned(), b.len()))
            .collect();
        let origin_id = self.sessions[&req.binding.session_id].origin;
        if Self::take_fault_inner(self, FaultPoint::Commit, FaultAction::CrashBeforeApply) {
            self.transcript.push(TranscriptEvent::Commit {
                writeback: writeback_shape,
                ciphertext_lens: lens,
                ciphertext_digest: ct_digest,
                binding_digest: digest,
                applied: false,
            });
            return Err(unavailable());
        }
        // 8. apply: bucket versions, head, operation + receipt, sessions closed.
        let new_rev = req.binding.new_access_revision;
        for (idx, bs) in writeback {
            let hashes: BTreeMap<u64, Digest32> = node_hashes
                .get(&idx)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect();
            let tree = self.trees.entry(idx).or_default();
            for b in bs {
                tree.entry(b.bucket_id).or_default().push(BucketVersion {
                    write_revision: new_rev,
                    node_hash: hashes[&b.bucket_id],
                    ciphertext: b.ciphertext,
                });
            }
        }
        self.head = req.new_head.head.clone();
        let receipt = Receipt {
            tenant_id: self.tenant.clone(),
            collection_id: self.manifest.collection_id,
            incarnation_id: self.manifest.incarnation_id,
            request_id: req.binding.request_id.clone(),
            request_digest: digest,
            operation,
            status: OperationStatus::Committed,
            data_generation: req.binding.new_data_generation,
            access_revision: new_rev,
            root_set: req.binding.new_root_set.clone(),
            checkpoint_commitment: Some(req.binding.checkpoint_commitment),
            committed_at_unix_ms: self.now_ms,
        };
        let signed = sign_receipt(&self.service_key, &self.service_key_id, receipt);
        self.ops.insert(
            req.binding.request_id.clone(),
            OpRecord {
                request_digest: digest,
                operation,
                receipt: signed.clone(),
                acked: false,
            },
        );
        for s in self.sessions.values_mut() {
            if s.origin == origin_id {
                s.status = Status::Committed;
            }
        }
        self.collect_garbage(new_rev);
        self.transcript.push(TranscriptEvent::Commit {
            writeback: writeback_shape,
            ciphertext_lens: lens,
            ciphertext_digest: ct_digest,
            binding_digest: digest,
            applied: true,
        });
        Ok(signed)
    }

    fn take_fault_inner(g: &mut Inner, point: FaultPoint, action: FaultAction) -> bool {
        if let Some(i) = g.faults.iter().position(|f| *f == (point, action)) {
            g.faults.remove(i);
            true
        } else {
            false
        }
    }
}

fn s_len(s: &Session) -> u64 {
    s.staged.len() as u64
}

fn tamper_window(resp: &mut ReadWindowResponse, t: Tamper) {
    match t {
        Tamper::BucketByte => {
            if let Some(b) = resp.buckets.last_mut()
                && let Some(x) = b.ciphertext.get_mut(20)
            {
                *x ^= 0x01;
            }
        }
        Tamper::FrontierHash => {
            if let Some(f) = resp.frontier.first_mut() {
                f.hash.0[0] ^= 0x01;
            }
        }
        Tamper::SwapBuckets => {
            let n = resp.buckets.len();
            if n >= 2 {
                resp.buckets.swap(n - 1, n - 2);
            }
        }
        Tamper::DuplicateBucket => {
            if let Some(b) = resp.buckets.last().cloned() {
                resp.buckets.push(b);
            }
        }
        Tamper::DropBucket => {
            resp.buckets.pop();
        }
        Tamper::StaleRoot => {}
        Tamper::WrongCollection => {
            resp.collection_id = sec_protocol::ids::CollectionId::new_random();
        }
        Tamper::WrongIncarnation => {
            resp.incarnation_id = sec_protocol::ids::IncarnationId::new_random();
        }
        Tamper::WrongSession => resp.session_id = SessionId::new_random(),
        Tamper::WrongSeq => resp.seq += 1,
        Tamper::WrongIndex => {
            resp.index = IndexName::new("other").expect("valid index name");
        }
        Tamper::WrongBaseline => resp.baseline_revision += 1,
        Tamper::WrongWindowDigest => resp.window_digest.0[0] ^= 0x01,
        Tamper::GrantSignature | Tamper::ReceiptSignature | Tamper::ReceiptRoot => {}
    }
}

#[async_trait]
impl PrivateTransport for FakeServer {
    fn now_unix_ms(&self) -> u64 {
        self.lock().now_ms
    }

    async fn open_session(&self, req: &OpenSessionRequest) -> Result<SignedSessionGrant, SecError> {
        let mut g = self.lock();
        let fault = FakeServer::take_fault(&mut g, FaultPoint::OpenSession);
        if fault == Some(FaultAction::FailBefore) {
            return Err(unavailable());
        }
        let mut grant = g.open(req)?;
        if fault == Some(FaultAction::DropResponse) {
            return Err(unavailable());
        }
        if matches!(g.tamper, Some((Tamper::GrantSignature, _))) {
            grant.signature.bytes[0] ^= 0x01;
        }
        Ok(grant)
    }

    async fn read_window(&self, req: &ReadWindowRequest) -> Result<ReadWindowResponse, SecError> {
        let mut g = self.lock();
        let fault = FakeServer::take_fault(&mut g, FaultPoint::ReadWindow(req.seq));
        if fault == Some(FaultAction::FailBefore) {
            return Err(unavailable());
        }
        let resp = g.read(req)?;
        if fault == Some(FaultAction::DropResponse) {
            return Err(unavailable());
        }
        Ok(resp)
    }

    async fn stage_buckets(
        &self,
        req: &StageBucketsRequest,
    ) -> Result<StageBucketsResponse, SecError> {
        let mut g = self.lock();
        let fault = FakeServer::take_fault(&mut g, FaultPoint::Stage);
        if fault == Some(FaultAction::FailBefore) {
            return Err(unavailable());
        }
        let resp = g.stage(req)?;
        if fault == Some(FaultAction::DropResponse) {
            return Err(unavailable());
        }
        Ok(resp)
    }

    async fn commit(&self, req: &PrivateCommitRequest) -> Result<SignedReceipt, SecError> {
        let mut g = self.lock();
        if Inner::take_fault_inner(&mut g, FaultPoint::Commit, FaultAction::FailBefore) {
            return Err(unavailable());
        }
        let mut receipt = g.commit(req)?;
        if Inner::take_fault_inner(&mut g, FaultPoint::Commit, FaultAction::DropResponse) {
            return Err(unavailable());
        }
        match g.tamper {
            Some((Tamper::ReceiptSignature, _)) => receipt.signature.bytes[0] ^= 0x01,
            Some((Tamper::ReceiptRoot, _)) => {
                receipt.receipt.root_set[0].root.0[0] ^= 0x01;
                receipt = sign_receipt(&g.service_key, &g.service_key_id, receipt.receipt);
            }
            _ => {}
        }
        Ok(receipt)
    }

    async fn abort_session(
        &self,
        session_id: &SessionId,
        req: &AbortSessionRequest,
    ) -> Result<(), SecError> {
        let mut g = self.lock();
        let fault = FakeServer::take_fault(&mut g, FaultPoint::Abort);
        if fault == Some(FaultAction::FailBefore) {
            return Err(unavailable());
        }
        if req.tenant_id != g.tenant {
            return Err(err(ErrorCode::NotFound, "unknown collection"));
        }
        let s = g.active_session(session_id, req.fence)?;
        let origin = s.origin;
        let has_reads = {
            let o = &g.sessions[&origin];
            !o.windows.is_empty()
        };
        if has_reads {
            return Err(err(
                ErrorCode::RecoveryRequired,
                "a read happened; recovery required",
            ));
        }
        if let Some(s) = g.sessions.get_mut(session_id) {
            s.status = Status::Aborted;
        }
        g.transcript.push(TranscriptEvent::Abort);
        if fault == Some(FaultAction::DropResponse) {
            return Err(unavailable());
        }
        Ok(())
    }

    async fn abandon(
        &self,
        req: &AbandonSessionRequest,
    ) -> Result<AbandonSessionResponse, SecError> {
        let mut g = self.lock();
        let fault = FakeServer::take_fault(&mut g, FaultPoint::Abandon);
        if fault == Some(FaultAction::FailBefore) {
            return Err(unavailable());
        }
        let resp = g.abandon(req)?;
        if fault == Some(FaultAction::DropResponse) {
            return Err(unavailable());
        }
        Ok(resp)
    }

    async fn get_operation(&self, request_id: &RequestId) -> Result<OperationView, SecError> {
        let mut g = self.lock();
        let fault = FakeServer::take_fault(&mut g, FaultPoint::GetOperation);
        if fault.is_some() {
            return Err(unavailable());
        }
        g.ops
            .get(request_id)
            .map(|o| o.view(request_id))
            .ok_or(err(ErrorCode::NotFound, "unknown operation"))
    }

    async fn ack(&self, request_id: &RequestId, req: &AckRequest) -> Result<(), SecError> {
        let mut g = self.lock();
        let fault = FakeServer::take_fault(&mut g, FaultPoint::Ack);
        if fault == Some(FaultAction::FailBefore) {
            return Err(unavailable());
        }
        if req.tenant_id != g.tenant || req.collection_id != g.manifest.collection_id {
            return Err(err(ErrorCode::NotFound, "unknown collection"));
        }
        let op = g
            .ops
            .get_mut(request_id)
            .ok_or(err(ErrorCode::NotFound, "unknown operation"))?;
        if op.request_digest != req.request_digest
            || op.receipt.receipt.checkpoint_commitment != req.checkpoint_commitment
        {
            return Err(err(
                ErrorCode::InvalidArgument,
                "ack does not match the receipt",
            ));
        }
        op.acked = true;
        g.transcript.push(TranscriptEvent::Ack);
        if fault == Some(FaultAction::DropResponse) {
            return Err(unavailable());
        }
        Ok(())
    }
}
