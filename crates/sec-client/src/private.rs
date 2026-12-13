//! Private ANN collections (spec §13–§15, design doc §12).
//!
//! - [`HttpPrivateTransport`]: the `sec-private-index` [`PrivateTransport`] over the REST
//!   routes of one collection. Every request is serialized once; retries resend the same
//!   bytes (see [`SecClient::send`]).
//! - [`PrivateCollection`]: the owner-side collection. It owns the checkpoint/journal
//!   directory, finishes an interrupted operation automatically when opened, refuses new
//!   operations while a recovery is incomplete and returns search results only after the
//!   receipt was verified, the new checkpoint promoted and the operation acknowledged
//!   (spec §13.3 (6)). When opened it also compares the local checkpoint with the service's
//!   signed head: a server that is ahead of the checkpoint (stale client, e.g. a restored old
//!   copy of the state directory) is refused with `STALE_REVISION`; a server that is behind
//!   or forked is refused with `INTEGRITY_VIOLATION` (spec §15, last paragraph).

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use sec_private_index::client::{BulkRecord, ClientConfig, PrivateIndexClient, RecoveryOutcome};
use sec_private_index::transport::PrivateTransport;
use sec_protocol::ids::{CollectionId, LogicalId, RequestId, SessionId};
use sec_protocol::manifest::SignedManifest;
use sec_protocol::profile::PayloadProtection;
use sec_protocol::request::{OperationView, SignedReceipt};
use sec_protocol::wire::{
    AbandonSessionRequest, AbandonSessionResponse, AbortSessionRequest, AckRequest, CollectionView,
    CreateCollectionRequest, OpenSessionRequest, PrivateCommitRequest, ReadWindowRequest,
    ReadWindowResponse, SignedSessionGrant, StageBucketsRequest, StageBucketsResponse,
};
use sec_protocol::{ErrorCode, SecError};

use crate::budget::NonceBudgetStore;
use crate::client::SecClient;
use crate::error::{Result, err, integrity, invalid, io, json};
use crate::keys::{OwnerKeys, read_bounded, write_private_file};
use crate::meta::new_request_id;
use crate::payload::PayloadSealer;

/// Pinned copy of the owner-signed manifest inside the state directory.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Nonce budget file used when the owner keys were not loaded from a file.
pub const LOCAL_BUDGET_FILE: &str = "payload.nonce-budget";

const MAX_MANIFEST_FILE: u64 = 1 << 20;

// ---------------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------------

/// [`PrivateTransport`] over the `/sec/v1` REST routes of one collection.
#[derive(Clone, Debug)]
pub struct HttpPrivateTransport {
    client: SecClient,
    collection_id: CollectionId,
}

impl HttpPrivateTransport {
    pub fn new(client: SecClient, collection_id: CollectionId) -> Self {
        HttpPrivateTransport {
            client,
            collection_id,
        }
    }

    pub fn client(&self) -> &SecClient {
        &self.client
    }

    pub fn collection_id(&self) -> &CollectionId {
        &self.collection_id
    }
}

#[async_trait]
impl PrivateTransport for HttpPrivateTransport {
    async fn open_session(&self, req: &OpenSessionRequest) -> Result<SignedSessionGrant, SecError> {
        self.client
            .open_private_session(&self.collection_id, req)
            .await
    }

    async fn read_window(&self, req: &ReadWindowRequest) -> Result<ReadWindowResponse, SecError> {
        self.client
            .read_private_window(&self.collection_id, req)
            .await
    }

    async fn stage_buckets(
        &self,
        req: &StageBucketsRequest,
    ) -> Result<StageBucketsResponse, SecError> {
        self.client
            .stage_private_buckets(&self.collection_id, req)
            .await
    }

    async fn commit(&self, req: &PrivateCommitRequest) -> Result<SignedReceipt, SecError> {
        self.client.commit_private(&self.collection_id, req).await
    }

    async fn abort_session(
        &self,
        session_id: &SessionId,
        req: &AbortSessionRequest,
    ) -> Result<(), SecError> {
        self.client
            .abort_private_session(&self.collection_id, session_id, req)
            .await
    }

    async fn abandon(
        &self,
        req: &AbandonSessionRequest,
    ) -> Result<AbandonSessionResponse, SecError> {
        self.client
            .abandon_private_operations(&self.collection_id, req)
            .await
    }

    async fn get_operation(&self, request_id: &RequestId) -> Result<OperationView, SecError> {
        self.client
            .get_operation(request_id, Some(&self.collection_id))
            .await
    }

    async fn ack(&self, request_id: &RequestId, req: &AckRequest) -> Result<(), SecError> {
        self.client.ack_operation(request_id, req).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------------------------

/// Local configuration of a [`PrivateCollection`].
#[derive(Debug, Clone)]
pub struct PrivateCollectionConfig {
    /// Owner-controlled directory for the checkpoint, the journal and the pinned manifest.
    pub state_dir: PathBuf,
    /// Requested session lease (the service clamps it to its policy).
    pub session_ttl_ms: u64,
    /// Writebacks with more buckets than this are staged in chunks before the commit.
    pub stage_chunk_buckets: usize,
    /// Most bucket ciphertext bytes in one stage request or inline commit (base64 adds 4/3:
    /// keep it at most about 60% of the service's `limits.max_request_bytes`).
    pub stage_chunk_bytes: usize,
}

impl PrivateCollectionConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        PrivateCollectionConfig {
            state_dir: state_dir.into(),
            session_ttl_ms: 60_000,
            stage_chunk_buckets: 256,
            stage_chunk_bytes: 16 << 20,
        }
    }
}

/// One record of a bulk build. `payload` is plaintext; it is sealed with the client payload
/// key before it leaves the process.
#[derive(Clone)]
pub struct PrivateRecord {
    pub logical_id: LogicalId,
    pub vector: Vec<f32>,
    pub payload: Option<Vec<u8>>,
}

impl fmt::Debug for PrivateRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateRecord").finish_non_exhaustive()
    }
}

/// One search hit with the decrypted payload.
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

/// Result of finishing an interrupted operation.
#[derive(Debug, Clone, PartialEq)]
pub enum PrivateRecovery {
    /// Nothing was pending.
    Clean,
    /// An operation without any read was abandoned.
    Aborted { request_id: RequestId },
    /// The interrupted operation was completed; `hits` are the results of a completed search
    /// (empty for a bulk build).
    Completed {
        request_id: RequestId,
        hits: Vec<PrivateHit>,
    },
    /// The positions an abandoned operation revealed were re-randomized (RECOVERY §7.2).
    Refreshed { request_id: RequestId },
}

/// Owner-side private ANN collection.
pub struct PrivateCollection {
    client: SecClient,
    keys: Arc<OwnerKeys>,
    manifest: SignedManifest,
    engine: PrivateIndexClient<HttpPrivateTransport>,
    budget: Option<NonceBudgetStore>,
    recovered: Option<PrivateRecovery>,
}

impl fmt::Debug for PrivateCollection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateCollection")
            .field("collection_id", &self.manifest.manifest.collection_id)
            .field("recovery_pending", &self.recovery_pending())
            .finish_non_exhaustive()
    }
}

/// Errors after which the collection still opens with the operation journaled: a recovery
/// may succeed later, or (limit and budget errors, which every deterministic retry repeats)
/// the owner resolves it with [`PrivateCollection::abandon_unresolved`].
fn recovery_retryable(e: &SecError) -> bool {
    matches!(
        e.code,
        ErrorCode::Unavailable
            | ErrorCode::OutcomePending
            | ErrorCode::LeaseFenced
            | ErrorCode::RecoveryRequired
            | ErrorCode::LimitExceeded
            | ErrorCode::BudgetExceeded
            | ErrorCode::Internal
    )
}

impl PrivateCollection {
    /// Create the collection on the service (`manifest` must be signed by `keys`) and open it.
    pub async fn create(
        client: SecClient,
        keys: Arc<OwnerKeys>,
        manifest: SignedManifest,
        cfg: PrivateCollectionConfig,
    ) -> Result<Self> {
        let verifier = client.verifier().await?;
        verifier.verify_owner_manifest(&manifest, &keys.signing_key_ref())?;
        if !manifest.manifest.profile.is_private() {
            return Err(err(ErrorCode::PolicyMismatch, "not a private collection"));
        }
        let req = CreateCollectionRequest {
            request_id: new_request_id("create")?,
            manifest: manifest.manifest.clone(),
            owner_signature: Some(manifest.signature.clone()),
        };
        let view = client.create_collection(&req).await?;
        Self::open(client, keys, view.manifest.manifest.collection_id, cfg).await
    }

    /// Open an existing collection: verify and pin the manifest, load the local state, finish
    /// an interrupted operation and compare the local checkpoint with the service head.
    ///
    /// If the interrupted operation cannot be finished yet (service unavailable, original
    /// session still leased), the collection is returned with
    /// [`Self::recovery_pending`] set; every new operation retries the recovery first and is
    /// refused with `RECOVERY_REQUIRED` while it does not succeed.
    pub async fn open(
        client: SecClient,
        keys: Arc<OwnerKeys>,
        collection_id: CollectionId,
        cfg: PrivateCollectionConfig,
    ) -> Result<Self> {
        let verifier = client.verifier().await?;
        let view = client.get_collection(&collection_id).await?;
        let manifest = view.manifest.clone();
        verifier.verify_owner_manifest(&manifest, &keys.signing_key_ref())?;
        if !manifest.manifest.profile.is_private() {
            return Err(err(ErrorCode::PolicyMismatch, "not a private collection"));
        }
        fs_err::create_dir_all(&cfg.state_dir).map_err(io)?;
        pin_manifest(&cfg.state_dir, &manifest)?;

        let budget = if manifest.manifest.payload_protection == PayloadProtection::ClientAead {
            Some(match keys.path() {
                Some(p) => NonceBudgetStore::next_to(p),
                None => NonceBudgetStore::at(cfg.state_dir.join(LOCAL_BUDGET_FILE)),
            })
        } else {
            None
        };

        let engine_cfg = ClientConfig {
            tenant_id: manifest.manifest.tenant_id.clone(),
            manifest: manifest.clone(),
            service_key: verifier.authority().clone(),
            state_dir: cfg.state_dir.clone(),
            session_ttl_ms: cfg.session_ttl_ms,
            stage_chunk_buckets: cfg.stage_chunk_buckets,
            stage_chunk_bytes: cfg.stage_chunk_bytes,
        };
        let transport = HttpPrivateTransport::new(client.clone(), collection_id);
        let engine = PrivateIndexClient::open(engine_cfg, keys.private_index_secrets(), transport)?;
        let mut pc = PrivateCollection {
            client,
            keys,
            manifest,
            engine,
            budget,
            recovered: None,
        };
        if pc.engine.needs_recovery() {
            match pc.recover().await {
                Ok(r) => pc.recovered = Some(r),
                Err(e) if recovery_retryable(&e) => {
                    tracing::warn!(code = ?e.code, "private recovery deferred");
                    return Ok(pc);
                }
                Err(e) => return Err(e),
            }
        }
        pc.check_head(None).await?;
        Ok(pc)
    }

    pub fn collection_id(&self) -> &CollectionId {
        &self.manifest.manifest.collection_id
    }

    pub fn manifest(&self) -> &SignedManifest {
        &self.manifest
    }

    pub fn client(&self) -> &SecClient {
        &self.client
    }

    /// The underlying engine (statistics, promoted state).
    pub fn index(&self) -> &PrivateIndexClient<HttpPrivateTransport> {
        &self.engine
    }

    /// Mutable engine access (tests: fixed operation seeds).
    pub fn index_mut(&mut self) -> &mut PrivateIndexClient<HttpPrivateTransport> {
        &mut self.engine
    }

    /// True while an interrupted operation still has to be finished.
    pub fn recovery_pending(&self) -> bool {
        self.engine.needs_recovery()
    }

    /// Outcome of the automatic recovery done by [`Self::open`] (taken once).
    pub fn take_recovered(&mut self) -> Option<PrivateRecovery> {
        self.recovered.take()
    }

    /// Access revision of the promoted checkpoint (`None` before the bulk build).
    pub fn access_revision(&self) -> Option<u64> {
        self.engine.state().map(|s| s.access_revision)
    }

    /// Finish (or, before any read, abandon) the journaled operation.
    pub async fn recover(&mut self) -> Result<PrivateRecovery> {
        match self.engine.recover().await? {
            RecoveryOutcome::Clean => Ok(PrivateRecovery::Clean),
            RecoveryOutcome::Aborted { request_id } => Ok(PrivateRecovery::Aborted { request_id }),
            RecoveryOutcome::Completed { request_id, hits } => Ok(PrivateRecovery::Completed {
                request_id,
                hits: self.open_hits(hits)?,
            }),
            RecoveryOutcome::Refreshed { request_id } => {
                Ok(PrivateRecovery::Refreshed { request_id })
            }
        }
    }

    /// Abandon every unresolved private operation on the service at this checkpoint's
    /// revision, then re-randomize every position those operations revealed (RECOVERY §7).
    ///
    /// For an operation that cannot be finished: its journal was lost (another machine,
    /// deleted state), or every deterministic retry of it fails the same way (for example a
    /// writeback over the manifest limit). A journaled operation of this client is recovered
    /// first; only if that fails with a non-transient error is it abandoned (an operation the
    /// service may have committed never is). The owner signs the abandon; the service answers
    /// with the windows the abandoned operations recorded, and refreshes (search-shaped
    /// sessions without results, as many as the writeback limit needs) give every block behind
    /// those leaves a fresh uniform position before the next search. The revealed transcript
    /// itself stays observed by the service, but later queries are no longer linked to it.
    ///
    /// The replay inside this call needs the operation's earlier sessions to be gone (else
    /// `LEASE_FENCED`, and nothing is abandoned); the recovery session it leaves open is
    /// abandoned together with the operation. Once the abandon is journaled, a retry sends it
    /// without another replay.
    pub async fn abandon_unresolved(&mut self) -> Result<AbandonSessionResponse> {
        let r = self.engine.abandon_unresolved().await?;
        self.recovered = None;
        Ok(r)
    }

    async fn ensure_recovered(&mut self) -> Result<()> {
        if !self.engine.needs_recovery() {
            return Ok(());
        }
        match self.recover().await {
            Ok(r) => {
                self.recovered = Some(r);
                Ok(())
            }
            Err(e) if recovery_retryable(&e) => Err(SecError::new(
                ErrorCode::RecoveryRequired,
                "an interrupted operation must be recovered first",
            )),
            Err(e) => Err(e),
        }
    }

    /// Compare the promoted checkpoint with the service's signed head (stale client, rollback
    /// and fork detection). `view` may carry an already fetched collection view.
    pub async fn check_head(&self, view: Option<CollectionView>) -> Result<()> {
        if self.engine.needs_recovery() {
            return Err(err(
                ErrorCode::RecoveryRequired,
                "an interrupted operation must be recovered first",
            ));
        }
        let view = match view {
            Some(v) => {
                self.client.verifier().await?.verify_collection_view(&v)?;
                v
            }
            None => self.client.get_collection(self.collection_id()).await?,
        };
        if view.manifest != self.manifest {
            return Err(integrity(
                "service manifest differs from the pinned manifest",
            ));
        }
        let head = &view.head.head;
        match (self.engine.state(), self.engine.checkpoint_commitment()) {
            (None, _) => {
                if head.access_revision != 0 {
                    return Err(err(
                        ErrorCode::StaleRevision,
                        "service state exists but there is no local checkpoint",
                    ));
                }
            }
            (Some(state), commitment) => {
                if head.access_revision > state.access_revision {
                    return Err(err(
                        ErrorCode::StaleRevision,
                        "service state is newer than the local checkpoint",
                    ));
                }
                if head.access_revision < state.access_revision
                    || head.root_set != state.roots
                    || head.client_checkpoint_commitment != commitment
                    || head.data_generation != state.data_generation
                {
                    return Err(integrity(
                        "service state does not match the local checkpoint",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Genesis bulk build of all records. Payloads require a client-AEAD manifest.
    pub async fn bulk_build(&mut self, records: Vec<PrivateRecord>) -> Result<SignedReceipt> {
        self.ensure_recovered().await?;
        let mut bulk = Vec::with_capacity(records.len());
        let with_payload: Vec<(&LogicalId, &[u8])> = records
            .iter()
            .filter_map(|r| r.payload.as_deref().map(|p| (&r.logical_id, p)))
            .collect();
        let mut sealed = if with_payload.is_empty() {
            Vec::new()
        } else {
            self.sealer()?.seal_many(&with_payload)?
        }
        .into_iter();
        for r in records {
            let payload = match r.payload {
                Some(_) => Some(
                    sealed
                        .next()
                        .ok_or(err(ErrorCode::Internal, "sealing failed"))?
                        .to_bytes(),
                ),
                None => None,
            };
            bulk.push(BulkRecord {
                logical_id: r.logical_id,
                vector: r.vector,
                payload,
            });
        }
        self.engine.bulk_load(bulk, None).await
    }

    /// Private top-`k` search. Results are returned only after the receipt of the writeback
    /// was verified, the new checkpoint promoted and the operation acknowledged.
    pub async fn search(&mut self, query: &[f32], k: usize) -> Result<Vec<PrivateHit>> {
        if k == 0 {
            return Err(invalid("k must be positive"));
        }
        self.ensure_recovered().await?;
        let hits = self.engine.search(query, k).await?;
        self.open_hits(hits)
    }

    fn sealer(&self) -> Result<PayloadSealer<'_>> {
        let budget = self.budget.as_ref().ok_or(err(
            ErrorCode::PolicyMismatch,
            "collection does not use client payload AEAD",
        ))?;
        PayloadSealer::new(&self.keys, &self.manifest.manifest, budget)
    }

    fn open_hits(&self, hits: Vec<sec_private_index::PrivateHit>) -> Result<Vec<PrivateHit>> {
        let mut out = Vec::with_capacity(hits.len());
        let sealer = if hits.iter().any(|h| h.payload.is_some()) {
            Some(self.sealer()?)
        } else {
            None
        };
        for h in hits {
            let payload = match (&h.payload, &sealer) {
                (Some(bytes), Some(s)) => {
                    Some(s.open_bytes(&h.logical_id, bytes)?.expose().to_vec())
                }
                _ => None,
            };
            out.push(PrivateHit {
                logical_id: h.logical_id,
                score: h.score,
                payload,
            });
        }
        Ok(out)
    }
}

/// Store the manifest on first use; afterwards the service must keep serving exactly it.
fn pin_manifest(dir: &std::path::Path, manifest: &SignedManifest) -> Result<()> {
    let path = dir.join(MANIFEST_FILE);
    match fs_err::symlink_metadata(&path) {
        Ok(_) => {
            let bytes = read_bounded(&path, MAX_MANIFEST_FILE)?;
            let pinned: SignedManifest = serde_json::from_slice(&bytes).map_err(json)?;
            if &pinned != manifest {
                return Err(integrity(
                    "service manifest differs from the pinned manifest",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let bytes = serde_json::to_vec_pretty(manifest).map_err(json)?;
            write_private_file(&path, &bytes, false)
        }
        Err(e) => Err(io(e)),
    }
}
