//! The single command layer (spec §10–§11). REST and gRPC decode their input into a
//! [`Command`] and call [`execute`]; nothing else interprets request DTOs.
//!
//! Flow of a collection command:
//!
//! 1. the transport authenticated the caller ([`crate::auth`]) and enforced the size limit;
//! 2. the target collection is loaded **under the principal's tenant** and verified
//!    ([`sec_policy::CollectionContext::verify`]); another tenant's collection is simply absent;
//! 3. idempotency: an exact retry of a committed write returns the stored signed receipt (even
//!    after its request expired); the same request id with a different digest is
//!    `REPLAY_CONFLICT` (spec §11);
//! 4. [`sec_policy::validate`] turns the command into an execution plan;
//! 5. the plan is executed against the state store, the sealer, Qdrant or the CKKS backend;
//! 6. an audit event records operation, subject, tenant, result code and a duration bucket.

pub(crate) mod collections;
mod export;
pub(crate) mod filter;
mod keys;
mod operations;
pub(crate) mod private;
mod records;
mod search;

use std::time::Instant;

use sec_policy::{CollectionContext, ExecutionPlan, Principal};
use sec_protocol::capability::{self, Support};
use sec_protocol::ids::{CollectionId, ExportId, RequestId};
use sec_protocol::manifest::Limits;
use sec_protocol::profile::{Distance, Operation, Profile};
use sec_protocol::request::OperationView;
use sec_protocol::wire::{
    CapabilitiesResponse, CollectionView, ExportPageRequest, ExportPageResponse, ExportResponse,
    FinishExportRequest, GetRecordsResponse, SearchBatchResponse, SearchResponse, WriteResponse,
};
use sec_protocol::{Digest32, ErrorCode, SecError};
use serde::Serialize;

use sec_state::ExportRequestKey;

use crate::app::AppState;
use crate::audit::PendingAudit;

pub use export::{
    ExportStatusView, ImportView, content_digest as export_content_digest,
    item_digest as export_item_digest,
};
pub use keys::RotateKeyView;
pub use private::AbortView;

/// Service commands: the policy commands of `sec-policy` plus service-level reads.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// `GET /sec/v1/capabilities`.
    Capabilities,
    /// `GET /sec/v1/ckks/{context_digest}/public`: public crypto context and key of a configured
    /// CKKS context (client-side encryption).
    CkksPublic { context_digest: Digest32 },
    /// `GET /sec/v1/exports/{export_id}?collection_id=`.
    GetExport {
        collection_id: CollectionId,
        export_id: ExportId,
    },
    /// `POST /sec/v1/exports/{export_id}/page`.
    ExportPage {
        export_id: ExportId,
        request: ExportPageRequest,
    },
    /// `POST /sec/v1/exports/{export_id}/finish`.
    FinishExport {
        export_id: ExportId,
        request: FinishExportRequest,
    },
    /// Everything validated by `sec_policy::validate`.
    Policy(sec_policy::Command),
}

impl Command {
    /// Audit-safe operation name.
    pub fn name(&self) -> &'static str {
        match self {
            Command::Capabilities => "capabilities",
            Command::CkksPublic { .. } => "ckks_public",
            Command::GetExport { .. } => "get_export",
            Command::ExportPage { .. } => "export_page",
            Command::FinishExport { .. } => "finish_export",
            Command::Policy(c) => c.operation().as_str(),
        }
    }
}

pub use sec_protocol::views::{CkksPublicView, DeletedView, ManagedKeyInfo};

/// `GET /capabilities`: the protocol capability response plus the managed key ids this
/// deployment serves.
#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesView {
    #[serde(flatten)]
    pub capabilities: CapabilitiesResponse,
    pub managed_keys: Vec<ManagedKeyInfo>,
}

/// Result of a command, serialized as the response body.
#[derive(Debug, Serialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum CommandOutput {
    Capabilities(CapabilitiesView),
    CkksPublic(CkksPublicView),
    Collection(CollectionView),
    Deleted(DeletedView),
    Write(WriteResponse),
    Records(GetRecordsResponse),
    Search(SearchResponse),
    SearchBatch(SearchBatchResponse),
    Operation(OperationView),
    Export(ExportResponse),
    ExportPage(ExportPageResponse),
    ExportStatus(ExportStatusView),
    Import(ImportView),
    RotateKey(RotateKeyView),
    /// `POST .../private/sessions`: the session grant signed by the service authority.
    SessionGrant(sec_protocol::wire::SignedSessionGrant),
    /// `POST .../private/abandon`.
    Abandon(sec_protocol::wire::AbandonSessionResponse),
    /// `POST .../private/sessions/{id}/read`.
    ReadWindow(sec_protocol::wire::ReadWindowResponse),
    /// `POST .../private/sessions/{id}/stage`.
    Staged(sec_protocol::wire::StageBucketsResponse),
    /// `POST .../private/sessions/{id}/abort`.
    Aborted(private::AbortView),
}

/// Per-request execution context.
pub(crate) struct Exec<'a> {
    pub state: &'a AppState,
    pub principal: &'a Principal,
    pub now_ms: u64,
    /// Static audit marker set by an executor (e.g. `managed_decrypt`).
    pub detail: Option<&'static str>,
}

/// Execute one authenticated command and record its audit event.
pub async fn execute(
    state: &AppState,
    principal: &Principal,
    command: Command,
) -> Result<CommandOutput, SecError> {
    let now_ms = state.clock.now_ms();
    // Written however the request ends: a request cut off by `limits.request_timeout_ms` (or
    // by a client disconnect) drops this future, and the guard then records
    // `OUTCOME_PENDING`.
    let audit = PendingAudit::new(
        &state.audit,
        now_ms,
        command.name(),
        &principal.subject,
        principal.tenant_id.as_str(),
        Instant::now(),
    );
    let mut exec = Exec {
        state,
        principal,
        now_ms,
        detail: None,
    };
    let result = run(&mut exec, command).await;
    let result = result.map_err(public_error);
    let code = match &result {
        Ok(_) => "OK",
        Err(e) => e.code.as_str(),
    };
    audit.finish(code, exec.detail);
    result
}

/// Internal errors never carry details to the client.
fn public_error(e: SecError) -> SecError {
    if e.code == ErrorCode::Internal {
        SecError::internal()
    } else {
        e
    }
}

async fn run(x: &mut Exec<'_>, command: Command) -> Result<CommandOutput, SecError> {
    match command {
        Command::Capabilities => {
            let mut view = capabilities(x.state);
            view.capabilities.ckks_profiles = x.state.ckks.profiles_for(&x.principal.tenant_id);
            Ok(CommandOutput::Capabilities(view))
        }
        Command::CkksPublic { context_digest } => {
            if !x.state.ckks.allows(&context_digest, &x.principal.tenant_id) {
                return Err(SecError::new(
                    ErrorCode::ContextMismatch,
                    "no configured CKKS worker serves this context",
                ));
            }
            let p = x.state.ckks.public_material(&context_digest).await?;
            Ok(CommandOutput::CkksPublic(CkksPublicView {
                context_digest,
                crypto_context: p.crypto_context.clone(),
                public_key: p.public_key.clone(),
            }))
        }
        Command::GetExport {
            collection_id,
            export_id,
        } => export::get_export(x, collection_id, export_id).await,
        Command::ExportPage { export_id, request } => export::page(x, export_id, request).await,
        Command::FinishExport { export_id, request } => export::finish(x, export_id, request).await,
        Command::Policy(cmd) => run_policy(x, cmd).await,
    }
}

pub fn capabilities(state: &AppState) -> CapabilitiesView {
    CapabilitiesView {
        capabilities: CapabilitiesResponse {
            api_version: sec_protocol::API_VERSION.to_owned(),
            schema_version: sec_protocol::SCHEMA_VERSION,
            worker_protocol_version: sec_ckks::protocol::PROTOCOL_VERSION,
            profiles: Profile::ALL.to_vec(),
            distances: Distance::ALL.to_vec(),
            default_limits: Limits::default(),
            authority_key: state.authority.key_ref().clone(),
            capabilities: capability::all_rows(),
            ckks_profiles: state.ckks.profiles(),
        },
        managed_keys: state
            .keyring
            .entries()
            .into_iter()
            .map(|(key_id, key_epoch)| ManagedKeyInfo { key_id, key_epoch })
            .collect(),
    }
}

/// Collection the command addresses, including the one a create/import would produce.
fn lookup_target(cmd: &sec_policy::Command) -> Option<CollectionId> {
    match cmd {
        sec_policy::Command::CreateCollection(r) => Some(r.manifest.collection_id),
        sec_policy::Command::Import(r) => Some(r.manifest.collection_id),
        other => other.target_collection(),
    }
}

/// Load a collection under the principal's tenant. Deleted and foreign collections are `None`.
pub(crate) async fn load_view(
    x: &Exec<'_>,
    collection: &CollectionId,
) -> Result<Option<CollectionView>, SecError> {
    match x
        .state
        .store
        .get_collection(&x.principal.tenant_id, collection)
        .await
    {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.code == ErrorCode::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn verify_view(
    x: &Exec<'_>,
    view: CollectionView,
) -> Result<CollectionContext, SecError> {
    let cfg = x.state.policy_config(x.now_ms);
    // Protected paths are never stored as public fields: the write path rejects public fields
    // outside the manifest allowlist, so the allowlist alone bounds filters.
    CollectionContext::verify(view.manifest, view.head, view.status, Vec::new(), &cfg)
}

/// Capability and permission pre-check for the idempotency fast path (the same rules
/// `validate` applies first; a retry must not bypass them).
fn precheck(principal: &Principal, profile: Profile, ops: &[Operation]) -> Result<(), SecError> {
    for op in ops {
        if let Support::Unsupported { reason } = capability::support(profile, *op) {
            return Err(SecError::unsupported(reason));
        }
    }
    for op in ops {
        if let Some(p) = capability::permission(*op)
            && !principal.has(p)
        {
            return Err(SecError::new(
                ErrorCode::PermissionDenied,
                "missing permission",
            ));
        }
    }
    Ok(())
}

async fn run_policy(x: &mut Exec<'_>, cmd: sec_policy::Command) -> Result<CommandOutput, SecError> {
    let view = match lookup_target(&cmd) {
        Some(id) => load_view(x, &id).await?,
        None => None,
    };
    // A deleted collection is invisible, but an exact retry of the delete that removed it is
    // answered again (and resumes dropping its projections).
    if view.is_none()
        && let sec_policy::Command::DeleteCollection {
            collection_id,
            request_id,
        } = &cmd
    {
        return collections::delete_retry(x, *collection_id, request_id).await;
    }
    let creating = matches!(
        cmd,
        sec_policy::Command::CreateCollection(_) | sec_policy::Command::Import(_)
    );
    // Idempotent create/import: the same manifest again returns (or resumes) the collection.
    if creating && let Some(v) = &view {
        let same = match &cmd {
            sec_policy::Command::CreateCollection(r) => v.manifest.manifest == r.manifest,
            sec_policy::Command::Import(r) => v.manifest.manifest == r.manifest,
            _ => false,
        };
        if same {
            precheck(x.principal, v.manifest.manifest.profile, &cmd.operations())?;
            if let sec_policy::Command::CreateCollection(_) = cmd {
                return Ok(CommandOutput::Collection(v.clone()));
            }
        }
    }
    // Only the import request that created the collection may resume it (same manifest and
    // same request id); anything else is a create over an existing collection.
    let resume_import = match (&cmd, &view) {
        (sec_policy::Command::Import(r), Some(v)) if v.manifest.manifest == r.manifest => {
            let meta = x
                .state
                .store
                .get_collection_meta(&x.principal.tenant_id, &r.manifest.collection_id)
                .await?;
            meta.origin_request_id.as_ref() == Some(&r.request_id)
        }
        _ => false,
    };
    let ctx = match view {
        Some(v) if !resume_import => Some(verify_view(x, v)?),
        _ => None,
    };

    // Idempotency (spec §11): resolve retries before validation.
    if let (Some(c), Some(key)) = (&ctx, cmd.idempotency_key()) {
        let (request_id, digest) = key?;
        if let Some(t) = cmd.request_tenant()
            && t != &x.principal.tenant_id
        {
            return Err(SecError::new(
                ErrorCode::PermissionDenied,
                "request names a different tenant",
            ));
        }
        precheck(x.principal, c.profile(), &cmd.operations())?;
        if let Some(out) = replay(x, c.collection_id(), &request_id, &digest).await? {
            return Ok(out);
        }
    }
    let nonce = request_nonce(&cmd);
    if let (Some((coll, nonce, expires)), Some(Ok((_, digest)))) = (nonce, cmd.idempotency_key()) {
        let key = crate::app::NonceKey(x.principal.tenant_id.clone(), coll, nonce);
        let until = nonce_retention(x, expires);
        let cfg = x.state.policy_config(x.now_ms);
        // The nonce is reserved only for a request that passed scope, permission, existence
        // and lifetime validation: a refused request never occupies a cache slot.
        let plan = sec_policy::validate(x.principal, cmd, ctx.as_ref(), &cfg)?;
        x.state
            .replay
            .lock()
            .map_err(|_| SecError::internal())?
            .reserve(key, digest, until, x.now_ms)?;
        let out = dispatch(x, plan, ctx.as_ref(), resume_import).await?;
        check_response_size(&out, ctx.as_ref())?;
        return Ok(out);
    }
    let cfg = x.state.policy_config(x.now_ms);
    let plan = sec_policy::validate(x.principal, cmd, ctx.as_ref(), &cfg)?;
    let out = dispatch(x, plan, ctx.as_ref(), resume_import).await?;
    check_response_size(&out, ctx.as_ref())?;
    Ok(out)
}

/// The manifest's `max_response_bytes` bounds every response that carries collection data
/// (records, search hits, read windows, exports): a larger one is `LIMIT_EXCEEDED`.
fn check_response_size(
    out: &CommandOutput,
    ctx: Option<&CollectionContext>,
) -> Result<(), SecError> {
    let Some(c) = ctx else { return Ok(()) };
    let bulky = matches!(
        out,
        CommandOutput::Records(_)
            | CommandOutput::Search(_)
            | CommandOutput::SearchBatch(_)
            | CommandOutput::Export(_)
            | CommandOutput::ReadWindow(_)
    );
    if !bulky {
        return Ok(());
    }
    let limit = c.manifest().limits.max_response_bytes as usize;
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, out).map_err(|_| SecError::internal())?;
    if counter.0 > limit {
        return Err(SecError::new(
            ErrorCode::LimitExceeded,
            "response exceeds the collection's max_response_bytes",
        ));
    }
    Ok(())
}

/// Counts serialized bytes without buffering them.
pub(super) struct ByteCounter(pub(super) usize);

/// Serialized JSON size of `v`, without buffering it.
pub(super) fn json_size<T: serde::Serialize + ?Sized>(v: &T) -> Result<usize, SecError> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, v).map_err(|_| SecError::internal())?;
    Ok(counter.0)
}

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Until when the nonce of a request that expires at `expires_ms` must be remembered. Bounded
/// by the policy's request lifetime check (`validate` refuses later expiries).
pub(super) fn nonce_retention(x: &Exec<'_>, expires_ms: u64) -> u64 {
    let policy = &x.state.config.policy;
    expires_ms
        .min(x.now_ms.saturating_add(policy.max_request_ttl_ms))
        .saturating_add(policy.max_clock_skew_ms)
}

fn request_nonce(cmd: &sec_policy::Command) -> Option<(CollectionId, [u8; 16], u64)> {
    match cmd {
        sec_policy::Command::WriteRecords { request, .. } => Some((
            request.meta.collection_id,
            request.meta.request_nonce.0,
            request.meta.expires_at_unix_ms,
        )),
        sec_policy::Command::DeleteRecords { request, .. } => Some((
            request.meta.collection_id,
            request.meta.request_nonce.0,
            request.meta.expires_at_unix_ms,
        )),
        _ => None,
    }
}

/// Stored outcome of an earlier execution of `request_id`, if any.
async fn replay(
    x: &Exec<'_>,
    collection: CollectionId,
    request_id: &RequestId,
    digest: &Digest32,
) -> Result<Option<CommandOutput>, SecError> {
    let Some(op) = x
        .state
        .store
        .get_operation(&x.principal.tenant_id, &collection, request_id)
        .await?
    else {
        return Ok(None);
    };
    if &op.request_digest != digest {
        return Err(SecError::new(
            ErrorCode::ReplayConflict,
            "request id was already used with a different request",
        ));
    }
    match (op.status, op.receipt) {
        (sec_protocol::request::OperationStatus::Committed, Some(receipt)) => {
            Ok(Some(CommandOutput::Write(WriteResponse { receipt })))
        }
        (sec_protocol::request::OperationStatus::Prepared, _) => Err(SecError::new(
            ErrorCode::OutcomePending,
            "the request is still being committed",
        )),
        _ => Err(SecError::new(
            ErrorCode::ReplayConflict,
            "request id was already used",
        )),
    }
}

async fn dispatch(
    x: &mut Exec<'_>,
    plan: ExecutionPlan,
    ctx: Option<&CollectionContext>,
    resume_import: bool,
) -> Result<CommandOutput, SecError> {
    let need = || ctx.ok_or_else(SecError::internal);
    match plan {
        ExecutionPlan::CreateCollection(p) => collections::create(x, p).await,
        ExecutionPlan::GetManifest { collection_id } => {
            collections::get_manifest(x, collection_id).await
        }
        ExecutionPlan::DeleteCollection {
            collection_id,
            request_id,
        } => {
            need()?;
            collections::delete(x, collection_id, &request_id).await
        }
        ExecutionPlan::WriteManaged(p) => records::write_managed(x, need()?, p).await,
        ExecutionPlan::WriteTrustedCkks(p) => records::write_trusted(x, need()?, p).await,
        ExecutionPlan::WriteClientCkks(p) => records::write_client(x, need()?, p).await,
        ExecutionPlan::DeleteRecords(p) => records::delete(x, need()?, p).await,
        ExecutionPlan::GetRecords {
            collection_id: _,
            ids,
            revision,
            decrypt,
        } => records::get(x, need()?, ids, revision, decrypt).await,
        ExecutionPlan::SearchManaged(p) => search::managed(x, need()?, p).await,
        ExecutionPlan::SearchTrustedCkks(p) => search::trusted(x, need()?, p).await,
        ExecutionPlan::SearchTrustedCkksBatch(p) => search::trusted_batch(x, need()?, p).await,
        p @ (ExecutionPlan::PrivateOpen(_)
        | ExecutionPlan::PrivateRead(_)
        | ExecutionPlan::PrivateStage(_)
        | ExecutionPlan::PrivateCommit(_)
        | ExecutionPlan::PrivateAbort { .. }
        | ExecutionPlan::PrivateAbandon(_)) => private::execute(x, need()?, p).await,
        ExecutionPlan::GetOperation {
            tenant_id,
            collection_id,
            request_id,
        } => operations::get(x, tenant_id, collection_id, request_id).await,
        ExecutionPlan::Ack {
            tenant_id,
            collection_id,
            request_id,
            request_digest,
            checkpoint_commitment,
        } => {
            operations::ack(
                x,
                tenant_id,
                collection_id,
                request_id,
                request_digest,
                checkpoint_commitment,
            )
            .await
        }
        ExecutionPlan::CreateExport {
            collection_id: _,
            request_id,
            request_digest,
            revision,
            paged,
            content,
        } => {
            let request = ExportRequestKey {
                request_id,
                request_digest,
                join: paged,
            };
            export::create(x, need()?, request, revision, content).await
        }
        ExecutionPlan::Import(p) => export::import(x, p, resume_import).await,
        ExecutionPlan::RotateWrappingKey {
            collection_id: _,
            request_id,
        } => keys::rotate(x, need()?, request_id).await,
    }
}

/// Deterministic sub-request digest for service-generated writes (import batches, key
/// rotation). Binds the purpose, the parent request id, the batch number and the affected ids;
/// never plaintext.
pub fn sub_request_digest(
    purpose: &str,
    parent: &RequestId,
    batch: u64,
    anchor: &Digest32,
    ids: &[&sec_protocol::ids::LogicalId],
) -> Digest32 {
    let mut w = sec_protocol::canonical::CanonicalWriter::new(sec_protocol::domains::REQUEST);
    w.str("qdrant-sec/v2/service-sub-request")
        .str(purpose)
        .str(parent.as_str())
        .u64(batch)
        .digest(anchor)
        .list(ids.iter(), |w, id| {
            w.str(id.as_str());
        });
    w.digest_sha256()
}

/// Derived request id `{parent}.{suffix}`; the parent must leave room for the suffix.
pub fn sub_request_id(parent: &RequestId, suffix: &str) -> Result<RequestId, SecError> {
    RequestId::new(format!("{}.{}", parent.as_str(), suffix))
        .map_err(|_| SecError::invalid("request id is too long to derive batch request ids"))
}

/// Store a collection signed elsewhere (admin reincarnation).
pub async fn store_collection_for_admin(
    state: &AppState,
    signed: sec_protocol::manifest::SignedManifest,
    now_ms: u64,
) -> Result<CollectionView, SecError> {
    collections::store_collection(state, signed, None, now_ms).await
}
