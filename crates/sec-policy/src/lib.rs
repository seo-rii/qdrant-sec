//! qdrant-sec v2 policy: the single place where an authenticated request becomes a validated
//! execution plan (spec §10: "HTTP·gRPC 입력은 공통 ValidatedCommand로 한 번 정규화한다 …
//! 실행 계층은 원시 DTO를 다시 해석하지 않는다").
//!
//! `sec-service` turns REST/gRPC input into a [`Command`] in one function, loads the target
//! collection's verified [`CollectionContext`] (or `None` if it does not exist), and calls
//! [`validate`]. The returned [`ExecutionPlan`] carries only checked, normalized values.
//!
//! # Check order
//!
//! 1. **Scope** — the target collection must exist (`ctx = Some`), belong to the principal's
//!    tenant and not be deleted; otherwise `NOT_FOUND`. A cross-tenant probe therefore learns
//!    nothing, not even the profile (this is why scope precedes the capability check). Create
//!    and import must not find an existing collection (`ALREADY_EXISTS`).
//! 2. **Capability** — every operation of the command ([`Command::operations`]) must be
//!    supported for the profile by `sec_protocol::capability::support`
//!    (`UNSUPPORTED_CAPABILITY`), before permissions, status or the body are looked at.
//! 3. **Permission** — `sec_protocol::capability::permission` of every operation; `Import`
//!    additionally needs `restore` (`PERMISSION_DENIED`).
//! 4. **Request tenant** — a tenant named in the body must be the principal's
//!    (`PERMISSION_DENIED`).
//! 5. **Status** — `frozen` (export/migration freeze) blocks record writes and deletes,
//!    non-recovery session opens and key rotation (`UNAVAILABLE`); reads, searches, exports,
//!    operation queries, collection deletion (end of a migration) and the completion of
//!    already-open private sessions stay allowed. `recovery_required` blocks everything except
//!    `GetManifest`, `GetOperation`, `Ack`, opening a `Recovery` session,
//!    `PrivateRead`/`PrivateStage` (plan flag `require_recovery_session`: the executor must
//!    serve them only for the recovery session, since the policy cannot see the session kind)
//!    and a commit whose binding kind is `Recovery` (`RECOVERY_REQUIRED`).
//! 6. **Operation rules** — request binding, limits, vectors, fields, filters, contexts,
//!    signatures, private window shapes (see the individual plan types).
//!
//! # Idempotency and expiry contract (spec §11)
//!
//! The executor resolves retries **before** calling [`validate`]:
//!
//! 1. For commands with a protocol-defined request digest, compute
//!    [`Command::idempotency_key`] (no validation needed) and look up
//!    `(principal.tenant_id, request_id)` in the operations table.
//! 2. Same id and same digest, committed (or aborted): return the stored outcome/receipt.
//!    **No policy check runs, so an expired `expires_at_unix_ms` does not matter.** Prepared:
//!    `OUTCOME_PENDING` / continue as the operation's state machine says.
//! 3. Same id, different digest: `REPLAY_CONFLICT`.
//! 4. No record: call [`validate`]. It treats the request as a **new execution**: the request
//!    must not be expired (`expires_at + max_clock_skew > now`) and must not expire later than
//!    `now + max_request_ttl + skew` (both `INVALID_ARGUMENT`), and the policy digest must be
//!    the one in force (`POLICY_MISMATCH`).
//!
//! Replay-nonce uniqueness, `expected_revision` CAS, fences and leases are enforced by the
//! executor inside its transaction; the policy only checks presence rules and what follows
//! from monotonic head hints (`STALE_REVISION` only when certainly stale).
//!
//! # Cosine and client ciphertexts
//!
//! Plaintext vectors (managed projection, trusted CKKS ingest and queries) are checked for
//! dimension and finiteness and L2-normalized for cosine; zero vectors are rejected. For
//! client-produced CKKS ciphertexts the server **cannot verify** the dimension or that the
//! encrypted vector is normalized (spec §12.2): it checks only the context digest, the byte
//! bound and the owner signature. Callers relying on cosine semantics must normalize on the
//! client.
//!
//! # Manifest verification
//!
//! [`CollectionContext::verify`] verifies the stored manifest signature (and pins `Service`
//! authorities to this deployment's keys); [`validate`] trusts only such contexts. New manifests
//! (create/import) are verified inside [`validate`].
#![forbid(unsafe_code)]

mod checks;
mod collection;
mod command;
mod context;
mod plan;
mod private;
mod records;

use sec_crypto::sign::{CkksQueryAuthorization, verify_ckks_query};
use sec_protocol::capability::{Support, permission, support};
use sec_protocol::ids::CollectionId;
use sec_protocol::profile::{Consistency, Operation, Permission, Profile};
use sec_protocol::request::request_digest;
use sec_protocol::wire::{
    CollectionStatus, MAX_SEARCH_BATCH, SearchBatchRequest, SearchQuery, SearchRequest,
    SessionKind, public_filter_digest,
};
use sec_protocol::{ErrorCode, SecError, sha256};

pub use checks::{MAX_FILTER_DEPTH, MAX_FILTER_NODES, RevisionRule, expected_revision_rule};
pub use command::{ADVANCED_OPERATIONS, Command};
pub use context::{CollectionContext, PolicyConfig, Principal};
pub use plan::{
    CkksIngest, CkksQueryPlan, ClientCkksRecordPlan, CreateCollectionPlan, DeletePlan,
    ExecutionPlan, ExportContent, ImportPlan, ImportRecords, ManagedRecordPlan, ManifestToStore,
    OwnerRequestStamp, PrivateAbandonPlan, PrivateCommitPlan, PrivateOpenPlan, PrivateReadPlan,
    PrivateStagePlan, SearchManagedPlan, SearchTrustedCkksPlan, TrustedCkksRecordPlan, WritePlan,
};
pub use private::{HNSW_INDEX, RESULT_INDEX, oram_for, window_shape};

use crate::checks::{
    check_ckks_ciphertext, check_ckks_worker, check_filter, check_id_batch, check_limit,
    check_meta, fail, normalize_f32, normalize_f64,
};
use crate::records::{RecordsPlan, plan_records};

/// Validate an authenticated command against the capability table, the principal's
/// permissions and tenant, the collection's status and manifest, and the deployment config.
///
/// `ctx` is the verified state of [`Command::target_collection`] (`None` if no such collection
/// exists; must be `None` for create/import). See the crate docs for the check order and the
/// idempotency/expiry contract.
pub fn validate(
    principal: &Principal,
    command: Command,
    ctx: Option<&CollectionContext>,
    cfg: &PolicyConfig,
) -> Result<ExecutionPlan, SecError> {
    let ctx = resolve_scope(principal, &command, ctx)?;

    let ops = command.operations();
    if let Some(profile) = ctx
        .map(CollectionContext::profile)
        .or(command.declared_profile())
    {
        for op in &ops {
            if let Support::Unsupported { reason } = support(profile, *op) {
                return Err(SecError::unsupported(reason));
            }
        }
    }
    for op in &ops {
        if let Some(p) = permission(*op)
            && !principal.has(p)
        {
            return fail(ErrorCode::PermissionDenied, "missing permission");
        }
    }
    if matches!(command, Command::Import(_)) && !principal.has(Permission::Restore) {
        return fail(ErrorCode::PermissionDenied, "missing permission");
    }
    if let Some(tenant) = command.request_tenant()
        && tenant != &principal.tenant_id
    {
        return fail(
            ErrorCode::PermissionDenied,
            "request names a different tenant",
        );
    }
    let recovery_only = match ctx {
        Some(c) => status_gate(&command, c.status())?,
        None => false,
    };

    match command {
        Command::CreateCollection(r) => {
            let manifest = collection::plan_manifest(r.manifest, r.owner_signature, cfg)?;
            let m = manifest.manifest();
            Ok(ExecutionPlan::CreateCollection(CreateCollectionPlan {
                request_id: r.request_id,
                manifest_digest: m.manifest_digest(),
                policy_digest: m.policy_digest(),
                manifest,
            }))
        }
        Command::GetManifest { collection_id } => Ok(ExecutionPlan::GetManifest { collection_id }),
        Command::DeleteCollection {
            collection_id,
            request_id,
        } => Ok(ExecutionPlan::DeleteCollection {
            collection_id,
            request_id,
        }),
        Command::WriteRecords { request, .. } => {
            let ctx = required(ctx)?;
            check_meta(&request.meta, Operation::WriteRecords, ctx, cfg)?;
            let body = request.body_digest()?;
            let digest = request_digest(Operation::WriteRecords, &request.meta, &body);
            let manifest = ctx.manifest();
            let records = plan_records(
                manifest,
                request.records,
                ctx.protected_paths(),
                Some(manifest.limits.max_batch_records),
                cfg,
            )?;
            let incarnation_id = manifest.incarnation_id;
            let meta = request.meta;
            Ok(match records {
                RecordsPlan::Managed(records) => ExecutionPlan::WriteManaged(WritePlan {
                    meta,
                    request_digest: digest,
                    incarnation_id,
                    records,
                }),
                RecordsPlan::TrustedCkks(records) => ExecutionPlan::WriteTrustedCkks(WritePlan {
                    meta,
                    request_digest: digest,
                    incarnation_id,
                    records,
                }),
                RecordsPlan::ClientCkks(records) => ExecutionPlan::WriteClientCkks(WritePlan {
                    meta,
                    request_digest: digest,
                    incarnation_id,
                    records,
                }),
            })
        }
        Command::DeleteRecords { request, .. } => {
            let ctx = required(ctx)?;
            check_meta(&request.meta, Operation::DeleteRecords, ctx, cfg)?;
            check_id_batch(&request.ids, ctx.manifest().limits.max_batch_records)?;
            let digest = request_digest(
                Operation::DeleteRecords,
                &request.meta,
                &request.body_digest(),
            );
            Ok(ExecutionPlan::DeleteRecords(DeletePlan {
                meta: request.meta,
                request_digest: digest,
                incarnation_id: ctx.manifest().incarnation_id,
                ids: request.ids,
            }))
        }
        Command::GetRecords {
            collection_id,
            request,
        } => {
            let ctx = required(ctx)?;
            check_id_batch(&request.ids, ctx.manifest().limits.max_batch_records)?;
            Ok(ExecutionPlan::GetRecords {
                collection_id,
                ids: request.ids,
                revision: request.revision,
                decrypt: request.decrypt,
            })
        }
        Command::Search {
            collection_id,
            request,
        } => plan_search(collection_id, request, required(ctx)?, cfg),
        Command::SearchBatch {
            collection_id,
            request,
        } => plan_search_batch(collection_id, request, required(ctx)?, cfg),
        Command::Advanced { operation, .. } => {
            if command::ADVANCED_OPERATIONS.contains(&operation) {
                fail(
                    ErrorCode::UnsupportedCapability,
                    "no execution plan exists for this operation",
                )
            } else {
                fail(ErrorCode::InvalidArgument, "operation has its own command")
            }
        }
        Command::PrivateOpenSession {
            collection_id,
            request,
        } => private::plan_open(collection_id, request, required(ctx)?, cfg)
            .map(ExecutionPlan::PrivateOpen),
        Command::PrivateRead {
            collection_id,
            session_id,
            request,
        } => private::plan_read(
            collection_id,
            session_id,
            request,
            required(ctx)?,
            recovery_only,
        )
        .map(ExecutionPlan::PrivateRead),
        Command::PrivateStage {
            collection_id,
            session_id,
            request,
        } => private::plan_stage(
            collection_id,
            session_id,
            request,
            required(ctx)?,
            recovery_only,
        )
        .map(ExecutionPlan::PrivateStage),
        Command::PrivateCommit {
            collection_id,
            session_id,
            request,
        } => private::plan_commit(collection_id, session_id, request, required(ctx)?)
            .map(ExecutionPlan::PrivateCommit),
        Command::PrivateAbort {
            collection_id,
            session_id,
            request,
        } => Ok(ExecutionPlan::PrivateAbort {
            collection_id,
            session_id,
            fence: request.fence,
        }),
        Command::PrivateAbandon {
            collection_id,
            request,
        } => private::plan_abandon(collection_id, request, required(ctx)?, cfg)
            .map(ExecutionPlan::PrivateAbandon),
        Command::GetOperation {
            collection_id,
            request_id,
        } => Ok(ExecutionPlan::GetOperation {
            tenant_id: principal.tenant_id.clone(),
            collection_id,
            request_id,
        }),
        Command::AckOperation {
            request_id,
            request,
        } => {
            let ctx = required(ctx)?;
            let private = ctx.profile().is_private();
            if private != request.checkpoint_commitment.is_some() {
                return fail(
                    ErrorCode::InvalidArgument,
                    "checkpoint commitment is required exactly for private collections",
                );
            }
            Ok(ExecutionPlan::Ack {
                tenant_id: request.tenant_id,
                collection_id: request.collection_id,
                request_id,
                request_digest: request.request_digest,
                checkpoint_commitment: request.checkpoint_commitment,
            })
        }
        Command::CreateExport {
            collection_id,
            request,
        } => {
            let ctx = required(ctx)?;
            Ok(ExecutionPlan::CreateExport {
                collection_id,
                request_digest: request.request_digest(&collection_id),
                request_id: request.request_id,
                revision: request.revision,
                paged: request.paged,
                content: if ctx.profile().is_private() {
                    ExportContent::OramBuckets
                } else {
                    ExportContent::Records
                },
            })
        }
        Command::Import(r) => plan_import(r, cfg),
        Command::RotateKey {
            collection_id,
            request_id,
        } => Ok(ExecutionPlan::RotateWrappingKey {
            collection_id,
            request_id,
        }),
    }
}

fn required(ctx: Option<&CollectionContext>) -> Result<&CollectionContext, SecError> {
    // `resolve_scope` already guarantees a context for every collection-scoped command.
    ctx.ok_or_else(SecError::internal)
}

fn resolve_scope<'c>(
    principal: &Principal,
    command: &Command,
    ctx: Option<&'c CollectionContext>,
) -> Result<Option<&'c CollectionContext>, SecError> {
    let not_found = || SecError::new(ErrorCode::NotFound, "collection not found");
    match command.target_collection() {
        None => match command {
            Command::CreateCollection(_) | Command::Import(_) if ctx.is_some() => {
                fail(ErrorCode::AlreadyExists, "collection already exists")
            }
            Command::GetOperation { .. } if ctx.is_some() => Err(SecError::internal()),
            _ => Ok(None),
        },
        Some(id) => {
            let Some(c) = ctx else {
                return Err(not_found());
            };
            check_same_collection(c, id)?;
            if c.manifest().tenant_id != principal.tenant_id
                || c.status() == CollectionStatus::Deleted
            {
                return Err(not_found());
            }
            Ok(Some(c))
        }
    }
}

fn check_same_collection(ctx: &CollectionContext, id: CollectionId) -> Result<(), SecError> {
    if ctx.collection_id() != id {
        // The executor loaded the wrong collection: a bug, not a client error.
        return Err(SecError::internal());
    }
    Ok(())
}

/// Status gate (step 5). Returns whether the executor must only serve a recovery session.
fn status_gate(command: &Command, status: CollectionStatus) -> Result<bool, SecError> {
    match status {
        CollectionStatus::Active => Ok(false),
        // Rejected as NOT_FOUND in `resolve_scope`.
        CollectionStatus::Deleted => Err(SecError::internal()),
        CollectionStatus::Frozen => match command {
            // A freeze blocks every private session transition, recovery included (the state
            // store refuses them as well).
            Command::WriteRecords { .. }
            | Command::DeleteRecords { .. }
            | Command::RotateKey { .. }
            | Command::PrivateOpenSession { .. }
            | Command::PrivateAbandon { .. } => {
                fail(ErrorCode::Unavailable, "collection is frozen")
            }
            _ => Ok(false),
        },
        CollectionStatus::RecoveryRequired => {
            let blocked = || {
                fail(
                    ErrorCode::RecoveryRequired,
                    "collection requires owner recovery",
                )
            };
            match command {
                Command::GetManifest { .. }
                | Command::GetOperation { .. }
                | Command::AckOperation { .. } => Ok(false),
                Command::PrivateOpenSession { request, .. } => match request.kind {
                    SessionKind::Recovery { .. } => Ok(false),
                    _ => blocked(),
                },
                Command::PrivateRead { .. } | Command::PrivateStage { .. } => Ok(true),
                Command::PrivateAbandon { .. } => Ok(false),
                Command::PrivateCommit { request, .. } => match request.binding.kind {
                    SessionKind::Recovery { .. } => Ok(true),
                    _ => blocked(),
                },
                _ => blocked(),
            }
        }
    }
}

fn plan_search(
    collection_id: CollectionId,
    request: SearchRequest,
    ctx: &CollectionContext,
    cfg: &PolicyConfig,
) -> Result<ExecutionPlan, SecError> {
    let m = ctx.manifest();
    check_limit(request.limit, m)?;
    if let Some(f) = &request.filter {
        check_filter(f, m, ctx.protected_paths())?;
    }
    match m.profile {
        Profile::ManagedPayload => {
            if request.revision.is_some() {
                return fail(
                    ErrorCode::UnsupportedCapability,
                    "revision pinning requires an authoritative search profile",
                );
            }
            let SearchQuery::Vector(v) = &request.query else {
                return fail(
                    ErrorCode::UnsupportedCapability,
                    "managed_payload searches the public vector projection only",
                );
            };
            Ok(ExecutionPlan::SearchManaged(SearchManagedPlan {
                collection_id,
                request_id: request.request_id,
                vector: normalize_f32(v, m)?,
                filter: request.filter,
                limit: request.limit,
                with_public: request.with_public,
                consistency: Consistency::Eventual,
            }))
        }
        Profile::TrustedCkks => {
            let worker = check_ckks_worker(m, cfg)?;
            let query = match request.query {
                SearchQuery::Vector(v) => {
                    if !m.ckks.as_ref().is_some_and(|c| c.trusted_plaintext_ingest) {
                        return fail(
                            ErrorCode::PolicyMismatch,
                            "collection does not accept plaintext queries",
                        );
                    }
                    CkksQueryPlan::Plain(normalize_f64(&v, m)?)
                }
                SearchQuery::Ckks {
                    ciphertext,
                    signature,
                    expires_at_unix_ms,
                } => {
                    check_ckks_ciphertext(&ciphertext, m)?;
                    // A signed query is usable only until its expiry (the executor refuses a
                    // second use of the same request id until then).
                    if expires_at_unix_ms.saturating_add(cfg.max_clock_skew_ms) < cfg.now_ms {
                        return fail(ErrorCode::InvalidArgument, "query authorization expired");
                    }
                    if expires_at_unix_ms
                        > cfg
                            .now_ms
                            .saturating_add(cfg.max_request_ttl_ms)
                            .saturating_add(cfg.max_clock_skew_ms)
                    {
                        return fail(
                            ErrorCode::InvalidArgument,
                            "query authorization expires too far in the future",
                        );
                    }
                    let ciphertext_digest = sha256(&ciphertext.ciphertext);
                    let filter_digest = public_filter_digest(request.filter.as_ref());
                    let auth = CkksQueryAuthorization {
                        tenant: &m.tenant_id,
                        collection: &m.collection_id,
                        incarnation: &m.incarnation_id,
                        request_id: &request.request_id,
                        context_digest: &ciphertext.context_digest,
                        ciphertext_digest: &ciphertext_digest,
                        revision: request.revision,
                        limit: request.limit,
                        filter_digest: &filter_digest,
                        with_public: request.with_public,
                        expires_at_unix_ms,
                    };
                    verify_ckks_query(&m.owner_signing_keys, &auth, &signature)?;
                    CkksQueryPlan::Cipher {
                        ciphertext: ciphertext.ciphertext,
                        ciphertext_digest,
                        signer: signature.key_id,
                        expires_at_unix_ms,
                    }
                }
            };
            Ok(ExecutionPlan::SearchTrustedCkks(SearchTrustedCkksPlan {
                collection_id,
                incarnation_id: m.incarnation_id,
                request_id: request.request_id,
                context_digest: worker.context_digest,
                query,
                filter: request.filter,
                limit: request.limit,
                with_public: request.with_public,
                revision: request.revision,
                consistency: Consistency::Authoritative,
            }))
        }
        // Unreachable after the capability check; kept closed rather than panicking.
        _ => fail(
            ErrorCode::UnsupportedCapability,
            "profile has no server-side search",
        ),
    }
}

/// Every search of the batch passes the checks of a single search; the batch adds only what
/// they must share.
fn plan_search_batch(
    collection_id: CollectionId,
    request: SearchBatchRequest,
    ctx: &CollectionContext,
    cfg: &PolicyConfig,
) -> Result<ExecutionPlan, SecError> {
    if request.searches.is_empty() {
        return fail(ErrorCode::InvalidArgument, "a batch needs a search");
    }
    if request.searches.len() > MAX_SEARCH_BATCH {
        return fail(ErrorCode::LimitExceeded, "too many searches in one batch");
    }
    let revision = request.searches[0].revision;
    let mut ids = std::collections::BTreeSet::new();
    let mut plans = Vec::with_capacity(request.searches.len());
    for search in request.searches {
        if search.tenant_id != request.tenant_id {
            return fail(
                ErrorCode::PermissionDenied,
                "request names a different tenant",
            );
        }
        if search.revision != revision {
            return fail(
                ErrorCode::InvalidArgument,
                "the searches of a batch share one revision",
            );
        }
        if !ids.insert(search.request_id.clone()) {
            return fail(
                ErrorCode::InvalidArgument,
                "the searches of a batch need distinct request ids",
            );
        }
        match plan_search(collection_id, search, ctx, cfg)? {
            ExecutionPlan::SearchTrustedCkks(p) => plans.push(p),
            _ => {
                return fail(
                    ErrorCode::UnsupportedCapability,
                    "profile has no batch search",
                );
            }
        }
    }
    Ok(ExecutionPlan::SearchTrustedCkksBatch(plans))
}

fn plan_import(
    r: sec_protocol::wire::ImportRequest,
    cfg: &PolicyConfig,
) -> Result<ExecutionPlan, SecError> {
    if let Some(source) = &r.source {
        collection::check_import_source(source, &r.manifest, cfg)?;
    }
    let manifest = collection::plan_manifest(r.manifest, r.owner_signature, cfg)?;
    let m = manifest.manifest();
    let records = if r.records.is_empty() {
        match m.profile {
            Profile::ManagedPayload => ImportRecords::Managed(Vec::new()),
            Profile::TrustedCkks => ImportRecords::TrustedCkks(Vec::new()),
            Profile::ClientCkksStorage => ImportRecords::ClientCkks(Vec::new()),
            Profile::PrivateAnnIdsVisible | Profile::PrivateAnnIdsHidden => ImportRecords::None,
        }
    } else {
        match plan_records(m, r.records, &[], None, cfg)? {
            RecordsPlan::Managed(v) => ImportRecords::Managed(v),
            RecordsPlan::TrustedCkks(v) => ImportRecords::TrustedCkks(v),
            RecordsPlan::ClientCkks(v) => ImportRecords::ClientCkks(v),
        }
    };
    Ok(ExecutionPlan::Import(ImportPlan {
        request_id: r.request_id,
        manifest_digest: m.manifest_digest(),
        policy_digest: m.policy_digest(),
        records,
        source: r.source,
        manifest,
    }))
}
