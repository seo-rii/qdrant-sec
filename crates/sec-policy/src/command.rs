//! [`Command`]: one variant per operation, wrapping the `sec-protocol` wire DTO plus the path
//! parameters of the route. `sec-service` builds a `Command` from REST or gRPC input in exactly
//! one place; [`crate::validate`] turns it into an [`crate::ExecutionPlan`].

use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::ids::{CollectionId, RequestId, SessionId, TenantId};
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::request::request_digest;
use sec_protocol::wire::{
    AbandonSessionRequest, AbortSessionRequest, AckRequest, CreateCollectionRequest,
    CreateExportRequest, DeleteRecordsRequest, GetRecordsRequest, ImportRequest,
    OpenSessionRequest, PrivateCommitRequest, ReadWindowRequest, SearchBatchRequest, SearchRequest,
    SessionKind, StageBucketsRequest, WriteRecordsRequest,
};
use sec_protocol::{Digest32, SecError};

/// Operations that every profile rejects in the initial release and that therefore have no
/// request DTO (spec §9). They still go through [`crate::validate`] so the rejection carries
/// the stable `UNSUPPORTED_CAPABILITY` code.
pub const ADVANCED_OPERATIONS: &[Operation] = &[
    Operation::SearchByStoredPoint,
    Operation::Recommend,
    Operation::Discover,
    Operation::Group,
    Operation::Mmr,
    Operation::Fusion,
    Operation::Matrix,
    Operation::Facet,
    Operation::OrderBy,
];

/// An authenticated request, before policy validation.
///
/// Mapping to [`Operation`] (see [`Command::operations`]):
///
/// | variant | operation(s) |
/// | --- | --- |
/// | `PrivateOpenSession` with `SessionKind::Genesis` | `PrivateBulkLoad` |
/// | `PrivateOpenSession` with `SessionKind::Search` | `PrivateOpenSession` |
/// | `PrivateOpenSession` with `SessionKind::Recovery` | `PrivateRecover` |
/// | `PrivateStage` | `PrivateCommit` (staging is the first half of a commit) |
/// | `GetRecords` with `decrypt = true` | `GetRecords` **and** `ManagedDecrypt` |
/// | `Advanced` | the named operation (always unsupported today) |
/// | every other variant | the operation of the same name |
#[derive(Clone)]
// Commands are built once per request and moved into `validate`; boxing the large DTOs would
// only add allocations.
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// `POST /sec/v1/collections`.
    CreateCollection(CreateCollectionRequest),
    /// `GET /sec/v1/collections/{collection_id}/manifest`.
    GetManifest { collection_id: CollectionId },
    /// `DELETE /sec/v1/collections/{collection_id}`.
    DeleteCollection {
        collection_id: CollectionId,
        request_id: RequestId,
    },
    /// `POST /sec/v1/collections/{collection_id}/records:write`.
    WriteRecords {
        collection_id: CollectionId,
        request: WriteRecordsRequest,
    },
    /// `POST /sec/v1/collections/{collection_id}/records:delete`.
    DeleteRecords {
        collection_id: CollectionId,
        request: DeleteRecordsRequest,
    },
    /// `POST /sec/v1/collections/{collection_id}/records:get`.
    GetRecords {
        collection_id: CollectionId,
        request: GetRecordsRequest,
    },
    /// `POST /sec/v1/collections/{collection_id}/search`.
    Search {
        collection_id: CollectionId,
        request: SearchRequest,
    },
    /// `POST /sec/v1/collections/{collection_id}/search:batch`.
    SearchBatch {
        collection_id: CollectionId,
        request: SearchBatchRequest,
    },
    /// Recommend / discover / group / MMR / fusion / matrix / facet / order-by /
    /// search-by-stored-point. `operation` must be one of [`ADVANCED_OPERATIONS`].
    Advanced {
        collection_id: CollectionId,
        operation: Operation,
    },
    /// `POST /sec/v1/collections/{collection_id}/private/sessions`.
    PrivateOpenSession {
        collection_id: CollectionId,
        request: OpenSessionRequest,
    },
    /// `POST .../private/sessions/{session_id}/read`.
    PrivateRead {
        collection_id: CollectionId,
        session_id: SessionId,
        request: ReadWindowRequest,
    },
    /// `POST .../private/sessions/{session_id}/stage`.
    PrivateStage {
        collection_id: CollectionId,
        session_id: SessionId,
        request: StageBucketsRequest,
    },
    /// `POST .../private/sessions/{session_id}/commit`.
    PrivateCommit {
        collection_id: CollectionId,
        session_id: SessionId,
        request: PrivateCommitRequest,
    },
    /// `POST .../private/sessions/{session_id}/abort`.
    PrivateAbort {
        collection_id: CollectionId,
        session_id: SessionId,
        request: AbortSessionRequest,
    },
    /// `POST .../private/abandon`: owner-signed resolution of the unresolved private
    /// operations without a commit (operation `private_abort`).
    PrivateAbandon {
        collection_id: CollectionId,
        request: AbandonSessionRequest,
    },
    /// `GET /sec/v1/operations/{request_id}`. `collection_id` is optional (query parameter);
    /// operations are always scoped to the principal's tenant.
    GetOperation {
        collection_id: Option<CollectionId>,
        request_id: RequestId,
    },
    /// `POST /sec/v1/operations/{request_id}/ack`. The collection comes from the body.
    AckOperation {
        request_id: RequestId,
        request: AckRequest,
    },
    /// `POST /sec/v1/collections/{collection_id}/exports`.
    CreateExport {
        collection_id: CollectionId,
        request: CreateExportRequest,
    },
    /// `POST /sec/v1/imports`. Always creates a new collection (and incarnation).
    Import(ImportRequest),
    /// `POST /sec/v1/collections/{collection_id}/keys:rotate` — new manifest at the newest
    /// configured key epoch, then re-encryption of the protected fields (data-key change).
    RotateKey {
        collection_id: CollectionId,
        request_id: RequestId,
    },
}

impl Command {
    /// Every operation whose capability and permission the command needs, primary first.
    pub fn operations(&self) -> Vec<Operation> {
        match self {
            Command::CreateCollection(_) => vec![Operation::CreateCollection],
            Command::GetManifest { .. } => vec![Operation::GetManifest],
            Command::DeleteCollection { .. } => vec![Operation::DeleteCollection],
            Command::WriteRecords { .. } => vec![Operation::WriteRecords],
            Command::DeleteRecords { .. } => vec![Operation::DeleteRecords],
            Command::GetRecords { request, .. } => {
                if request.decrypt {
                    vec![Operation::ManagedDecrypt, Operation::GetRecords]
                } else {
                    vec![Operation::GetRecords]
                }
            }
            Command::Search { .. } => vec![Operation::Search],
            Command::SearchBatch { .. } => vec![Operation::SearchBatch],
            Command::Advanced { operation, .. } => vec![*operation],
            Command::PrivateOpenSession { request, .. } => vec![match request.kind {
                SessionKind::Genesis => Operation::PrivateBulkLoad,
                SessionKind::Search => Operation::PrivateOpenSession,
                SessionKind::Recovery { .. } => Operation::PrivateRecover,
            }],
            Command::PrivateRead { .. } => vec![Operation::PrivateRead],
            Command::PrivateStage { .. } | Command::PrivateCommit { .. } => {
                vec![Operation::PrivateCommit]
            }
            Command::PrivateAbort { .. } | Command::PrivateAbandon { .. } => {
                vec![Operation::PrivateAbort]
            }
            Command::GetOperation { .. } => vec![Operation::GetOperation],
            Command::AckOperation { .. } => vec![Operation::AckOperation],
            Command::CreateExport { .. } => vec![Operation::CreateExport],
            // Records of an import are written like any record write (`write_data`). Private
            // profiles take no records (refused with `POLICY_MISMATCH` by the plan).
            Command::Import(r) if !r.records.is_empty() && !r.manifest.profile.is_private() => {
                vec![Operation::Import, Operation::WriteRecords]
            }
            Command::Import(_) => vec![Operation::Import],
            Command::RotateKey { .. } => vec![Operation::RotateKey],
        }
    }

    /// Primary operation (audit name).
    pub fn operation(&self) -> Operation {
        self.operations()[0]
    }

    /// The existing collection this command targets (`None` for create/import, which name a
    /// new collection in their manifest, and for an unscoped `GetOperation`).
    pub fn target_collection(&self) -> Option<CollectionId> {
        match self {
            Command::CreateCollection(_) | Command::Import(_) => None,
            Command::GetOperation { collection_id, .. } => *collection_id,
            Command::AckOperation { request, .. } => Some(request.collection_id),
            Command::GetManifest { collection_id }
            | Command::DeleteCollection { collection_id, .. }
            | Command::WriteRecords { collection_id, .. }
            | Command::DeleteRecords { collection_id, .. }
            | Command::GetRecords { collection_id, .. }
            | Command::Search { collection_id, .. }
            | Command::SearchBatch { collection_id, .. }
            | Command::Advanced { collection_id, .. }
            | Command::PrivateOpenSession { collection_id, .. }
            | Command::PrivateRead { collection_id, .. }
            | Command::PrivateStage { collection_id, .. }
            | Command::PrivateCommit { collection_id, .. }
            | Command::PrivateAbort { collection_id, .. }
            | Command::PrivateAbandon { collection_id, .. }
            | Command::CreateExport { collection_id, .. }
            | Command::RotateKey { collection_id, .. } => Some(*collection_id),
        }
    }

    /// Profile declared by a command that creates a collection.
    pub(crate) fn declared_profile(&self) -> Option<Profile> {
        match self {
            Command::CreateCollection(r) => Some(r.manifest.profile),
            Command::Import(r) => Some(r.manifest.profile),
            _ => None,
        }
    }

    /// Tenant named inside the request body, if any. Must equal the principal's tenant.
    pub fn request_tenant(&self) -> Option<&TenantId> {
        match self {
            Command::CreateCollection(r) => Some(&r.manifest.tenant_id),
            Command::Import(r) => Some(&r.manifest.tenant_id),
            Command::WriteRecords { request, .. } => Some(&request.meta.tenant_id),
            Command::DeleteRecords { request, .. } => Some(&request.meta.tenant_id),
            Command::GetRecords { request, .. } => Some(&request.tenant_id),
            Command::Search { request, .. } => Some(&request.tenant_id),
            Command::SearchBatch { request, .. } => Some(&request.tenant_id),
            Command::PrivateOpenSession { request, .. } => Some(&request.tenant_id),
            Command::PrivateRead { request, .. } => Some(&request.tenant_id),
            Command::PrivateStage { request, .. } => Some(&request.tenant_id),
            Command::PrivateCommit { request, .. } => Some(&request.binding.tenant_id),
            Command::PrivateAbort { request, .. } => Some(&request.tenant_id),
            Command::PrivateAbandon { request, .. } => Some(&request.tenant_id),
            Command::AckOperation { request, .. } => Some(&request.tenant_id),
            Command::CreateExport { request, .. } => Some(&request.tenant_id),
            Command::GetManifest { .. }
            | Command::DeleteCollection { .. }
            | Command::Advanced { .. }
            | Command::GetOperation { .. }
            | Command::RotateKey { .. } => None,
        }
    }

    /// Idempotency key of a state-changing command whose request digest is defined by the
    /// protocol, **computed without validating the command**, so the executor can look up an
    /// earlier outcome before calling [`crate::validate`] (see the crate docs).
    ///
    /// - `WriteRecords` / `DeleteRecords`: `request_digest(op, meta, body_digest)`.
    /// - `PrivateCommit`: the canonical digest of the owner-signed `PrivateCommitBinding`
    ///   (it binds tenant, collection, incarnation, request id, session, fence and roots).
    ///
    /// Returns `None` for other commands and `Some(Err(_))` when the body cannot be encoded
    /// (non-finite floats); such a request can never have been committed.
    pub fn idempotency_key(&self) -> Option<Result<(RequestId, Digest32), SecError>> {
        match self {
            Command::WriteRecords { request, .. } => Some(
                request
                    .body_digest()
                    .map(|body| {
                        (
                            request.meta.request_id.clone(),
                            request_digest(Operation::WriteRecords, &request.meta, &body),
                        )
                    })
                    .map_err(SecError::from),
            ),
            Command::DeleteRecords { request, .. } => Some(Ok((
                request.meta.request_id.clone(),
                request_digest(
                    Operation::DeleteRecords,
                    &request.meta,
                    &request.body_digest(),
                ),
            ))),
            Command::PrivateCommit { request, .. } => Some(Ok((
                request.binding.request_id.clone(),
                request.binding.canonical_digest(),
            ))),
            _ => None,
        }
    }
}
