//! Private session transport (spec §11, §13–§15).
//!
//! One `PrivateTransport` value addresses exactly one collection (the collection id is part of
//! the request path in the REST mapping). Implementations: `sec-client` over HTTP, and
//! [`crate::testing::FakeServer`] in memory. Only wire DTOs of `sec-protocol` cross this
//! boundary; no key, plaintext, position map, stash or checkpoint content is ever passed.

use std::sync::Arc;

use async_trait::async_trait;
use sec_protocol::SecError;
use sec_protocol::ids::{RequestId, SessionId};
use sec_protocol::request::{OperationView, SignedReceipt};
use sec_protocol::wire::{
    AbandonSessionRequest, AbandonSessionResponse, AbortSessionRequest, AckRequest,
    OpenSessionRequest, PrivateCommitRequest, ReadWindowRequest, ReadWindowResponse,
    SignedSessionGrant, StageBucketsRequest, StageBucketsResponse,
};

#[async_trait]
pub trait PrivateTransport: Send + Sync {
    /// `POST /sec/v1/collections/{c}/private/sessions`. Idempotent per `request_id` while the
    /// session is open (the same signed grant is returned).
    async fn open_session(&self, req: &OpenSessionRequest) -> Result<SignedSessionGrant, SecError>;

    /// `POST .../private/sessions/{s}/read`. The server records the window durably before
    /// answering; the same `(seq, leaves)` retry returns the same response.
    async fn read_window(&self, req: &ReadWindowRequest) -> Result<ReadWindowResponse, SecError>;

    /// `POST .../private/sessions/{s}/stage`. Idempotent per `chunk_seq`.
    async fn stage_buckets(
        &self,
        req: &StageBucketsRequest,
    ) -> Result<StageBucketsResponse, SecError>;

    /// `POST .../private/sessions/{s}/commit`. An exact retry of a committed request returns
    /// the original receipt.
    async fn commit(&self, req: &PrivateCommitRequest) -> Result<SignedReceipt, SecError>;

    /// `POST .../private/sessions/{s}/abort`. Only allowed before the first read.
    async fn abort_session(
        &self,
        session_id: &SessionId,
        req: &AbortSessionRequest,
    ) -> Result<(), SecError>;

    /// `POST .../private/abandon`: owner-signed resolution of the unresolved operation(s) at
    /// the head without a commit. Each signed request executes once; the response lists the
    /// windows the abandoned operations revealed (the same ones on an exact retry).
    async fn abandon(
        &self,
        req: &AbandonSessionRequest,
    ) -> Result<AbandonSessionResponse, SecError>;

    /// `GET /sec/v1/operations/{request_id}?collection_id={c}`.
    async fn get_operation(&self, request_id: &RequestId) -> Result<OperationView, SecError>;

    /// `POST /sec/v1/operations/{request_id}/ack`.
    async fn ack(&self, request_id: &RequestId, req: &AckRequest) -> Result<(), SecError>;

    /// Current Unix time in ms, the base of the expiry the owner signs into open requests
    /// (`OpenSessionRequest::expires_at_unix_ms`). The wall clock by default; an in-memory
    /// server answers with its own clock.
    fn now_unix_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[async_trait]
impl<T: PrivateTransport + ?Sized> PrivateTransport for Arc<T> {
    async fn open_session(&self, req: &OpenSessionRequest) -> Result<SignedSessionGrant, SecError> {
        (**self).open_session(req).await
    }

    async fn read_window(&self, req: &ReadWindowRequest) -> Result<ReadWindowResponse, SecError> {
        (**self).read_window(req).await
    }

    async fn stage_buckets(
        &self,
        req: &StageBucketsRequest,
    ) -> Result<StageBucketsResponse, SecError> {
        (**self).stage_buckets(req).await
    }

    async fn commit(&self, req: &PrivateCommitRequest) -> Result<SignedReceipt, SecError> {
        (**self).commit(req).await
    }

    async fn abort_session(
        &self,
        session_id: &SessionId,
        req: &AbortSessionRequest,
    ) -> Result<(), SecError> {
        (**self).abort_session(session_id, req).await
    }

    async fn abandon(
        &self,
        req: &AbandonSessionRequest,
    ) -> Result<AbandonSessionResponse, SecError> {
        (**self).abandon(req).await
    }

    async fn get_operation(&self, request_id: &RequestId) -> Result<OperationView, SecError> {
        (**self).get_operation(request_id).await
    }

    async fn ack(&self, request_id: &RequestId, req: &AckRequest) -> Result<(), SecError> {
        (**self).ack(request_id, req).await
    }

    fn now_unix_ms(&self) -> u64 {
        (**self).now_unix_ms()
    }
}
