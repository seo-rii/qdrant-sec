//! Request binding, operation outcomes and receipts (spec §11, §15).

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalEncode, CanonicalWriter};
use crate::head::{RootEntry, encode_root_set};
use crate::ids::{CollectionId, IncarnationId, RequestId, RequestNonce, TenantId};
use crate::profile::Operation;
use crate::{Digest32, domains};

/// Fields bound into every state-changing request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestMeta {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    /// Idempotency key: identical retries return the original outcome.
    pub request_id: RequestId,
    /// Replay nonce, distinct from the idempotency key.
    pub request_nonce: RequestNonce,
    /// Compare-and-set on `access_revision`. `None` only where the operation documents it.
    pub expected_revision: Option<u64>,
    /// The policy the caller believes is in force. Mismatch → `POLICY_MISMATCH`.
    pub policy_digest: Digest32,
    /// New executions are refused after this instant; exact retries of committed requests
    /// still return their receipt (spec §11).
    pub expires_at_unix_ms: u64,
}

impl RequestMeta {
    pub fn encode(&self, w: &mut CanonicalWriter) {
        w.str(self.tenant_id.as_str())
            .uuid(self.collection_id.as_uuid())
            .str(self.request_id.as_str())
            .fixed(&self.request_nonce.0)
            .opt(self.expected_revision, |w, r| {
                w.u64(r);
            })
            .digest(&self.policy_digest)
            .u64(self.expires_at_unix_ms);
    }
}

/// `request_digest = SHA256(canonical(REQUEST, op, meta, body_digest))`.
pub fn request_digest(op: Operation, meta: &RequestMeta, body_digest: &Digest32) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::REQUEST);
    w.u8(op.tag());
    meta.encode(&mut w);
    w.digest(body_digest);
    w.digest_sha256()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    /// Staged; not visible to serving. Continue with the same request or ask for abort.
    Prepared,
    Committed,
    Aborted,
}

impl OperationStatus {
    pub fn tag(self) -> u8 {
        match self {
            OperationStatus::Prepared => 1,
            OperationStatus::Committed => 2,
            OperationStatus::Aborted => 3,
        }
    }
}

/// Durable receipt of a committed (or aborted) operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub request_id: RequestId,
    pub request_digest: Digest32,
    pub operation: Operation,
    pub status: OperationStatus,
    pub data_generation: u64,
    pub access_revision: u64,
    pub root_set: Vec<RootEntry>,
    pub checkpoint_commitment: Option<Digest32>,
    pub committed_at_unix_ms: u64,
}

impl CanonicalEncode for Receipt {
    const DOMAIN: &'static str = domains::RECEIPT;

    fn encode_fields(&self, w: &mut CanonicalWriter) {
        w.str(self.tenant_id.as_str())
            .uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid())
            .str(self.request_id.as_str())
            .digest(&self.request_digest)
            .u8(self.operation.tag())
            .u8(self.status.tag())
            .u64(self.data_generation)
            .u64(self.access_revision);
        encode_root_set(w, &self.root_set);
        w.opt(self.checkpoint_commitment.as_ref(), |w, d| {
            w.digest(d);
        })
        .u64(self.committed_at_unix_ms);
    }
}

/// Receipt plus the service authority signature over
/// `canonical(RECEIPT_SIGNATURE; Receipt::canonical_digest)` (see `sec_crypto::sign::sign_receipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub receipt: Receipt,
    pub signature: crate::manifest::Signature,
}

/// Client-visible state of an operation (spec §15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationView {
    pub request_id: RequestId,
    pub request_digest: Digest32,
    pub operation: Operation,
    pub status: OperationStatus,
    pub receipt: Option<SignedReceipt>,
    pub acked: bool,
}
