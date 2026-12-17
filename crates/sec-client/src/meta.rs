//! Request metadata (spec §11): tenant, collection, request id (idempotency key), a fresh
//! request nonce (replay protection, distinct from the request id), the policy digest of the
//! verified manifest, the expected revision and the expiry.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sec_protocol::Digest32;
use sec_protocol::ids::{CollectionId, RequestId, RequestNonce, TenantId};
use sec_protocol::request::RequestMeta;
use sec_protocol::wire::CollectionView;

use crate::error::{Result, internal, invalid};

/// Milliseconds since the Unix epoch (wall clock).
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A new random request id `<prefix>-<32 hex>` (`prefix` must keep the id valid).
pub fn new_request_id(prefix: &str) -> Result<RequestId> {
    let mut b = [0u8; 16];
    sec_crypto::random_bytes(&mut b).map_err(|_| internal("randomness unavailable"))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    RequestId::new(format!("{prefix}-{hex}")).map_err(|_| invalid("invalid request id prefix"))
}

/// Builds a [`RequestMeta`] bound to a verified collection view.
#[derive(Debug, Clone)]
pub struct RequestMetaBuilder {
    tenant_id: TenantId,
    collection_id: CollectionId,
    policy_digest: Digest32,
    current_revision: u64,
    request_id: Option<RequestId>,
    expected_revision: Option<u64>,
    ttl: Duration,
}

impl RequestMetaBuilder {
    /// Tenant, collection and policy digest come from `view` (which the caller verified).
    pub fn for_collection(view: &CollectionView, ttl: Duration) -> Self {
        let m = &view.manifest.manifest;
        RequestMetaBuilder {
            tenant_id: m.tenant_id.clone(),
            collection_id: m.collection_id,
            policy_digest: view.policy_digest,
            current_revision: view.head.head.access_revision,
            request_id: None,
            expected_revision: None,
            ttl,
        }
    }

    /// Idempotency key (default: a fresh random id).
    pub fn request_id(mut self, id: RequestId) -> Self {
        self.request_id = Some(id);
        self
    }

    /// Compare-and-set on the head's `access_revision`.
    pub fn expected_revision(mut self, revision: u64) -> Self {
        self.expected_revision = Some(revision);
        self
    }

    /// Compare-and-set on the revision of the view this builder was made from.
    pub fn expect_current_revision(mut self) -> Self {
        self.expected_revision = Some(self.current_revision);
        self
    }

    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Fresh nonce and expiry; random request id unless one was set.
    pub fn build(self) -> Result<RequestMeta> {
        let mut nonce = [0u8; 16];
        sec_crypto::random_bytes(&mut nonce).map_err(|_| internal("randomness unavailable"))?;
        let request_id = match self.request_id {
            Some(r) => r,
            None => new_request_id("req")?,
        };
        let ttl_ms = u64::try_from(self.ttl.as_millis()).map_err(|_| invalid("ttl too long"))?;
        if ttl_ms == 0 {
            return Err(invalid("request ttl must be positive"));
        }
        Ok(RequestMeta {
            tenant_id: self.tenant_id,
            collection_id: self.collection_id,
            request_id,
            request_nonce: RequestNonce(nonce),
            expected_revision: self.expected_revision,
            policy_digest: self.policy_digest,
            expires_at_unix_ms: now_unix_ms().saturating_add(ttl_ms),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_are_fresh_and_valid() {
        let a = new_request_id("w").unwrap();
        let b = new_request_id("w").unwrap();
        assert_ne!(a, b);
        assert!(a.as_str().starts_with("w-"));
        assert!(new_request_id("bad prefix").is_err());
    }
}
