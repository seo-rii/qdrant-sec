//! The service authority: signs managed manifests, service heads, receipts, session grants and
//! export manifests with one Ed25519 key loaded from a 0600 file.

use sec_crypto::sign::{self, SigningKey};
use sec_protocol::head::StateHead;
use sec_protocol::ids::KeyId;
use sec_protocol::manifest::{SecurityManifest, Signature, SignedManifest, SigningKeyRef};
use sec_protocol::request::{Receipt, SignedReceipt};
use sec_protocol::wire::{ExportManifest, SessionGrant, SignedExportManifest, SignedSessionGrant};
use sec_state::{ReceiptSigner, StoreResult};

use crate::config::{ConfigResult, cfg_err, load_key32};

pub struct Authority {
    key: SigningKey,
    key_id: KeyId,
    key_ref: SigningKeyRef,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Authority {
    pub fn from_seed(key_id: KeyId, seed: &[u8; 32]) -> ConfigResult<Authority> {
        let key = SigningKey::from_seed(seed).map_err(|_| cfg_err("invalid authority key"))?;
        let key_ref = key.key_ref(key_id.clone());
        Ok(Authority {
            key,
            key_id,
            key_ref,
        })
    }

    pub fn load(key_id: KeyId, path: &std::path::Path) -> ConfigResult<Authority> {
        let seed = load_key32(path)?;
        Self::from_seed(key_id, &seed)
    }

    pub fn key_ref(&self) -> &SigningKeyRef {
        &self.key_ref
    }

    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub fn sign_manifest(&self, manifest: SecurityManifest) -> SignedManifest {
        let signature = sign::sign_manifest(&self.key, &self.key_id, &manifest);
        SignedManifest {
            manifest,
            signature,
        }
    }

    pub fn sign_state_head(&self, head: &StateHead) -> Signature {
        sign::sign_head(&self.key, &self.key_id, head)
    }

    pub fn sign_export(&self, manifest: ExportManifest) -> SignedExportManifest {
        sign::sign_export_manifest(&self.key, &self.key_id, manifest)
    }

    pub fn sign_grant(&self, grant: SessionGrant) -> SignedSessionGrant {
        sign::sign_session_grant(&self.key, &self.key_id, grant)
    }

    pub fn sign_receipt_now(&self, receipt: Receipt) -> SignedReceipt {
        sign::sign_receipt(&self.key, &self.key_id, receipt)
    }
}

impl ReceiptSigner for Authority {
    fn sign_receipt(&self, receipt: Receipt) -> StoreResult<SignedReceipt> {
        Ok(sign::sign_receipt(&self.key, &self.key_id, receipt))
    }

    fn sign_head(&self, head: &StateHead) -> StoreResult<Signature> {
        Ok(sign::sign_head(&self.key, &self.key_id, head))
    }
}
