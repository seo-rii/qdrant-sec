//! Owner key material. Nothing in here is ever sent to a transport; `Debug` is redacted and
//! key bytes are zeroized on drop (they live in `SecretKey32` / `AeadKey` / `SigningKey`).

use std::fmt;

use sec_crypto::SecretKey32;
use sec_crypto::aead::AeadKey;
use sec_crypto::kdf::{KdfContext, KdfPurpose, derive_aead_key, derive_secret};
use sec_crypto::sign::SigningKey;
use sec_protocol::ids::{IndexName, KeyId};
use sec_protocol::manifest::{SecurityManifest, SigningKeyRef};

use crate::error::Result;

/// Secrets of the private-index owner.
pub struct OwnerSecrets {
    master: SecretKey32,
    signing_key: SigningKey,
    signing_key_id: KeyId,
}

impl OwnerSecrets {
    /// `master` is the private-index master key (32 bytes); `signing_key` is the owner
    /// Ed25519 key listed in the manifest under `signing_key_id`.
    pub fn new(master: SecretKey32, signing_key: SigningKey, signing_key_id: KeyId) -> Self {
        OwnerSecrets {
            master,
            signing_key,
            signing_key_id,
        }
    }

    pub fn signing_key_id(&self) -> &KeyId {
        &self.signing_key_id
    }

    pub fn signing_key_ref(&self) -> SigningKeyRef {
        self.signing_key.key_ref(self.signing_key_id.clone())
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub(crate) fn master(&self) -> &SecretKey32 {
        &self.master
    }
}

impl fmt::Debug for OwnerSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerSecrets")
            .field("signing_key_id", &self.signing_key_id)
            .finish_non_exhaustive()
    }
}

/// KDF context bound to the manifest identity (`purpose` is replaced per use).
pub fn kdf_context(manifest: &SecurityManifest, purpose: KdfPurpose) -> KdfContext {
    KdfContext::new(
        purpose,
        manifest.collection_id,
        manifest.incarnation_id,
        manifest.key_id.clone(),
        manifest.key_epoch,
    )
}

/// Keys derived from the owner master for one manifest (design doc §12.1, §12.4).
pub(crate) struct DerivedKeys {
    pub hnsw_bucket: AeadKey,
    pub result_bucket: AeadKey,
    pub checkpoint: AeadKey,
    pub journal: SecretKey32,
}

impl DerivedKeys {
    pub fn derive(
        secrets: &OwnerSecrets,
        manifest: &SecurityManifest,
        hnsw: &IndexName,
        result: &IndexName,
    ) -> Result<Self> {
        let m = secrets.master();
        Ok(DerivedKeys {
            hnsw_bucket: derive_aead_key(
                m,
                &kdf_context(manifest, KdfPurpose::OramBucket(hnsw.clone())),
            )?,
            result_bucket: derive_aead_key(
                m,
                &kdf_context(manifest, KdfPurpose::OramBucket(result.clone())),
            )?,
            checkpoint: derive_aead_key(m, &kdf_context(manifest, KdfPurpose::Checkpoint))?,
            journal: derive_secret(m, &kdf_context(manifest, KdfPurpose::Journal))?,
        })
    }
}
