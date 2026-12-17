//! Bucket sealing (design doc §12.1): `nonce(12) || AES-256-GCM(QSB2 plaintext) || tag(16)`
//! with `sec_crypto::envelope::BucketAad` (binds profile, collection, incarnation, index,
//! bucket id, write revision, key id/epoch and the exact plaintext length).

use std::fmt;

use sec_crypto::SecretBytes;
use sec_crypto::aead::{AeadKey, Nonce};
use sec_crypto::envelope::{BucketAad, bucket_ciphertext_len, open_bucket, seal_bucket};
use sec_protocol::ids::{CollectionId, IncarnationId, IndexName, KeyEpoch, KeyId};
use sec_protocol::manifest::{OramParams, SecurityManifest};
use sec_protocol::profile::Profile;

use crate::codec::bucket_plaintext_len;
use crate::error::{Result, integrity, invalid};

/// Seals and opens the buckets of one ORAM index.
pub struct BucketCipher {
    key: AeadKey,
    profile: Profile,
    collection_id: CollectionId,
    incarnation_id: IncarnationId,
    index: IndexName,
    key_id: KeyId,
    key_epoch: KeyEpoch,
    bucket_size: u32,
    block_size: u32,
}

impl fmt::Debug for BucketCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BucketCipher")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl BucketCipher {
    pub fn new(
        key: AeadKey,
        manifest: &SecurityManifest,
        index: IndexName,
        oram: &OramParams,
    ) -> Result<Self> {
        sec_crypto::envelope::bucket_plaintext_len(oram.bucket_size, oram.block_size_bytes)
            .map_err(|_| invalid("invalid ORAM parameters"))?;
        Ok(BucketCipher {
            key,
            profile: manifest.profile,
            collection_id: manifest.collection_id,
            incarnation_id: manifest.incarnation_id,
            index,
            key_id: manifest.key_id.clone(),
            key_epoch: manifest.key_epoch,
            bucket_size: oram.bucket_size,
            block_size: oram.block_size_bytes,
        })
    }

    pub fn index(&self) -> &IndexName {
        &self.index
    }

    /// Exact ciphertext size of every bucket of this index.
    pub fn ciphertext_len(&self) -> usize {
        bucket_ciphertext_len(self.bucket_size, self.block_size)
            .expect("validated in BucketCipher::new")
    }

    fn aad(&self, bucket_id: u64, write_revision: u64) -> BucketAad {
        BucketAad {
            profile: self.profile,
            collection_id: self.collection_id,
            incarnation_id: self.incarnation_id,
            index: self.index.clone(),
            bucket_id,
            write_revision,
            key_id: self.key_id.clone(),
            key_epoch: self.key_epoch,
            plaintext_len: bucket_plaintext_len(self.bucket_size, self.block_size) as u32,
        }
    }

    /// Seal a bucket plaintext. The nonce comes from the caller's (journaled, seeded) RNG and
    /// is charged to the checkpoint's usage budget by the caller.
    pub fn seal(
        &self,
        bucket_id: u64,
        write_revision: u64,
        nonce: &Nonce,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(seal_bucket(
            &self.key,
            &self.aad(bucket_id, write_revision),
            nonce,
            plaintext,
        )?)
    }

    /// Open a bucket. Callers must have verified the Merkle proof first.
    pub fn open(&self, bucket_id: u64, write_revision: u64, framed: &[u8]) -> Result<SecretBytes> {
        if framed.len() != self.ciphertext_len() {
            return Err(integrity("bucket ciphertext has wrong size"));
        }
        Ok(open_bucket(
            &self.key,
            &self.aad(bucket_id, write_revision),
            framed,
        )?)
    }
}
