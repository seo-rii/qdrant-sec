//! HKDF-SHA256 key derivation (design doc §3, §12.1, §12.4, §14).
//!
//! ```text
//! info = canonical(domains::KDF;
//!            str  purpose,
//!            uuid collection_id,
//!            uuid incarnation_id,
//!            str  key_id,
//!            u64  key_epoch,
//!            bytes extra)
//! salt = "" (RFC 5869: HashLen zero bytes), IKM = master secret, L = output length
//!
//! tenant-bound (managed AEAD, envelope v3):
//! info = canonical(domains::KDF;
//!            str  purpose + "/tenant",
//!            str  tenant_id,
//!            uuid collection_id, uuid incarnation_id, str key_id, u64 key_epoch, bytes extra)
//! ```
//!
//! `purpose`/`extra` come from the closed [`KdfPurpose`] enum, so a caller cannot forget a
//! binding field or invent an ad-hoc label. Binding `incarnation_id` means a restore into a
//! new incarnation never reuses a sub-key (design doc §14).

use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::domains;
use sec_protocol::ids::{CollectionId, IncarnationId, IndexName, KeyEpoch, KeyId, TenantId};
use zeroize::Zeroizing;

use crate::aead::AeadKey;
use crate::{CryptoError, Result, SecretKey32};

/// What a derived key is for. Each variant fixes the `purpose` label and the `extra` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfPurpose {
    /// ORAM bucket AEAD key of one index (owner private-index master). extra = index name.
    OramBucket(IndexName),
    /// Client checkpoint AEAD key. extra = empty.
    Checkpoint,
    /// Client payload AEAD key (client-keyed profiles). extra = empty.
    ClientPayload,
    /// Server-managed AEAD sub-key of one writer epoch. extra = u32be(writer_epoch).
    ManagedAead { writer_epoch: u32 },
    /// Client journal AEAD key. extra = empty.
    Journal,
    /// Deterministic per-operation randomness (IKM = op_seed). extra = sub-purpose bytes,
    /// e.g. `b"dummy-leaves"`, `b"writeback-nonces"`.
    OpSeed(Vec<u8>),
}

impl KdfPurpose {
    pub fn label(&self) -> &'static str {
        match self {
            KdfPurpose::OramBucket(_) => "oram-bucket",
            KdfPurpose::Checkpoint => "checkpoint",
            KdfPurpose::ClientPayload => "client-payload",
            KdfPurpose::ManagedAead { .. } => "managed-aead",
            KdfPurpose::Journal => "journal",
            KdfPurpose::OpSeed(_) => "op-seed",
        }
    }

    fn extra(&self) -> Vec<u8> {
        match self {
            KdfPurpose::OramBucket(index) => index.as_str().as_bytes().to_vec(),
            KdfPurpose::ManagedAead { writer_epoch } => writer_epoch.to_be_bytes().to_vec(),
            KdfPurpose::OpSeed(sub) => sub.clone(),
            KdfPurpose::Checkpoint | KdfPurpose::ClientPayload | KdfPurpose::Journal => Vec::new(),
        }
    }
}

/// Full binding of a derivation. All fields are mandatory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdfContext {
    pub purpose: KdfPurpose,
    /// Tenant binding (managed AEAD sub-keys of envelope v3). `None` keeps the original
    /// layout, so keys of existing data are unchanged.
    pub tenant_id: Option<TenantId>,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
}

impl KdfContext {
    pub fn new(
        purpose: KdfPurpose,
        collection_id: CollectionId,
        incarnation_id: IncarnationId,
        key_id: KeyId,
        key_epoch: KeyEpoch,
    ) -> Self {
        KdfContext {
            purpose,
            tenant_id: None,
            collection_id,
            incarnation_id,
            key_id,
            key_epoch,
        }
    }

    /// Same identity, different purpose.
    pub fn with_purpose(&self, purpose: KdfPurpose) -> Self {
        KdfContext {
            purpose,
            ..self.clone()
        }
    }

    /// Same derivation bound to `tenant` (a distinct purpose label, so it never collides with
    /// the unbound layout).
    pub fn with_tenant(&self, tenant: TenantId) -> Self {
        KdfContext {
            tenant_id: Some(tenant),
            ..self.clone()
        }
    }

    /// HKDF `info` bytes.
    pub fn info(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::new(domains::KDF);
        match &self.tenant_id {
            None => {
                w.str(self.purpose.label());
            }
            Some(t) => {
                w.str(&format!("{}/tenant", self.purpose.label()))
                    .str(t.as_str());
            }
        }
        w.uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid())
            .str(self.key_id.as_str())
            .u64(self.key_epoch.0)
            .bytes(&self.purpose.extra());
        w.finish()
    }
}

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA256 with an empty salt. `out.len()` must be in `1..=255*32`.
pub fn hkdf_sha256(ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    if out.is_empty() || out.len() > 255 * 32 {
        return Err(CryptoError::InvalidInput("invalid HKDF output length"));
    }
    let prk = Salt::new(HKDF_SHA256, &[]).extract(ikm);
    let info_parts = [info];
    let okm = prk
        .expand(&info_parts, Len(out.len()))
        .map_err(|_| CryptoError::Internal)?;
    okm.fill(out).map_err(|_| CryptoError::Internal)
}

/// Derive 32 secret bytes bound to `ctx`.
pub fn derive_secret(master: &SecretKey32, ctx: &KdfContext) -> Result<SecretKey32> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(master.expose(), &ctx.info(), &mut out[..])?;
    Ok(SecretKey32::from_bytes(*out))
}

/// Derive an AES-256-GCM key bound to `ctx`.
pub fn derive_aead_key(master: &SecretKey32, ctx: &KdfContext) -> Result<AeadKey> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(master.expose(), &ctx.info(), &mut out[..])?;
    Ok(AeadKey::from_bytes(*out))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn ctx(purpose: KdfPurpose) -> KdfContext {
        KdfContext::new(
            purpose,
            CollectionId(Uuid::from_u128(1)),
            IncarnationId(Uuid::from_u128(2)),
            KeyId::new("owner/master").unwrap(),
            KeyEpoch(3),
        )
    }

    #[test]
    fn rfc5869_case_3_empty_salt() {
        // RFC 5869 A.3: SHA-256, zero-length salt and info.
        let ikm = [0x0bu8; 22];
        let mut okm = [0u8; 42];
        hkdf_sha256(&ikm, b"", &mut okm).unwrap();
        assert_eq!(
            data_encoding::HEXLOWER.encode(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn info_layout_is_fixed() {
        let c = ctx(KdfPurpose::ManagedAead { writer_epoch: 5 });
        let info = c.info();
        let mut expect = Vec::new();
        expect.extend_from_slice(&(domains::KDF.len() as u32).to_be_bytes());
        expect.extend_from_slice(domains::KDF.as_bytes());
        expect.extend_from_slice(&12u32.to_be_bytes());
        expect.extend_from_slice(b"managed-aead");
        expect.extend_from_slice(Uuid::from_u128(1).as_bytes());
        expect.extend_from_slice(Uuid::from_u128(2).as_bytes());
        expect.extend_from_slice(&12u32.to_be_bytes());
        expect.extend_from_slice(b"owner/master");
        expect.extend_from_slice(&3u64.to_be_bytes());
        expect.extend_from_slice(&4u32.to_be_bytes());
        expect.extend_from_slice(&5u32.to_be_bytes());
        assert_eq!(info, expect);
    }

    #[test]
    fn every_binding_changes_the_key() {
        let master = SecretKey32::from_bytes([0x4d; 32]);
        let base = ctx(KdfPurpose::OramBucket(IndexName::new("hnsw").unwrap()));
        let k0 = derive_secret(&master, &base).unwrap();
        let variants = vec![
            base.with_purpose(KdfPurpose::OramBucket(IndexName::new("result").unwrap())),
            base.with_purpose(KdfPurpose::Checkpoint),
            base.with_purpose(KdfPurpose::ClientPayload),
            base.with_purpose(KdfPurpose::Journal),
            base.with_purpose(KdfPurpose::ManagedAead { writer_epoch: 1 }),
            base.with_purpose(KdfPurpose::ManagedAead { writer_epoch: 2 }),
            base.with_purpose(KdfPurpose::OpSeed(b"dummy-leaves".to_vec())),
            KdfContext {
                collection_id: CollectionId(Uuid::from_u128(9)),
                ..base.clone()
            },
            KdfContext {
                incarnation_id: IncarnationId(Uuid::from_u128(9)),
                ..base.clone()
            },
            KdfContext {
                key_id: KeyId::new("owner/other").unwrap(),
                ..base.clone()
            },
            KdfContext {
                key_epoch: KeyEpoch(4),
                ..base.clone()
            },
            base.with_tenant(TenantId::new("tenant-a").unwrap()),
            base.with_tenant(TenantId::new("tenant-b").unwrap()),
            base.with_purpose(KdfPurpose::ManagedAead { writer_epoch: 1 })
                .with_tenant(TenantId::new("tenant-a").unwrap()),
        ];
        let mut seen = std::collections::HashSet::new();
        seen.insert(*k0.expose());
        for v in variants {
            let k = derive_secret(&master, &v).unwrap();
            assert!(seen.insert(*k.expose()), "collision for {v:?}");
        }
        // Different master, same context.
        let k_other = derive_secret(&SecretKey32::from_bytes([1; 32]), &base).unwrap();
        assert_ne!(k_other.expose(), k0.expose());
        // Deterministic.
        assert_eq!(derive_secret(&master, &base).unwrap(), k0);
        let a = derive_aead_key(&master, &base).unwrap();
        assert_eq!(a.expose(), k0.expose());
    }

    #[test]
    fn hkdf_rejects_bad_lengths() {
        let mut empty: [u8; 0] = [];
        assert!(hkdf_sha256(b"k", b"", &mut empty).is_err());
        let mut big = vec![0u8; 255 * 32 + 1];
        assert!(hkdf_sha256(b"k", b"", &mut big).is_err());
    }
}
