//! `SealedEnvelope` v2/v3 and fixed-size ORAM bucket sealing (design doc §3, §12.1; spec §18).
//!
//! ```text
//! AAD = canonical(ENVELOPE_AAD;
//!         u32 version (= 2), u8 profile tag, uuid collection_id, uuid incarnation_id,
//!         object, str key_id, u64 key_epoch, u32 writer_epoch,
//!         option<digest32> context_digest, u32 plaintext_len)
//! AAD v3 = canonical(ENVELOPE_AAD;
//!         u32 version (= 3), str tenant_id, u8 profile tag, uuid collection_id, …as v2…)
//! object = u8 1 || str logical_id || option<str field_path>                       (Logical)
//!        | u8 2 || str index_name || u64 bucket_id || u64 write_revision          (Bucket)
//! ```
//!
//! Internal Qdrant offsets are never part of the AAD (spec §18). Length bounds are checked
//! before decoding (whole encoded size) and after decoding (every field and their relation).
//! ORAM buckets use the same AAD with `profile`, `writer_epoch = 0` (client keys have no
//! writer epoch) and no context digest; their framing is `nonce || ct || tag` with an exact
//! expected size.

use sec_protocol::canonical::{CanonicalReader, CanonicalWriter};
use sec_protocol::ids::{
    CollectionId, FieldPath, IncarnationId, IndexName, KeyEpoch, KeyId, LogicalId, TenantId,
};
use sec_protocol::profile::Profile;
use sec_protocol::wire::SealedEnvelopeWire;
use sec_protocol::{Digest32, domains};

use crate::aead::{self, AeadKey, NONCE_LEN, Nonce, TAG_LEN};
use crate::{CryptoError, Result, SecretBytes};

pub const ENVELOPE_VERSION: u32 = 2;
/// Tenant-bound envelope (managed AEAD since the tenant binding fix): the AAD also carries the
/// tenant id, and the managed sub-key is derived with the tenant ([`crate::kdf::KdfContext`]).
/// Version 2 envelopes stay open-only for data written before it.
pub const ENVELOPE_VERSION_TENANT: u32 = 3;
const MAX_TENANT_ID: usize = 63;

/// Upper bound of the encoded envelope header (everything except ciphertext bytes).
const MAX_HEADER_BYTES: usize = 1024;
const MAX_LOGICAL_ID: usize = 256;
const MAX_FIELD_PATH: usize = 128;
const MAX_KEY_ID: usize = 128;
const MAX_INDEX_NAME: usize = 32;

/// Logical or physical identity of the encrypted object.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ObjectRef {
    /// A record (or one protected field of it).
    Logical {
        logical_id: LogicalId,
        field_path: Option<FieldPath>,
    },
    /// One ORAM bucket version.
    Bucket {
        index: IndexName,
        bucket_id: u64,
        write_revision: u64,
    },
}

impl ObjectRef {
    fn encode(&self, w: &mut CanonicalWriter) {
        match self {
            ObjectRef::Logical {
                logical_id,
                field_path,
            } => {
                w.u8(1)
                    .str(logical_id.as_str())
                    .opt(field_path.as_ref(), |w, p| {
                        w.str(p.as_str());
                    });
            }
            ObjectRef::Bucket {
                index,
                bucket_id,
                write_revision,
            } => {
                w.u8(2)
                    .str(index.as_str())
                    .u64(*bucket_id)
                    .u64(*write_revision);
            }
        }
    }

    fn decode(r: &mut CanonicalReader<'_>) -> Result<Self> {
        match r.u8()? {
            1 => {
                let logical_id = LogicalId::new(r.str(MAX_LOGICAL_ID)?)?;
                let field_path = r
                    .opt(|r| r.str(MAX_FIELD_PATH).map(str::to_owned))?
                    .map(FieldPath::new)
                    .transpose()?;
                Ok(ObjectRef::Logical {
                    logical_id,
                    field_path,
                })
            }
            2 => Ok(ObjectRef::Bucket {
                index: IndexName::new(r.str(MAX_INDEX_NAME)?)?,
                bucket_id: r.u64()?,
                write_revision: r.u64()?,
            }),
            _ => Err(CryptoError::InvalidInput("unknown envelope object tag")),
        }
    }
}

/// Identity fields known from context (manifest + record), not carried on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeScope {
    pub profile: Profile,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub object: ObjectRef,
    pub context_digest: Option<Digest32>,
}

/// Everything bound into the AAD except `plaintext_len`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeBinding {
    pub profile: Profile,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub object: ObjectRef,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    /// Managed AEAD writer epoch; 0 for client-keyed envelopes.
    pub writer_epoch: u32,
    pub context_digest: Option<Digest32>,
}

impl EnvelopeBinding {
    pub fn from_scope(
        scope: EnvelopeScope,
        key_id: KeyId,
        key_epoch: KeyEpoch,
        writer_epoch: u32,
    ) -> Self {
        EnvelopeBinding {
            profile: scope.profile,
            collection_id: scope.collection_id,
            incarnation_id: scope.incarnation_id,
            object: scope.object,
            key_id,
            key_epoch,
            writer_epoch,
            context_digest: scope.context_digest,
        }
    }

    fn encode_header(&self, tenant: Option<&TenantId>, w: &mut CanonicalWriter) {
        match tenant {
            None => {
                w.u32(ENVELOPE_VERSION);
            }
            Some(t) => {
                w.u32(ENVELOPE_VERSION_TENANT).str(t.as_str());
            }
        }
        w.u8(self.profile.tag())
            .uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid());
        self.object.encode(w);
        w.str(self.key_id.as_str())
            .u64(self.key_epoch.0)
            .u32(self.writer_epoch)
            .opt(self.context_digest.as_ref(), |w, d| {
                w.digest(d);
            });
    }

    /// AAD (version 2) for a plaintext of `plaintext_len` bytes.
    pub fn aad(&self, plaintext_len: u32) -> Vec<u8> {
        self.aad_for(None, plaintext_len)
    }

    /// AAD of version 2 (`tenant = None`) or version 3 (tenant-bound).
    pub fn aad_for(&self, tenant: Option<&TenantId>, plaintext_len: u32) -> Vec<u8> {
        let mut w = CanonicalWriter::new(domains::ENVELOPE_AAD);
        self.encode_header(tenant, &mut w);
        w.u32(plaintext_len);
        w.finish()
    }
}

/// AEAD envelope v2. `Debug` prints the binding and lengths only, never ciphertext bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub binding: EnvelopeBinding,
    /// `Some` for version 3 (tenant-bound) envelopes.
    pub tenant_id: Option<TenantId>,
    pub nonce: Nonce,
    pub plaintext_len: u32,
    /// `ct || tag`; exactly `plaintext_len + 16` bytes.
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for SealedEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedEnvelope")
            .field("binding", &self.binding)
            .field("tenant_bound", &self.tenant_id.is_some())
            .field("plaintext_len", &self.plaintext_len)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

fn check_plaintext_len(len: usize, max_plaintext_len: u32) -> Result<u32> {
    let len = u32::try_from(len).map_err(|_| CryptoError::LimitExceeded("plaintext too large"))?;
    if len > max_plaintext_len {
        return Err(CryptoError::LimitExceeded("plaintext too large"));
    }
    Ok(len)
}

impl SealedEnvelope {
    /// Encrypt `plaintext` bound to `binding`. Nonce uniqueness is the caller's contract
    /// (random nonce under a [`crate::aead::ClientNonceBudget`], or a managed nonce lease).
    pub fn seal(
        key: &AeadKey,
        binding: EnvelopeBinding,
        nonce: Nonce,
        plaintext: &[u8],
        max_plaintext_len: u32,
    ) -> Result<Self> {
        Self::seal_for(key, binding, None, nonce, plaintext, max_plaintext_len)
    }

    /// Version 3: the AAD also binds `tenant` (managed AEAD).
    pub fn seal_tenant(
        key: &AeadKey,
        binding: EnvelopeBinding,
        tenant: TenantId,
        nonce: Nonce,
        plaintext: &[u8],
        max_plaintext_len: u32,
    ) -> Result<Self> {
        Self::seal_for(
            key,
            binding,
            Some(tenant),
            nonce,
            plaintext,
            max_plaintext_len,
        )
    }

    fn seal_for(
        key: &AeadKey,
        binding: EnvelopeBinding,
        tenant_id: Option<TenantId>,
        nonce: Nonce,
        plaintext: &[u8],
        max_plaintext_len: u32,
    ) -> Result<Self> {
        let plaintext_len = check_plaintext_len(plaintext.len(), max_plaintext_len)?;
        let aad = binding.aad_for(tenant_id.as_ref(), plaintext_len);
        let ciphertext = aead::seal(key, &nonce, &aad, plaintext)?;
        Ok(SealedEnvelope {
            binding,
            tenant_id,
            nonce,
            plaintext_len,
            ciphertext,
        })
    }

    fn check_shape(&self, max_plaintext_len: u32) -> Result<()> {
        if self.plaintext_len > max_plaintext_len {
            return Err(CryptoError::LimitExceeded("envelope plaintext too large"));
        }
        if self.ciphertext.len() != self.plaintext_len as usize + TAG_LEN {
            return Err(CryptoError::InvalidInput(
                "envelope ciphertext length mismatch",
            ));
        }
        Ok(())
    }

    /// Decrypt. Checks the length relation and bound first; AEAD failure is
    /// `INTEGRITY_VIOLATION`.
    pub fn open(&self, key: &AeadKey, max_plaintext_len: u32) -> Result<SecretBytes> {
        self.check_shape(max_plaintext_len)?;
        let pt = aead::open(
            key,
            &self.nonce,
            &self
                .binding
                .aad_for(self.tenant_id.as_ref(), self.plaintext_len),
            &self.ciphertext,
        )?;
        if pt.len() != self.plaintext_len as usize {
            return Err(CryptoError::IntegrityViolation(
                "envelope plaintext length mismatch",
            ));
        }
        Ok(pt)
    }

    /// Decrypt only if the envelope is bound to exactly `expected` (`CONTEXT_MISMATCH`
    /// otherwise, before any key use).
    pub fn open_expecting(
        &self,
        key: &AeadKey,
        expected: &EnvelopeBinding,
        max_plaintext_len: u32,
    ) -> Result<SecretBytes> {
        if &self.binding != expected {
            return Err(CryptoError::ContextMismatch(
                "envelope bound to a different object or key",
            ));
        }
        self.open(key, max_plaintext_len)
    }

    /// Wire/storage version: 3 when tenant-bound, else 2.
    pub fn version(&self) -> u32 {
        if self.tenant_id.is_some() {
            ENVELOPE_VERSION_TENANT
        } else {
            ENVELOPE_VERSION
        }
    }

    pub fn to_wire(&self) -> SealedEnvelopeWire {
        SealedEnvelopeWire {
            version: self.version(),
            key_id: self.binding.key_id.clone(),
            key_epoch: self.binding.key_epoch,
            writer_epoch: self.binding.writer_epoch,
            nonce: self.nonce.0.to_vec(),
            ciphertext: self.ciphertext.clone(),
        }
    }

    /// Rebuild an envelope from its wire form plus the identity known from context.
    /// `plaintext_len` is derived from the ciphertext length and bounded.
    /// Only version 2 (client-keyed envelopes have no tenant binding).
    pub fn from_wire(
        wire: &SealedEnvelopeWire,
        scope: EnvelopeScope,
        max_plaintext_len: u32,
    ) -> Result<Self> {
        Self::from_wire_for(wire, scope, None, max_plaintext_len)
    }

    /// Version 3 bound to `tenant`, or a version 2 envelope written before tenant binding
    /// (open-only legacy; new seals always use version 3).
    pub fn from_wire_tenant(
        wire: &SealedEnvelopeWire,
        scope: EnvelopeScope,
        tenant: &TenantId,
        max_plaintext_len: u32,
    ) -> Result<Self> {
        Self::from_wire_for(wire, scope, Some(tenant), max_plaintext_len)
    }

    fn from_wire_for(
        wire: &SealedEnvelopeWire,
        scope: EnvelopeScope,
        tenant: Option<&TenantId>,
        max_plaintext_len: u32,
    ) -> Result<Self> {
        let tenant_id = match (wire.version, tenant) {
            (ENVELOPE_VERSION, _) => None,
            (ENVELOPE_VERSION_TENANT, Some(t)) => Some(t.clone()),
            _ => return Err(CryptoError::InvalidInput("unsupported envelope version")),
        };
        // Bound before touching the ciphertext.
        if wire.ciphertext.len() > max_plaintext_len as usize + TAG_LEN {
            return Err(CryptoError::LimitExceeded("envelope ciphertext too large"));
        }
        if wire.ciphertext.len() < TAG_LEN {
            return Err(CryptoError::InvalidInput(
                "envelope ciphertext shorter than tag",
            ));
        }
        let nonce = Nonce::from_slice(&wire.nonce)?;
        let plaintext_len =
            check_plaintext_len(wire.ciphertext.len() - TAG_LEN, max_plaintext_len)?;
        let env = SealedEnvelope {
            binding: EnvelopeBinding::from_scope(
                scope,
                wire.key_id.clone(),
                wire.key_epoch,
                wire.writer_epoch,
            ),
            tenant_id,
            nonce,
            plaintext_len,
            ciphertext: wire.ciphertext.clone(),
        };
        env.check_shape(max_plaintext_len)?;
        Ok(env)
    }

    /// Self-describing canonical encoding (domain `ENVELOPE`) for durable storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::new(domains::ENVELOPE);
        self.binding.encode_header(self.tenant_id.as_ref(), &mut w);
        w.fixed(&self.nonce.0)
            .u32(self.plaintext_len)
            .bytes(&self.ciphertext);
        w.finish()
    }

    /// Strict decoder: total size bounded before decoding, every field bounded while decoding,
    /// length relations and the plaintext bound checked after decoding; no trailing bytes.
    pub fn from_bytes(bytes: &[u8], max_plaintext_len: u32) -> Result<Self> {
        let max_total = MAX_HEADER_BYTES + max_plaintext_len as usize + TAG_LEN;
        if bytes.len() > max_total {
            return Err(CryptoError::LimitExceeded("encoded envelope too large"));
        }
        let mut r = CanonicalReader::new(bytes, domains::ENVELOPE)?;
        let tenant_id = match r.u32()? {
            ENVELOPE_VERSION => None,
            ENVELOPE_VERSION_TENANT => Some(TenantId::new(r.str(MAX_TENANT_ID)?)?),
            _ => return Err(CryptoError::InvalidInput("unsupported envelope version")),
        };
        let profile = Profile::from_tag(r.u8()?)?;
        let collection_id = CollectionId(r.uuid()?);
        let incarnation_id = IncarnationId(r.uuid()?);
        let object = ObjectRef::decode(&mut r)?;
        let key_id = KeyId::new(r.str(MAX_KEY_ID)?)?;
        let key_epoch = KeyEpoch(r.u64()?);
        let writer_epoch = r.u32()?;
        let context_digest = r.opt(|r| r.digest())?;
        let nonce = Nonce::from_slice(r.fixed(NONCE_LEN)?)?;
        let plaintext_len = r.u32()?;
        let ciphertext = r.bytes(max_plaintext_len as usize + TAG_LEN)?.to_vec();
        r.finish()?;
        let env = SealedEnvelope {
            binding: EnvelopeBinding {
                profile,
                collection_id,
                incarnation_id,
                object,
                key_id,
                key_epoch,
                writer_epoch,
                context_digest,
            },
            tenant_id,
            nonce,
            plaintext_len,
            ciphertext,
        };
        env.check_shape(max_plaintext_len)?;
        Ok(env)
    }
}

// ---------------------------------------------------------------------------------------------
// Fixed-size ORAM buckets (design doc §12.1)
// ---------------------------------------------------------------------------------------------

/// Bucket plaintext header: `"QSB2" | u32be Z | u32be B`.
pub const BUCKET_HEADER_LEN: u32 = 12;
/// Per-slot header: `u32be block_id | u32be leaf`.
pub const SLOT_HEADER_LEN: u32 = 8;

/// `12 + Z * (8 + B)`.
pub fn bucket_plaintext_len(bucket_size: u32, block_size: u32) -> Result<u32> {
    block_size
        .checked_add(SLOT_HEADER_LEN)
        .and_then(|s| s.checked_mul(bucket_size))
        .and_then(|s| s.checked_add(BUCKET_HEADER_LEN))
        .ok_or(CryptoError::InvalidInput("bucket size overflow"))
}

/// `12 (nonce) + 16 (tag) + 12 + Z * (8 + B)`.
pub fn bucket_ciphertext_len(bucket_size: u32, block_size: u32) -> Result<usize> {
    Ok(NONCE_LEN + TAG_LEN + bucket_plaintext_len(bucket_size, block_size)? as usize)
}

/// AAD fields of one bucket version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketAad {
    pub profile: Profile,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub index: IndexName,
    pub bucket_id: u64,
    pub write_revision: u64,
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    /// Exact bucket plaintext length (`bucket_plaintext_len(Z, B)`).
    pub plaintext_len: u32,
}

impl BucketAad {
    pub fn binding(&self) -> EnvelopeBinding {
        EnvelopeBinding {
            profile: self.profile,
            collection_id: self.collection_id,
            incarnation_id: self.incarnation_id,
            object: ObjectRef::Bucket {
                index: self.index.clone(),
                bucket_id: self.bucket_id,
                write_revision: self.write_revision,
            },
            key_id: self.key_id.clone(),
            key_epoch: self.key_epoch,
            writer_epoch: 0,
            context_digest: None,
        }
    }

    pub fn aad(&self) -> Vec<u8> {
        self.binding().aad(self.plaintext_len)
    }

    pub fn framed_len(&self) -> usize {
        NONCE_LEN + TAG_LEN + self.plaintext_len as usize
    }
}

/// Seal one bucket: returns `nonce || ct || tag` of exactly `12 + 16 + plaintext_len` bytes.
pub fn seal_bucket(
    key: &AeadKey,
    aad: &BucketAad,
    nonce: &Nonce,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() != aad.plaintext_len as usize {
        return Err(CryptoError::InvalidInput("bucket plaintext has wrong size"));
    }
    let ct = aead::seal(key, nonce, &aad.aad(), plaintext)?;
    let mut out = Vec::with_capacity(aad.framed_len());
    out.extend_from_slice(&nonce.0);
    out.extend_from_slice(&ct);
    debug_assert_eq!(out.len(), aad.framed_len());
    Ok(out)
}

/// Open one bucket framed as `nonce || ct || tag`; the size must match exactly.
pub fn open_bucket(key: &AeadKey, aad: &BucketAad, framed: &[u8]) -> Result<SecretBytes> {
    if framed.len() != aad.framed_len() {
        return Err(CryptoError::IntegrityViolation(
            "bucket ciphertext has wrong size",
        ));
    }
    let (nonce, ct) = framed.split_at(NONCE_LEN);
    let pt = aead::open(key, &Nonce::from_slice(nonce)?, &aad.aad(), ct)?;
    if pt.len() != aad.plaintext_len as usize {
        return Err(CryptoError::IntegrityViolation(
            "bucket plaintext has wrong size",
        ));
    }
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn binding() -> EnvelopeBinding {
        EnvelopeBinding {
            profile: Profile::ClientCkksStorage,
            collection_id: CollectionId(Uuid::from_u128(1)),
            incarnation_id: IncarnationId(Uuid::from_u128(2)),
            object: ObjectRef::Logical {
                logical_id: LogicalId::new("doc-1").unwrap(),
                field_path: Some(FieldPath::new("body.text").unwrap()),
            },
            key_id: KeyId::new("owner/payload").unwrap(),
            key_epoch: KeyEpoch(3),
            writer_epoch: 0,
            context_digest: Some(Digest32([5; 32])),
        }
    }

    fn scope(b: &EnvelopeBinding) -> EnvelopeScope {
        EnvelopeScope {
            profile: b.profile,
            collection_id: b.collection_id,
            incarnation_id: b.incarnation_id,
            object: b.object.clone(),
            context_digest: b.context_digest,
        }
    }

    #[test]
    fn debug_omits_ciphertext() {
        let key = AeadKey::from_bytes([1; 32]);
        let env = SealedEnvelope::seal(&key, binding(), Nonce([9; 12]), b"secret", 64).unwrap();
        let d = format!("{env:?}");
        assert!(d.contains("ciphertext_len: 22"));
        assert!(!d.contains(&format!("{:?}", env.ciphertext)));
    }

    #[test]
    fn seal_open_roundtrip_wire_and_bytes() {
        let key = AeadKey::from_bytes([1; 32]);
        let env =
            SealedEnvelope::seal(&key, binding(), Nonce([9; 12]), b"secret body", 1024).unwrap();
        assert_eq!(env.plaintext_len, 11);
        assert_eq!(env.ciphertext.len(), 27);
        assert_eq!(env.open(&key, 1024).unwrap().expose(), b"secret body");
        assert_eq!(
            env.open_expecting(&key, &binding(), 1024).unwrap().expose(),
            b"secret body"
        );

        let wire = env.to_wire();
        let back = SealedEnvelope::from_wire(&wire, scope(&binding()), 1024).unwrap();
        assert_eq!(back, env);

        let bytes = env.to_bytes();
        let back = SealedEnvelope::from_bytes(&bytes, 1024).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn tenant_bound_v3_roundtrip_and_isolation() {
        let key = AeadKey::from_bytes([1; 32]);
        let ta = TenantId::new("tenant-a").unwrap();
        let tb = TenantId::new("tenant-b").unwrap();
        let env = SealedEnvelope::seal_tenant(
            &key,
            binding(),
            ta.clone(),
            Nonce([9; 12]),
            b"secret body",
            1024,
        )
        .unwrap();
        assert_eq!(env.version(), ENVELOPE_VERSION_TENANT);
        assert_eq!(env.open(&key, 1024).unwrap().expose(), b"secret body");
        // The same bytes under the same key but another tenant (or no tenant) never open.
        let mut moved = env.clone();
        moved.tenant_id = Some(tb.clone());
        assert!(matches!(
            moved.open(&key, 1024),
            Err(CryptoError::IntegrityViolation(_))
        ));
        let mut v2 = env.clone();
        v2.tenant_id = None;
        assert!(v2.open(&key, 1024).is_err());

        let wire = env.to_wire();
        assert_eq!(wire.version, ENVELOPE_VERSION_TENANT);
        // The tenant-less decoder refuses v3; the tenant decoder binds the caller's tenant.
        assert!(SealedEnvelope::from_wire(&wire, scope(&binding()), 1024).is_err());
        let back = SealedEnvelope::from_wire_tenant(&wire, scope(&binding()), &ta, 1024).unwrap();
        assert_eq!(back, env);
        let foreign =
            SealedEnvelope::from_wire_tenant(&wire, scope(&binding()), &tb, 1024).unwrap();
        assert!(foreign.open(&key, 1024).is_err());
        let bytes = env.to_bytes();
        assert_eq!(SealedEnvelope::from_bytes(&bytes, 1024).unwrap(), env);

        // Legacy v2 envelopes stay open-only through the tenant decoder.
        let old = SealedEnvelope::seal(&key, binding(), Nonce([8; 12]), b"old", 64).unwrap();
        let back =
            SealedEnvelope::from_wire_tenant(&old.to_wire(), scope(&binding()), &ta, 64).unwrap();
        assert_eq!(back.tenant_id, None);
        assert_eq!(back.open(&key, 64).unwrap().expose(), b"old");
    }

    #[test]
    fn every_bound_field_matters() {
        let key = AeadKey::from_bytes([1; 32]);
        let env = SealedEnvelope::seal(&key, binding(), Nonce([9; 12]), b"pt", 64).unwrap();
        type Mutation = Box<dyn Fn(&mut EnvelopeBinding)>;
        let mutations: Vec<Mutation> = vec![
            Box::new(|b| b.profile = Profile::TrustedCkks),
            Box::new(|b| b.collection_id = CollectionId(Uuid::from_u128(7))),
            Box::new(|b| b.incarnation_id = IncarnationId(Uuid::from_u128(7))),
            Box::new(|b| {
                b.object = ObjectRef::Logical {
                    logical_id: LogicalId::new("doc-2").unwrap(),
                    field_path: Some(FieldPath::new("body.text").unwrap()),
                }
            }),
            Box::new(|b| {
                b.object = ObjectRef::Logical {
                    logical_id: LogicalId::new("doc-1").unwrap(),
                    field_path: None,
                }
            }),
            Box::new(|b| b.key_id = KeyId::new("owner/other").unwrap()),
            Box::new(|b| b.key_epoch = KeyEpoch(4)),
            Box::new(|b| b.writer_epoch = 1),
            Box::new(|b| b.context_digest = None),
        ];
        for m in mutations {
            let mut t = env.clone();
            m(&mut t.binding);
            assert!(matches!(
                t.open(&key, 64),
                Err(CryptoError::IntegrityViolation(_))
            ));
            assert!(matches!(
                env.open_expecting(&key, &t.binding, 64),
                Err(CryptoError::ContextMismatch(_))
            ));
        }
    }

    #[test]
    fn length_checks_before_and_after_decode() {
        let key = AeadKey::from_bytes([1; 32]);
        let env = SealedEnvelope::seal(&key, binding(), Nonce([9; 12]), &[7u8; 100], 1024).unwrap();
        // Seal enforces the bound.
        assert!(matches!(
            SealedEnvelope::seal(&key, binding(), Nonce([9; 12]), &[7u8; 101], 100),
            Err(CryptoError::LimitExceeded(_))
        ));
        // Decode with a tighter bound fails before allocation of the ciphertext.
        let bytes = env.to_bytes();
        assert!(SealedEnvelope::from_bytes(&bytes, 99).is_err());
        assert!(matches!(
            SealedEnvelope::from_bytes(&vec![0u8; 2000], 10),
            Err(CryptoError::LimitExceeded(_))
        ));
        // Trailing byte.
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(SealedEnvelope::from_bytes(&extra, 1024).is_err());
        // Truncated.
        assert!(SealedEnvelope::from_bytes(&bytes[..bytes.len() - 1], 1024).is_err());
        // plaintext_len inconsistent with ciphertext (after-decode check).
        let mut bad = env.clone();
        bad.plaintext_len = 99;
        assert!(SealedEnvelope::from_bytes(&bad.to_bytes(), 1024).is_err());
        assert!(bad.open(&key, 1024).is_err());
        // open() enforces the bound too.
        assert!(matches!(
            env.open(&key, 99),
            Err(CryptoError::LimitExceeded(_))
        ));
        // Wire: oversize, short and wrong version/nonce.
        let wire = env.to_wire();
        assert!(SealedEnvelope::from_wire(&wire, scope(&binding()), 99).is_err());
        let mut w2 = wire.clone();
        w2.ciphertext.truncate(10);
        assert!(SealedEnvelope::from_wire(&w2, scope(&binding()), 1024).is_err());
        let mut w3 = wire.clone();
        w3.version = 1;
        assert!(SealedEnvelope::from_wire(&w3, scope(&binding()), 1024).is_err());
        let mut w4 = wire.clone();
        w4.nonce.pop();
        assert!(SealedEnvelope::from_wire(&w4, scope(&binding()), 1024).is_err());
        // Wrong scope at open.
        let mut other_scope = scope(&binding());
        other_scope.context_digest = Some(Digest32([6; 32]));
        let env2 = SealedEnvelope::from_wire(&wire, other_scope, 1024).unwrap();
        assert!(env2.open(&key, 1024).is_err());
    }

    #[test]
    fn decode_rejects_bad_tags() {
        let key = AeadKey::from_bytes([1; 32]);
        let mut b = binding();
        b.object = ObjectRef::Bucket {
            index: IndexName::new("hnsw").unwrap(),
            bucket_id: 3,
            write_revision: 4,
        };
        let env = SealedEnvelope::seal(&key, b, Nonce([9; 12]), b"x", 16).unwrap();
        let bytes = env.to_bytes();
        assert_eq!(SealedEnvelope::from_bytes(&bytes, 16).unwrap(), env);
        // Corrupt the profile tag (right after domain + u32 version).
        let off = 4 + domains::ENVELOPE.len() + 4;
        let mut t = bytes.clone();
        t[off] = 0xEE;
        assert!(SealedEnvelope::from_bytes(&t, 16).is_err());
        // Corrupt the object tag.
        let mut t = bytes.clone();
        t[off + 1 + 32] = 9;
        assert!(SealedEnvelope::from_bytes(&t, 16).is_err());
    }

    fn bucket_aad(rev: u64) -> BucketAad {
        BucketAad {
            profile: Profile::PrivateAnnIdsHidden,
            collection_id: CollectionId(Uuid::from_u128(1)),
            incarnation_id: IncarnationId(Uuid::from_u128(2)),
            index: IndexName::new("hnsw").unwrap(),
            bucket_id: 5,
            write_revision: rev,
            key_id: KeyId::new("owner/pi").unwrap(),
            key_epoch: KeyEpoch(1),
            plaintext_len: bucket_plaintext_len(4, 16).unwrap(),
        }
    }

    #[test]
    fn bucket_sizes_and_roundtrip() {
        assert_eq!(bucket_plaintext_len(4, 16).unwrap(), 12 + 4 * 24);
        assert_eq!(bucket_ciphertext_len(4, 16).unwrap(), 12 + 16 + 12 + 96);
        assert!(bucket_plaintext_len(u32::MAX, u32::MAX).is_err());
        let key = AeadKey::from_bytes([2; 32]);
        let a = bucket_aad(7);
        let pt = vec![0xABu8; a.plaintext_len as usize];
        let framed = seal_bucket(&key, &a, &Nonce([3; 12]), &pt).unwrap();
        assert_eq!(framed.len(), bucket_ciphertext_len(4, 16).unwrap());
        assert_eq!(&framed[..12], &[3; 12]);
        assert_eq!(open_bucket(&key, &a, &framed).unwrap().expose(), &pt[..]);
        // Wrong write revision / bucket / size.
        assert!(open_bucket(&key, &bucket_aad(8), &framed).is_err());
        let mut other = a.clone();
        other.bucket_id = 6;
        assert!(open_bucket(&key, &other, &framed).is_err());
        assert!(open_bucket(&key, &a, &framed[..framed.len() - 1]).is_err());
        assert!(seal_bucket(&key, &a, &Nonce([3; 12]), &pt[1..]).is_err());
        let mut flipped = framed.clone();
        flipped[20] ^= 1;
        assert!(matches!(
            open_bucket(&key, &a, &flipped),
            Err(CryptoError::IntegrityViolation(_))
        ));
    }
}
