//! Ed25519 signatures (ring) and typed sign/verify helpers for every v2 signed message
//! (design doc §2.4, §2.5, §3, §12).
//!
//! Signatures are always made over a domain-separated canonical message (never over JSON).
//! Every verification failure, including a key-id or algorithm mismatch, maps to
//! [`CryptoError::SignatureInvalid`] (public code `SIGNATURE_INVALID`).

use std::fmt;

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sec_protocol::canonical::{CanonicalEncode, CanonicalWriter};
use sec_protocol::head::{SignedStateHead, StateHead, head_signing_message};
use sec_protocol::ids::{CollectionId, IncarnationId, KeyId, RequestId, TenantId};
use sec_protocol::manifest::{
    AuthorityRef, SecurityManifest, Signature, SignedManifest, SigningKeyRef,
    manifest_signing_message,
};
use sec_protocol::profile::SignatureAlgorithm;
use sec_protocol::request::{Receipt, SignedReceipt};
use sec_protocol::wire::{
    AbandonSessionRequest, ExportManifest, OpenSessionRequest, PrivateCommitBinding, RecordView,
    RecordWrite, SessionGrant, SessionKind, SignedExportManifest, SignedSessionGrant,
    ckks_query_signing_message, private_abandon_signing_message, private_commit_signing_message,
    private_open_signing_message, record_signing_message, record_signing_message_parts,
};
use sec_protocol::{Digest32, domains};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
pub const SEED_LEN: usize = 32;

/// Ed25519 signing key. Holds its 32-byte seed (zeroized on drop); `Debug` is redacted.
pub struct SigningKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    pair: Ed25519KeyPair,
}

impl SigningKey {
    /// Deterministic key from a 32-byte seed (RFC 8032 private key). Used for test vectors and
    /// for owner keys restored from storage.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| CryptoError::InvalidInput("invalid Ed25519 seed"))?;
        Ok(SigningKey {
            seed: Zeroizing::new(*seed),
            pair,
        })
    }

    pub fn from_seed_slice(seed: &[u8]) -> Result<Self> {
        let mut arr: Zeroizing<[u8; SEED_LEN]> = Zeroizing::new([0u8; SEED_LEN]);
        if seed.len() != SEED_LEN {
            return Err(CryptoError::InvalidInput("Ed25519 seed must be 32 bytes"));
        }
        arr.copy_from_slice(seed);
        Self::from_seed(&arr)
    }

    /// Fresh key from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        crate::rng::fill(&mut seed[..])?;
        Self::from_seed(&seed)
    }

    /// The secret seed, for owner-side storage only.
    pub fn expose_seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk.copy_from_slice(self.pair.public_key().as_ref());
        VerifyingKey(pk)
    }

    /// Public reference as listed in manifests.
    pub fn key_ref(&self, key_id: KeyId) -> SigningKeyRef {
        SigningKeyRef {
            key_id,
            alg: SignatureAlgorithm::Ed25519,
            public_key: self.verifying_key().0.to_vec(),
        }
    }

    /// Raw Ed25519 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(self.pair.sign(message).as_ref());
        out
    }

    /// Protocol `Signature` over `message`, labelled with `key_id`.
    pub fn sign_message(&self, key_id: &KeyId, message: &[u8]) -> Signature {
        Signature {
            key_id: key_id.clone(),
            alg: SignatureAlgorithm::Ed25519,
            bytes: self.sign(message).to_vec(),
        }
    }
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        SigningKey::from_seed(&self.seed).expect("seed was valid at construction")
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SigningKey(public={}, seed=<redacted>)",
            sec_protocol::b64::encode(self.pair.public_key().as_ref())
        )
    }
}

/// Ed25519 public key (32 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey(pub [u8; PUBLIC_KEY_LEN]);

impl VerifyingKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        Ok(VerifyingKey(bytes.try_into().map_err(|_| {
            CryptoError::InvalidInput("Ed25519 public key must be 32 bytes")
        })?))
    }

    /// Public key of a manifest key reference (algorithm must be Ed25519).
    pub fn from_key_ref(key: &SigningKeyRef) -> Result<Self> {
        if key.alg != SignatureAlgorithm::Ed25519 {
            return Err(CryptoError::SignatureInvalid);
        }
        Self::from_slice(&key.public_key).map_err(|_| CryptoError::SignatureInvalid)
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Verify a raw signature. Any failure is `SignatureInvalid`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() != SIGNATURE_LEN {
            return Err(CryptoError::SignatureInvalid);
        }
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(message, signature)
            .map_err(|_| CryptoError::SignatureInvalid)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({})", sec_protocol::b64::encode(&self.0))
    }
}

/// Verify a protocol `Signature` against a manifest key reference: key id and algorithm must
/// match exactly, then the Ed25519 signature must verify.
pub fn verify_message(key: &SigningKeyRef, message: &[u8], signature: &Signature) -> Result<()> {
    if signature.key_id != key.key_id
        || signature.alg != SignatureAlgorithm::Ed25519
        || key.alg != SignatureAlgorithm::Ed25519
    {
        return Err(CryptoError::SignatureInvalid);
    }
    VerifyingKey::from_key_ref(key)?.verify(message, &signature.bytes)
}

/// Pick the key in `keys` named by `signature.key_id`, then verify.
pub fn verify_with_any(
    keys: &[SigningKeyRef],
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    let key = keys
        .iter()
        .find(|k| k.key_id == signature.key_id)
        .ok_or(CryptoError::SignatureInvalid)?;
    verify_message(key, message, signature)
}

// ---------------------------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------------------------

pub fn manifest_message(manifest: &SecurityManifest) -> Vec<u8> {
    manifest_signing_message(&manifest.manifest_digest())
}

pub fn sign_manifest(key: &SigningKey, key_id: &KeyId, manifest: &SecurityManifest) -> Signature {
    key.sign_message(key_id, &manifest_message(manifest))
}

pub fn verify_manifest(
    key: &SigningKeyRef,
    manifest: &SecurityManifest,
    sig: &Signature,
) -> Result<()> {
    verify_message(key, &manifest_message(manifest), sig)
}

/// Verify a signed manifest against the authority it declares: owner keys listed in the
/// manifest for `AuthorityRef::Owner`, the service key for `AuthorityRef::Service`.
///
/// The caller must still pin *which* authority it trusts (e.g. the service compares the
/// service key with its own configuration; the client compares owner keys with its own).
pub fn verify_signed_manifest(signed: &SignedManifest) -> Result<()> {
    let m = &signed.manifest;
    match &m.authority {
        AuthorityRef::Owner => verify_with_any(
            &m.owner_signing_keys,
            &manifest_message(m),
            &signed.signature,
        ),
        AuthorityRef::Service { key } => verify_manifest(key, m, &signed.signature),
    }
}

// ---------------------------------------------------------------------------------------------
// State head
// ---------------------------------------------------------------------------------------------

pub fn head_message(head: &StateHead) -> Vec<u8> {
    head_signing_message(&head.canonical_digest())
}

pub fn sign_head(key: &SigningKey, key_id: &KeyId, head: &StateHead) -> Signature {
    key.sign_message(key_id, &head_message(head))
}

pub fn verify_head(key: &SigningKeyRef, head: &StateHead, sig: &Signature) -> Result<()> {
    verify_message(key, &head_message(head), sig)
}

pub fn verify_signed_head(key: &SigningKeyRef, signed: &SignedStateHead) -> Result<()> {
    verify_head(key, &signed.head, &signed.signature)
}

// ---------------------------------------------------------------------------------------------
// Private commit binding
// ---------------------------------------------------------------------------------------------

pub fn private_commit_message(binding: &PrivateCommitBinding) -> Vec<u8> {
    private_commit_signing_message(&binding.canonical_digest())
}

pub fn sign_private_commit(
    key: &SigningKey,
    key_id: &KeyId,
    binding: &PrivateCommitBinding,
) -> Signature {
    key.sign_message(key_id, &private_commit_message(binding))
}

pub fn verify_private_commit(
    key: &SigningKeyRef,
    binding: &PrivateCommitBinding,
    sig: &Signature,
) -> Result<()> {
    verify_message(key, &private_commit_message(binding), sig)
}

// ---------------------------------------------------------------------------------------------
// Client-produced records
// ---------------------------------------------------------------------------------------------

/// Identity a record signature is bound to.
#[derive(Debug, Clone, Copy)]
pub struct RecordScope<'a> {
    pub tenant: &'a TenantId,
    pub collection: &'a CollectionId,
    pub incarnation: &'a IncarnationId,
}

/// Owner signature over [`record_signing_message`]. The record's own `signature` field is not
/// part of the message, so the result can be stored into it.
pub fn sign_record(
    key: &SigningKey,
    key_id: &KeyId,
    scope: RecordScope<'_>,
    record: &RecordWrite,
) -> Signature {
    key.sign_message(
        key_id,
        &record_signing_message(scope.tenant, scope.collection, scope.incarnation, record),
    )
}

/// Verify `record.signature` (required) against the owner key named by it.
pub fn verify_record(
    owner_keys: &[SigningKeyRef],
    scope: RecordScope<'_>,
    record: &RecordWrite,
) -> Result<()> {
    let sig = record
        .signature
        .as_ref()
        .ok_or(CryptoError::SignatureInvalid)?;
    let msg = record_signing_message(scope.tenant, scope.collection, scope.incarnation, record);
    verify_with_any(owner_keys, &msg, sig)
}

/// Verify the owner signature of a stored record as returned by `records:get` or an export:
/// the same message as [`verify_record`], rebuilt from the view (required `signature`).
pub fn verify_record_view(
    owner_keys: &[SigningKeyRef],
    scope: RecordScope<'_>,
    record: &RecordView,
) -> Result<()> {
    let sig = record
        .signature
        .as_ref()
        .ok_or(CryptoError::SignatureInvalid)?;
    let msg = record_signing_message_parts(
        scope.tenant,
        scope.collection,
        scope.incarnation,
        &record.signed_parts(),
    );
    verify_with_any(owner_keys, &msg, sig)
}

// ---------------------------------------------------------------------------------------------
// CKKS query authorization (spec §12.3)
// ---------------------------------------------------------------------------------------------

/// Everything an owner binds when authorizing evaluation/decryption of a CKKS query.
#[derive(Debug, Clone, Copy)]
pub struct CkksQueryAuthorization<'a> {
    pub tenant: &'a TenantId,
    pub collection: &'a CollectionId,
    pub incarnation: &'a IncarnationId,
    pub request_id: &'a RequestId,
    pub context_digest: &'a Digest32,
    /// SHA-256 of the raw query ciphertext (recomputed by the verifier, never trusted).
    pub ciphertext_digest: &'a Digest32,
    pub revision: Option<u64>,
    pub limit: u32,
    /// [`sec_protocol::wire::public_filter_digest`] of the request filter.
    pub filter_digest: &'a Digest32,
    pub with_public: bool,
    /// The authorization is refused after this time.
    pub expires_at_unix_ms: u64,
}

impl CkksQueryAuthorization<'_> {
    pub fn message(&self) -> Vec<u8> {
        ckks_query_signing_message(
            self.tenant,
            self.collection,
            self.incarnation,
            self.request_id,
            self.context_digest,
            self.ciphertext_digest,
            self.revision,
            self.limit,
            self.filter_digest,
            self.with_public,
            self.expires_at_unix_ms,
        )
    }
}

pub fn sign_ckks_query(
    key: &SigningKey,
    key_id: &KeyId,
    auth: &CkksQueryAuthorization<'_>,
) -> Signature {
    key.sign_message(key_id, &auth.message())
}

pub fn verify_ckks_query(
    owner_keys: &[SigningKeyRef],
    auth: &CkksQueryAuthorization<'_>,
    sig: &Signature,
) -> Result<()> {
    verify_with_any(owner_keys, &auth.message(), sig)
}

// ---------------------------------------------------------------------------------------------
// Private session open / abandon authorization (owner)
// ---------------------------------------------------------------------------------------------

/// Owner signature over [`sec_protocol::wire::private_open_signing_message`].
#[allow(clippy::too_many_arguments)]
pub fn sign_private_open(
    key: &SigningKey,
    key_id: &KeyId,
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    request_id: &RequestId,
    kind: &SessionKind,
    ttl_ms: u64,
    baseline_revision: u64,
    expires_at_unix_ms: u64,
) -> Signature {
    key.sign_message(
        key_id,
        &private_open_signing_message(
            tenant,
            collection,
            incarnation,
            request_id,
            kind,
            ttl_ms,
            baseline_revision,
            expires_at_unix_ms,
        ),
    )
}

/// Verify an open request's owner signature against the named owner key.
pub fn verify_private_open(
    owner_key: &SigningKeyRef,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    req: &OpenSessionRequest,
) -> Result<()> {
    if req.owner_signature.key_id != req.owner_key_id || owner_key.key_id != req.owner_key_id {
        return Err(CryptoError::SignatureInvalid);
    }
    let msg = private_open_signing_message(
        &req.tenant_id,
        collection,
        incarnation,
        &req.request_id,
        &req.kind,
        req.ttl_ms,
        req.baseline_revision,
        req.expires_at_unix_ms,
    );
    verify_message(owner_key, &msg, &req.owner_signature)
}

/// Owner signature over [`sec_protocol::wire::private_abandon_signing_message`].
#[allow(clippy::too_many_arguments)]
pub fn sign_private_abandon(
    key: &SigningKey,
    key_id: &KeyId,
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    request_id: &RequestId,
    baseline_revision: u64,
    expires_at_unix_ms: u64,
) -> Signature {
    key.sign_message(
        key_id,
        &private_abandon_signing_message(
            tenant,
            collection,
            incarnation,
            request_id,
            baseline_revision,
            expires_at_unix_ms,
        ),
    )
}

/// Verify an abandon request's owner signature (any listed owner key).
pub fn verify_private_abandon(
    owner_keys: &[SigningKeyRef],
    collection: &CollectionId,
    incarnation: &IncarnationId,
    req: &AbandonSessionRequest,
) -> Result<()> {
    let msg = private_abandon_signing_message(
        &req.tenant_id,
        collection,
        incarnation,
        &req.request_id,
        req.baseline_revision,
        req.expires_at_unix_ms,
    );
    verify_with_any(owner_keys, &msg, &req.owner_signature)
}

// ---------------------------------------------------------------------------------------------
// Service-authority messages: session grant, receipt, export manifest
// ---------------------------------------------------------------------------------------------

fn digest_message(domain: &'static str, digest: &Digest32) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domain);
    w.digest(digest);
    w.finish()
}

/// `canonical(SESSION_GRANT_SIGNATURE; SessionGrant::canonical_digest)`.
pub fn session_grant_message(grant: &SessionGrant) -> Vec<u8> {
    digest_message(domains::SESSION_GRANT_SIGNATURE, &grant.canonical_digest())
}

/// `canonical(RECEIPT_SIGNATURE; Receipt::canonical_digest)`.
pub fn receipt_message(receipt: &Receipt) -> Vec<u8> {
    digest_message(domains::RECEIPT_SIGNATURE, &receipt.canonical_digest())
}

/// `canonical(EXPORT_MANIFEST_SIGNATURE; ExportManifest::canonical_digest)`.
pub fn export_manifest_message(manifest: &ExportManifest) -> Vec<u8> {
    digest_message(
        domains::EXPORT_MANIFEST_SIGNATURE,
        &manifest.canonical_digest(),
    )
}

pub fn sign_session_grant(
    key: &SigningKey,
    key_id: &KeyId,
    grant: SessionGrant,
) -> SignedSessionGrant {
    let signature = key.sign_message(key_id, &session_grant_message(&grant));
    SignedSessionGrant { grant, signature }
}

pub fn verify_session_grant(key: &SigningKeyRef, signed: &SignedSessionGrant) -> Result<()> {
    verify_message(
        key,
        &session_grant_message(&signed.grant),
        &signed.signature,
    )
}

/// Digest of a signed session grant, used as `PrivateCommitBinding::recovery_grant_digest`.
/// Covers the grant digest and the signature bytes.
pub fn signed_session_grant_digest(signed: &SignedSessionGrant) -> Digest32 {
    let mut w = CanonicalWriter::new(domains::SESSION_GRANT_SIGNATURE);
    w.digest(&signed.grant.canonical_digest())
        .str(signed.signature.key_id.as_str())
        .u8(signed.signature.alg.tag())
        .bytes(&signed.signature.bytes);
    w.digest_sha256()
}

pub fn sign_receipt(key: &SigningKey, key_id: &KeyId, receipt: Receipt) -> SignedReceipt {
    let signature = key.sign_message(key_id, &receipt_message(&receipt));
    SignedReceipt { receipt, signature }
}

pub fn verify_receipt(key: &SigningKeyRef, signed: &SignedReceipt) -> Result<()> {
    verify_message(key, &receipt_message(&signed.receipt), &signed.signature)
}

pub fn sign_export_manifest(
    key: &SigningKey,
    key_id: &KeyId,
    manifest: ExportManifest,
) -> SignedExportManifest {
    let signature = key.sign_message(key_id, &export_manifest_message(&manifest));
    SignedExportManifest {
        manifest,
        signature,
    }
}

pub fn verify_export_manifest(key: &SigningKeyRef, signed: &SignedExportManifest) -> Result<()> {
    verify_message(
        key,
        &export_manifest_message(&signed.manifest),
        &signed.signature,
    )
}

#[cfg(test)]
mod tests {
    use sec_protocol::head::RootEntry;
    use sec_protocol::ids::{FenceToken, IndexName, SessionId};
    use sec_protocol::profile::Operation;
    use sec_protocol::request::OperationStatus;
    use sec_protocol::wire::SessionKind;
    use uuid::Uuid;

    use super::*;

    fn kid(s: &str) -> KeyId {
        KeyId::new(s).unwrap()
    }

    #[test]
    fn rfc8032_test_vector_1() {
        // RFC 8032 §7.1 TEST 1 (empty message).
        let seed: [u8; 32] = data_encoding::HEXLOWER
            .decode(b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
        let sk = SigningKey::from_seed(&seed).unwrap();
        assert_eq!(
            data_encoding::HEXLOWER.encode(sk.verifying_key().as_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = sk.sign(b"");
        assert_eq!(
            data_encoding::HEXLOWER.encode(&sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        sk.verifying_key().verify(b"", &sig).unwrap();
        assert_eq!(
            sk.verifying_key().verify(b"x", &sig).unwrap_err(),
            CryptoError::SignatureInvalid
        );
    }

    #[test]
    fn debug_redacts_seed_and_clone_works() {
        let sk = SigningKey::from_seed(&[9; 32]).unwrap();
        let d = format!("{sk:?}");
        assert!(d.contains("<redacted>"));
        assert!(!d.contains("CQkJ")); // b64 of 0x09 bytes
        let c = sk.clone();
        assert_eq!(c.verifying_key(), sk.verifying_key());
    }

    #[test]
    fn verify_message_checks_key_id_and_length() {
        let sk = SigningKey::generate().unwrap();
        let kr = sk.key_ref(kid("owner/a"));
        let sig = sk.sign_message(&kid("owner/a"), b"m");
        verify_message(&kr, b"m", &sig).unwrap();
        let mut other_id = sig.clone();
        other_id.key_id = kid("owner/b");
        assert_eq!(
            verify_message(&kr, b"m", &other_id),
            Err(CryptoError::SignatureInvalid)
        );
        let mut short = sig.clone();
        short.bytes.pop();
        assert_eq!(
            verify_message(&kr, b"m", &short),
            Err(CryptoError::SignatureInvalid)
        );
        let mut bad_pk = kr.clone();
        bad_pk.public_key.pop();
        assert_eq!(
            verify_message(&bad_pk, b"m", &sig),
            Err(CryptoError::SignatureInvalid)
        );
        assert_eq!(
            sec_protocol::SecError::from(verify_message(&kr, b"x", &sig).unwrap_err()).code,
            sec_protocol::ErrorCode::SignatureInvalid
        );
        let other = SigningKey::generate().unwrap();
        let keys = vec![other.key_ref(kid("owner/z")), kr.clone()];
        verify_with_any(&keys, b"m", &sig).unwrap();
        assert!(verify_with_any(&keys[..1], b"m", &sig).is_err());
    }

    fn head() -> StateHead {
        StateHead {
            collection_id: CollectionId(Uuid::from_u128(1)),
            incarnation_id: IncarnationId(Uuid::from_u128(2)),
            manifest_digest: Digest32([3; 32]),
            data_generation: 4,
            access_revision: 5,
            root_set: vec![RootEntry {
                index: IndexName::new("hnsw").unwrap(),
                root: Digest32([6; 32]),
            }],
            client_checkpoint_commitment: Some(Digest32([7; 32])),
            last_request_digest: None,
        }
    }

    #[test]
    fn head_sign_verify_and_tamper() {
        let sk = SigningKey::from_seed(&[1; 32]).unwrap();
        let kr = sk.key_ref(kid("owner/h"));
        let h = head();
        let signed = SignedStateHead {
            head: h.clone(),
            signature: sign_head(&sk, &kid("owner/h"), &h),
        };
        verify_signed_head(&kr, &signed).unwrap();
        let mut t = signed.clone();
        t.head.access_revision += 1;
        assert!(verify_signed_head(&kr, &t).is_err());
        // Message is domain separated from the raw digest.
        assert_ne!(head_message(&h), h.canonical_digest().0.to_vec());
    }

    fn receipt() -> Receipt {
        Receipt {
            tenant_id: TenantId::new("t1").unwrap(),
            collection_id: CollectionId(Uuid::from_u128(1)),
            incarnation_id: IncarnationId(Uuid::from_u128(2)),
            request_id: RequestId::new("r-1").unwrap(),
            request_digest: Digest32([1; 32]),
            operation: Operation::WriteRecords,
            status: OperationStatus::Committed,
            data_generation: 3,
            access_revision: 3,
            root_set: vec![],
            checkpoint_commitment: None,
            committed_at_unix_ms: 1000,
        }
    }

    #[test]
    fn receipt_and_grant_roundtrip() {
        let sk = SigningKey::from_seed(&[2; 32]).unwrap();
        let kr = sk.key_ref(kid("service/authority"));
        let signed = sign_receipt(&sk, &kid("service/authority"), receipt());
        verify_receipt(&kr, &signed).unwrap();
        let mut t = signed.clone();
        t.receipt.data_generation = 9;
        assert_eq!(verify_receipt(&kr, &t), Err(CryptoError::SignatureInvalid));

        let grant = SessionGrant {
            session_id: SessionId(Uuid::from_u128(9)),
            collection_id: CollectionId(Uuid::from_u128(1)),
            incarnation_id: IncarnationId(Uuid::from_u128(2)),
            kind: SessionKind::Search,
            lease_generation: 1,
            fence: FenceToken(2),
            baseline_revision: 3,
            baseline_roots: vec![],
            expires_at_unix_ms: 4,
            recorded_windows: vec![],
            original_commit_digest: None,
        };
        let sg = sign_session_grant(&sk, &kid("service/authority"), grant);
        verify_session_grant(&kr, &sg).unwrap();
        let d1 = signed_session_grant_digest(&sg);
        let mut sg2 = sg.clone();
        sg2.grant.fence = FenceToken(3);
        assert!(verify_session_grant(&kr, &sg2).is_err());
        assert_ne!(d1, signed_session_grant_digest(&sg2));
        // Receipt and grant messages never collide even for equal digests.
        assert_ne!(
            digest_message(domains::RECEIPT_SIGNATURE, &Digest32::ZERO),
            digest_message(domains::SESSION_GRANT_SIGNATURE, &Digest32::ZERO)
        );
    }

    #[test]
    fn ckks_query_authorization() {
        let sk = SigningKey::from_seed(&[4; 32]).unwrap();
        let keys = vec![sk.key_ref(kid("owner/q"))];
        let tenant = TenantId::new("t1").unwrap();
        let coll = CollectionId(Uuid::from_u128(1));
        let inc = IncarnationId(Uuid::from_u128(2));
        let rid = RequestId::new("q-1").unwrap();
        let ctx = Digest32([1; 32]);
        let ctd = sec_protocol::sha256(b"ciphertext");
        let auth = CkksQueryAuthorization {
            tenant: &tenant,
            collection: &coll,
            incarnation: &inc,
            request_id: &rid,
            context_digest: &ctx,
            ciphertext_digest: &ctd,
            revision: Some(3),
            limit: 10,
            filter_digest: &sec_protocol::wire::public_filter_digest(None),
            with_public: false,
            expires_at_unix_ms: 1_000,
        };
        let sig = sign_ckks_query(&sk, &kid("owner/q"), &auth);
        verify_ckks_query(&keys, &auth, &sig).unwrap();
        let other = CkksQueryAuthorization { limit: 11, ..auth };
        assert!(verify_ckks_query(&keys, &other, &sig).is_err());
        // The filter, with_public and the expiry are bound too.
        let filter = sec_protocol::wire::PublicFilter::Match {
            path: sec_protocol::ids::FieldPath::new("category").unwrap(),
            value: sec_protocol::wire::PublicValue::Keyword("x".into()),
        };
        let fd = sec_protocol::wire::public_filter_digest(Some(&filter));
        let other = CkksQueryAuthorization {
            filter_digest: &fd,
            ..auth
        };
        assert!(verify_ckks_query(&keys, &other, &sig).is_err());
        let other = CkksQueryAuthorization {
            with_public: true,
            ..auth
        };
        assert!(verify_ckks_query(&keys, &other, &sig).is_err());
        let other = CkksQueryAuthorization {
            expires_at_unix_ms: 2_000,
            ..auth
        };
        assert!(verify_ckks_query(&keys, &other, &sig).is_err());
    }

    #[test]
    fn private_open_and_abandon_authorization() {
        use sec_protocol::wire::{AbandonSessionRequest, OpenSessionRequest, SessionKind};
        let sk = SigningKey::from_seed(&[5; 32]).unwrap();
        let other_sk = SigningKey::from_seed(&[6; 32]).unwrap();
        let k = kid("owner/p");
        let key = sk.key_ref(k.clone());
        let tenant = TenantId::new("t1").unwrap();
        let coll = CollectionId(Uuid::from_u128(1));
        let inc = IncarnationId(Uuid::from_u128(2));
        let rid = RequestId::new("open-1").unwrap();
        let sign = |sk: &SigningKey, kind: &SessionKind, rev: u64| {
            sign_private_open(sk, &k, &tenant, &coll, &inc, &rid, kind, 60_000, rev, 7_000)
        };
        let req = OpenSessionRequest {
            tenant_id: tenant.clone(),
            request_id: rid.clone(),
            kind: SessionKind::Search,
            ttl_ms: 60_000,
            owner_key_id: k.clone(),
            baseline_revision: 4,
            expires_at_unix_ms: 7_000,
            owner_signature: sign(&sk, &SessionKind::Search, 4),
        };
        verify_private_open(&key, &coll, &inc, &req).unwrap();
        // Another key, kind, revision, collection or incarnation fails.
        let mut bad = req.clone();
        bad.owner_signature = sign(&other_sk, &SessionKind::Search, 4);
        assert!(verify_private_open(&key, &coll, &inc, &bad).is_err());
        let mut bad = req.clone();
        bad.kind = SessionKind::Genesis;
        assert!(verify_private_open(&key, &coll, &inc, &bad).is_err());
        let mut bad = req.clone();
        bad.baseline_revision = 5;
        assert!(verify_private_open(&key, &coll, &inc, &bad).is_err());
        // The expiry is signed: extending it invalidates the signature.
        let mut bad = req.clone();
        bad.expires_at_unix_ms = 8_000;
        assert!(verify_private_open(&key, &coll, &inc, &bad).is_err());
        assert!(verify_private_open(&key, &CollectionId(Uuid::from_u128(9)), &inc, &req).is_err());
        assert!(
            verify_private_open(&key, &coll, &IncarnationId(Uuid::from_u128(9)), &req).is_err()
        );

        let ab = AbandonSessionRequest {
            tenant_id: tenant.clone(),
            request_id: rid.clone(),
            baseline_revision: 4,
            expires_at_unix_ms: 7_000,
            owner_signature: sign_private_abandon(&sk, &k, &tenant, &coll, &inc, &rid, 4, 7_000),
        };
        verify_private_abandon(std::slice::from_ref(&key), &coll, &inc, &ab).unwrap();
        let mut bad = ab.clone();
        bad.baseline_revision = 5;
        assert!(verify_private_abandon(std::slice::from_ref(&key), &coll, &inc, &bad).is_err());
        let mut bad = ab.clone();
        bad.expires_at_unix_ms = 8_000;
        assert!(verify_private_abandon(std::slice::from_ref(&key), &coll, &inc, &bad).is_err());
    }
}
