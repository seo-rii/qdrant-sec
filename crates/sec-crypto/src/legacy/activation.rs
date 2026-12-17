//! Legacy private ORAM activation authority v1 (family B; notes 01 §10,
//! legacy `lib/crypto/src/private_oram_activation_authority.rs`).
//!
//! JSON quirk: u64 fields are decimal strings.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::encoding::{LegacyWriter, b64_decode_exact, sha256_b64};
use crate::{CryptoError, Result};

pub const AUTHORITY_KEY_ID_DOMAIN: &str = "qdrant-sec/private-oram-activation-authority-key-id/v1";
pub const PEER_RECOVERY_KEY_ID_DOMAIN: &str = "qdrant-sec/private-oram-peer-recovery-key-id/v1";
pub const CLUSTER_IDENTITY_DIGEST_DOMAIN: &str =
    "qdrant-sec/private-oram-activation-cluster-identity-digest/v1";
pub const PEER_URI_DIGEST_DOMAIN: &str = "qdrant-sec/private-oram-activation-peer-uri-digest/v1";
pub const AUTHORITY_MANIFEST_DOMAIN: &str =
    "qdrant-sec/private-oram-activation-authority-manifest-signature/v1";
pub const MANIFEST_VERSION: u16 = 1;

/// serde helper: u64 as a decimal string.
pub mod decimal_u64 {
    use super::*;

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
        let t = String::deserialize(d)?;
        if t.is_empty()
            || (t.len() > 1 && t.starts_with('0'))
            || !t.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(serde::de::Error::custom("invalid decimal u64"));
        }
        t.parse().map_err(serde::de::Error::custom)
    }
}

fn key_id(domain: &str, public_key: &[u8; 32]) -> String {
    let mut w = LegacyWriter::family_b(domain);
    w.raw(public_key);
    sha256_b64(w.as_bytes())
}

/// Authority key id = b64url(SHA-256(u32-len domain || pk32)).
pub fn authority_key_id(public_key: &[u8; 32]) -> String {
    key_id(AUTHORITY_KEY_ID_DOMAIN, public_key)
}

/// Peer signer key id (different domain from the authority key id).
pub fn peer_recovery_key_id(public_key: &[u8; 32]) -> String {
    key_id(PEER_RECOVERY_KEY_ID_DOMAIN, public_key)
}

/// b64url(SHA-256(u32-len domain || u16 1 || str nonce || u64 first_voter_peer_id)).
pub fn cluster_identity_digest(
    cluster_identity_nonce: &str,
    first_voter_peer_id: u64,
) -> Result<String> {
    b64_decode_exact(cluster_identity_nonce, 32)?;
    if first_voter_peer_id == 0 {
        return Err(CryptoError::InvalidInput("invalid first voter peer id"));
    }
    let mut w = LegacyWriter::family_b(CLUSTER_IDENTITY_DIGEST_DOMAIN);
    w.u16(MANIFEST_VERSION)
        .str(cluster_identity_nonce)
        .u64(first_voter_peer_id);
    Ok(sha256_b64(w.as_bytes()))
}

/// Peer URI scheme tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerUriScheme {
    Http = 1,
    Https = 2,
}

/// b64url(SHA-256(u32-len domain || u8 scheme || str canonical_host || u16be port)).
/// Bracketed canonical IPv6 literals are stripped; the host must be lowercase.
pub fn peer_uri_digest(scheme: PeerUriScheme, host: &str, port: u16) -> Result<String> {
    let host = match host.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        Some(inner) => match inner.parse::<std::net::Ipv6Addr>() {
            Ok(a) if a.to_string() == inner => inner,
            _ => return Err(CryptoError::InvalidInput("invalid peer host")),
        },
        None => host,
    };
    if host.is_empty()
        || port == 0
        || !host.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':'
        })
    {
        return Err(CryptoError::InvalidInput("invalid peer uri"));
    }
    let mut w = LegacyWriter::family_b(PEER_URI_DIGEST_DOMAIN);
    w.u8(scheme as u8).str(host).u16(port);
    Ok(sha256_b64(w.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyActivationSigner {
    pub version: u16,
    pub alg: String,
    #[serde(with = "decimal_u64")]
    pub key_epoch: u64,
    pub key_id: String,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyActivationPeer {
    #[serde(with = "decimal_u64")]
    pub peer_id: u64,
    pub peer_uri_digest: String,
    pub signer: LegacyActivationSigner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyActivationAuthorityManifest {
    pub version: u16,
    pub cluster_identity_nonce: String,
    pub cluster_identity_digest: String,
    #[serde(with = "decimal_u64")]
    pub cluster_first_voter_peer_id: u64,
    #[serde(with = "decimal_u64")]
    pub registry_generation: u64,
    pub parent_manifest_digest: Option<String>,
    pub required_capability: String,
    pub required_binary_capability_digest: String,
    #[serde(with = "decimal_u64")]
    pub authority_key_epoch: u64,
    pub authority_key_id: String,
    pub peers: Vec<LegacyActivationPeer>,
}

impl LegacyActivationAuthorityManifest {
    pub fn signature_message(&self) -> Result<Vec<u8>> {
        // Genesis has generation 1 and no parent; successors have a parent.
        if (self.registry_generation == 1) != self.parent_manifest_digest.is_none()
            || self.registry_generation == 0
        {
            return Err(CryptoError::InvalidInput("invalid registry generation"));
        }
        let mut w = LegacyWriter::family_b(AUTHORITY_MANIFEST_DOMAIN);
        w.u16(self.version)
            .str(&self.cluster_identity_nonce)
            .str(&self.cluster_identity_digest)
            .u64(self.cluster_first_voter_peer_id)
            .u64(self.registry_generation)
            .opt_str(self.parent_manifest_digest.as_deref())
            .str(&self.required_capability)
            .str(&self.required_binary_capability_digest)
            .u64(self.authority_key_epoch)
            .str(&self.authority_key_id)
            .u32(
                u32::try_from(self.peers.len())
                    .map_err(|_| CryptoError::LimitExceeded("too many peers"))?,
            );
        for p in &self.peers {
            let s = &p.signer;
            w.u64(p.peer_id)
                .str(&p.peer_uri_digest)
                .u16(s.version)
                .str(&s.alg)
                .u64(s.key_epoch)
                .str(&s.key_id)
                .str(&s.public_key);
        }
        Ok(w.finish())
    }

    pub fn digest(&self) -> Result<String> {
        Ok(sha256_b64(&self.signature_message()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyActivationSignature {
    pub version: u16,
    pub alg: String,
    #[serde(with = "decimal_u64")]
    pub key_epoch: u64,
    pub key_id: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyActivationBundle {
    pub manifest: LegacyActivationAuthorityManifest,
    pub signature: LegacyActivationSignature,
}

impl LegacyActivationBundle {
    /// Verify against a pinned authority public key: key id derivation, signature metadata,
    /// cluster identity digest, peer signer key ids and the Ed25519 signature.
    pub fn verify(&self, authority_public_key: &[u8; 32]) -> Result<()> {
        let kid = authority_key_id(authority_public_key);
        let m = &self.manifest;
        if self.signature.alg != super::ED25519
            || self.signature.key_id != kid
            || m.authority_key_id != kid
            || self.signature.key_epoch != m.authority_key_epoch
        {
            return Err(CryptoError::SignatureInvalid);
        }
        if cluster_identity_digest(&m.cluster_identity_nonce, m.cluster_first_voter_peer_id)?
            != m.cluster_identity_digest
        {
            return Err(CryptoError::IntegrityViolation(
                "cluster identity digest mismatch",
            ));
        }
        for p in &m.peers {
            let pk: [u8; 32] = b64_decode_exact(&p.signer.public_key, 32)?
                .try_into()
                .expect("32 bytes");
            if peer_recovery_key_id(&pk) != p.signer.key_id {
                return Err(CryptoError::IntegrityViolation(
                    "peer signer key id mismatch",
                ));
            }
        }
        let sig =
            b64_decode_exact(&self.signature.sig, 64).map_err(|_| CryptoError::SignatureInvalid)?;
        super::verify_ed25519(authority_public_key, &m.signature_message()?, &sig)
    }
}
