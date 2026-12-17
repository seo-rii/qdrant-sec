//! Legacy resource-key wrapping (`LocalMasterKeyProvider`, notes 01 §5).
//!
//! ```text
//! AAD = family A strings: "qdrant-sec" | "v1" | "resource-key-wrap" | material_name
//!       | decimal(rk_epoch) or "" | scope or "" | wrapped_by (master key name) | wrap_algorithm
//! wrapped = AES-256-GCM(master key, nonce 12, AAD, resource key 32) = 48 bytes
//! ```

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[cfg(feature = "legacy-vectors")]
use super::encoding::b64_encode;
use super::encoding::{LegacyWriter, b64_decode_exact};
use crate::aead::{self, AeadKey, Nonce};
use crate::{CryptoError, Result, SecretKey32};

pub const WRAP_ALGORITHM: &str = "AES-256-GCM";

/// Binding of one wrapped resource key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyWrapContext<'a> {
    pub material_name: &'a str,
    pub rk_epoch: Option<u64>,
    pub scope: Option<&'a str>,
    /// Name of the master key material, e.g. `tenant-a/mk@v1`.
    pub wrapped_by: &'a str,
    pub wrap_algorithm: &'a str,
}

/// `resource_key_wrap_aad()`.
pub fn wrap_aad(ctx: &LegacyWrapContext<'_>) -> Vec<u8> {
    let mut w = LegacyWriter::family_a_bare();
    w.str("qdrant-sec")
        .str("v1")
        .str("resource-key-wrap")
        .str(ctx.material_name)
        .str(ctx.rk_epoch.map(|e| e.to_string()).unwrap_or_default())
        .str(ctx.scope.unwrap_or(""))
        .str(ctx.wrapped_by)
        .str(ctx.wrap_algorithm);
    w.finish()
}

/// Stored `WrappedKeyBlob` (local provider).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyWrappedKeyBlob {
    pub version: u8,
    pub algorithm: String,
    pub mk_id: String,
    /// b64url, 16 chars.
    pub nonce: String,
    /// b64url, 64 chars (32-byte key + 16-byte tag).
    pub wrapped_key: String,
}

/// Wrap a 32-byte resource key (test vectors only: migration never wraps).
#[cfg(feature = "legacy-vectors")]
pub fn wrap_resource_key(
    master: &SecretKey32,
    nonce: &Nonce,
    ctx: &LegacyWrapContext<'_>,
    resource_key: &SecretKey32,
) -> Result<Vec<u8>> {
    if ctx.wrap_algorithm != WRAP_ALGORITHM {
        return Err(CryptoError::InvalidInput("unsupported wrap algorithm"));
    }
    aead::seal(
        &AeadKey::from_bytes(*master.expose()),
        nonce,
        &wrap_aad(ctx),
        resource_key.expose(),
    )
}

/// Unwrap a 48-byte wrapped resource key.
pub fn unwrap_resource_key(
    master: &SecretKey32,
    nonce: &Nonce,
    ctx: &LegacyWrapContext<'_>,
    wrapped: &[u8],
) -> Result<SecretKey32> {
    if ctx.wrap_algorithm != WRAP_ALGORITHM {
        return Err(CryptoError::InvalidInput("unsupported wrap algorithm"));
    }
    if wrapped.len() != 48 {
        return Err(CryptoError::InvalidInput("wrapped key must be 48 bytes"));
    }
    let pt = aead::open(
        &AeadKey::from_bytes(*master.expose()),
        nonce,
        &wrap_aad(ctx),
        wrapped,
    )?;
    let mut k = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 {
        return Err(CryptoError::IntegrityViolation(
            "unwrapped key has wrong size",
        ));
    }
    k.copy_from_slice(pt.expose());
    Ok(SecretKey32::from_bytes(*k))
}

/// Unwrap a stored blob (validates version, algorithm, master key id and field lengths).
pub fn unwrap_blob(
    master: &SecretKey32,
    blob: &LegacyWrappedKeyBlob,
    ctx: &LegacyWrapContext<'_>,
) -> Result<SecretKey32> {
    if blob.version != 1 || blob.algorithm != WRAP_ALGORITHM || blob.mk_id != ctx.wrapped_by {
        return Err(CryptoError::InvalidInput("unsupported wrapped key blob"));
    }
    let nonce = Nonce::from_slice(&b64_decode_exact(&blob.nonce, 12)?)?;
    let wrapped = b64_decode_exact(&blob.wrapped_key, 48)?;
    unwrap_resource_key(master, &nonce, ctx, &wrapped)
}

/// `rewrap_resource_key()`: unwrap under the old master, wrap under the new one. The new AAD
/// differs only in `wrapped_by` (and the algorithm when the provider changes).
#[cfg(feature = "legacy-vectors")]
pub fn rewrap_resource_key(
    old_master: &SecretKey32,
    old_blob: &LegacyWrappedKeyBlob,
    old_ctx: &LegacyWrapContext<'_>,
    new_master: &SecretKey32,
    new_nonce: &Nonce,
    new_ctx: &LegacyWrapContext<'_>,
) -> Result<LegacyWrappedKeyBlob> {
    let rk = unwrap_blob(old_master, old_blob, old_ctx)?;
    let wrapped = wrap_resource_key(new_master, new_nonce, new_ctx, &rk)?;
    Ok(LegacyWrappedKeyBlob {
        version: 1,
        algorithm: WRAP_ALGORITHM.to_string(),
        mk_id: new_ctx.wrapped_by.to_string(),
        nonce: b64_encode(&new_nonce.0),
        wrapped_key: b64_encode(&wrapped),
    })
}
