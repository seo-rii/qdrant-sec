//! Byte-exact legacy (v1) encoders and verifiers (spec §20, §21; porting notes 01).
//!
//! **Migration only.** These functions exist so `sec-migrate` can verify and decrypt data
//! produced by the legacy fork. The module is compiled only with the `legacy` feature, which
//! only `sec-migrate` enables: the serving crates (`sec-service`, `sec-client`, …) cannot
//! reach it (`cargo tree -p sec-service -e features` shows no `legacy` feature; CI checks it).
//! Builders that migration does not need (activation bundles, ORAM commit/read/append
//! messages, resource-key wrapping) exist only with `legacy-vectors`, which only this crate's
//! byte-exact regression test (`tests/legacy_vectors.rs`) enables. Nothing here is
//! re-exported from the crate root.
//!
//! The legacy fork used three incompatible length-prefix families (notes 01 §0):
//! - **A** (client/server envelopes): u32 domain, u32-prefixed strings.
//! - **B** (private ORAM): u32 domain, u64-prefixed strings, u32 list counts.
//! - **C** (CKKS query): raw domain + NUL, u64-prefixed strings, numbers as decimal strings.
//!
//! Every builder here reproduces one legacy function exactly; see each module for the layout.

#[cfg(feature = "legacy-vectors")]
pub mod activation;
pub mod ckks;
pub mod encoding;
pub mod managed;
pub mod mutation;
pub mod oram;
pub mod payload;
pub mod resource_key;

use crate::sign::VerifyingKey;
use crate::{CryptoError, Result};

/// The only legacy signature algorithm label.
pub const ED25519: &str = "ed25519";

/// Verify a legacy Ed25519 signature (signed over the raw canonical message).
pub fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    VerifyingKey::from_slice(public_key)
        .map_err(|_| CryptoError::SignatureInvalid)?
        .verify(message, signature)
}

/// Verify a legacy signature whose public key and signature are base64url strings.
pub fn verify_ed25519_b64(public_key_b64: &str, message: &[u8], signature_b64: &str) -> Result<()> {
    let pk = encoding::b64_decode_exact(public_key_b64, 32)
        .map_err(|_| CryptoError::SignatureInvalid)?;
    let sig =
        encoding::b64_decode_exact(signature_b64, 64).map_err(|_| CryptoError::SignatureInvalid)?;
    verify_ed25519(&pk, message, &sig)
}
