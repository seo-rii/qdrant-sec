//! Verification of legacy envelopes and signatures with `sec_crypto::legacy`.
//!
//! - client payload (`$qdrant_client_aead`): the legacy server-side validation (version,
//!   algorithm, KDF domain, AAD = write context, epoch window, nonce/ciphertext shape) plus the
//!   Ed25519 owner signature over the family-A message;
//! - client CKKS vector (`$qdrant_sec_client_ckks_vector`): binding (collection, point,
//!   vector name, key/rk id, epoch window, context digest, profile, slots), ciphertext digest
//!   and signature;
//! - server-managed AEAD (`$qdrant_sec`, `$qdrant_sec_ckks_vector`): opened with the legacy
//!   resource keys, **only** by an authorized [`TrustedMigrationWorker`]; without one these
//!   envelopes are counted as unchecked (never as verified);
//! - private ORAM v1 manifests: owner signatures and collection binding.
//!
//! Every failure is listed; nothing is skipped silently.

use sec_crypto::legacy::ckks::LegacyClientCkksVector;
use sec_crypto::legacy::encoding::b64_decode_exact;
use sec_crypto::legacy::payload::{LegacyClientPayloadEnvelope, LegacyClientPayloadExpectation};
use sec_protocol::{ErrorCode, SecError};
use serde::{Deserialize, Serialize};

use crate::classify::{
    ClassifiedPoint, LegacyField, LegacySidecar, PROVIDER_PRIVATE_HNSW, PROVIDER_PRIVATE_RESULT,
};
use crate::descriptor::LegacyCollectionDescriptor;
use crate::error::{Result, fail};
use crate::keys::{ClientCkksPolicy, ClientPayloadPolicy, LegacyTrust, TrustedMigrationWorker};

/// Legacy CKKS scheme and the only legacy security profile.
pub const LEGACY_CKKS_SCHEME: &str = "openfhe-ckks";
pub const LEGACY_CKKS_PROFILE: &str = "ckks-128-n16384-d4-scale50";
const MAX_LISTED_FAILURES: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationFailure {
    pub point: String,
    pub path: String,
    pub code: sec_protocol::ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub collection: String,
    pub points: u64,
    pub client_payload_verified: u64,
    pub client_ckks_verified: u64,
    pub managed_opened: u64,
    pub trusted_ckks_opened: u64,
    /// Server-managed envelopes not checked because no trusted worker was authorized.
    pub managed_unchecked: u64,
    pub trusted_ckks_unchecked: u64,
    pub private_manifests_verified: Vec<String>,
    /// Things that were not verified, with the reason (never silently skipped).
    pub not_verified: Vec<String>,
    pub failure_count: u64,
    pub failures: Vec<VerificationFailure>,
}

impl VerificationReport {
    /// No envelope failed.
    pub fn ok(&self) -> bool {
        self.failure_count == 0
    }

    /// No failure and every envelope was actually checked.
    pub fn complete(&self) -> bool {
        self.ok()
            && self.managed_unchecked == 0
            && self.trusted_ckks_unchecked == 0
            && self.not_verified.is_empty()
    }

    fn fail(&mut self, point: &str, path: &str, e: SecError) {
        self.failure_count += 1;
        if self.failures.len() < MAX_LISTED_FAILURES {
            self.failures.push(VerificationFailure {
                point: point.to_owned(),
                path: path.to_owned(),
                code: e.code,
                message: e.message,
            });
        }
    }
}

fn policy_key(
    keys: &std::collections::BTreeMap<String, String>,
    key_id: Option<&str>,
) -> Result<Vec<u8>> {
    let Some(kid) = key_id else {
        return fail(ErrorCode::SignatureInvalid, "legacy envelope is unsigned");
    };
    let Some(pk) = keys.get(kid) else {
        return fail(
            ErrorCode::SignatureInvalid,
            "legacy envelope signed by an untrusted key",
        );
    };
    b64_decode_exact(pk, 32).map_err(|_| SecError::invalid("malformed legacy public key"))
}

/// Verify one client payload envelope found at `path` of `point`.
pub fn verify_client_payload(
    collection: &str,
    point: &str,
    path: &str,
    env: &LegacyClientPayloadEnvelope,
    policy: &ClientPayloadPolicy,
) -> Result<()> {
    if env.rk_id.as_deref() != Some(policy.expected_rk_id.as_str()) {
        return fail(
            ErrorCode::ContextMismatch,
            "client payload rk id does not match the collection policy",
        );
    }
    let sig_kid = env.signature.as_ref().map(|s| s.key_id.as_str());
    let pk = policy_key(&policy.signature_public_keys, sig_kid)?;
    env.validate(
        &LegacyClientPayloadExpectation {
            collection_id: collection,
            point_id: point,
            field_path: path,
            min_rk_epoch: policy.min_rk_epoch,
            max_rk_epoch: policy.max_rk_epoch,
            signature_key_id: sig_kid.unwrap_or_default(),
        },
        &pk,
    )
    .map_err(SecError::from)
}

/// Verify one client CKKS sidecar.
pub fn verify_client_ckks(
    collection: &str,
    point: &str,
    vector_name: &str,
    v: &LegacyClientCkksVector,
    policy: &ClientCkksPolicy,
) -> Result<()> {
    if v.version != 1
        || v.scheme != LEGACY_CKKS_SCHEME
        || v.security_profile != policy.security_profile
    {
        return fail(
            ErrorCode::UnsupportedCapability,
            "unsupported legacy client CKKS envelope",
        );
    }
    if v.collection_id != collection || v.point_id != point || v.vector_name != vector_name {
        return fail(
            ErrorCode::ContextMismatch,
            "client CKKS envelope is bound to another collection, point or vector",
        );
    }
    if v.key_id != policy.key_id || v.rk_id != policy.expected_rk_id {
        return fail(
            ErrorCode::ContextMismatch,
            "client CKKS envelope key does not match the collection policy",
        );
    }
    if v.rk_epoch < policy.min_rk_epoch || v.rk_epoch > policy.max_rk_epoch {
        return fail(
            ErrorCode::ContextMismatch,
            "client CKKS key epoch outside the collection policy",
        );
    }
    if v.context_digest != policy.context_digest {
        return fail(
            ErrorCode::ContextMismatch,
            "client CKKS context digest does not match the collection",
        );
    }
    if v.slots == 0 || v.slots > policy.max_slots {
        return fail(ErrorCode::InvalidArgument, "client CKKS slots out of range");
    }
    let sig_kid = v.signature.as_ref().map(|s| s.key_id.as_str());
    let pk = policy_key(&policy.signature_public_keys, sig_kid)?;
    v.verify(&pk, sig_kid.unwrap_or_default())
        .map_err(SecError::from)
}

/// Verify every envelope of `points` and the private manifests of `descriptor`.
pub fn verify_collection(
    descriptor: &LegacyCollectionDescriptor,
    points: &[ClassifiedPoint],
    trust: &LegacyTrust,
    worker: Option<&TrustedMigrationWorker>,
) -> VerificationReport {
    let coll = descriptor.crypto_collection_id.as_str();
    let mut r = VerificationReport {
        collection: descriptor.name.clone(),
        points: points.len() as u64,
        ..VerificationReport::default()
    };
    let mut missing_client_policy = false;
    let mut missing_ckks_policy = false;
    for p in points {
        for f in &p.fields {
            match f {
                LegacyField::Client { path, envelope } => match &trust.client_payload {
                    Some(policy) => {
                        match verify_client_payload(coll, &p.id, path, envelope, policy) {
                            Ok(()) => r.client_payload_verified += 1,
                            Err(e) => r.fail(&p.id, path, e),
                        }
                    }
                    None => missing_client_policy = true,
                },
                LegacyField::Managed { path, stored } => match worker {
                    Some(w) => match w.open_payload(coll, &p.id, path, stored) {
                        Ok(_) => r.managed_opened += 1,
                        Err(e) => r.fail(&p.id, path, e),
                    },
                    None => r.managed_unchecked += 1,
                },
                LegacyField::BlindIndexToken { .. } | LegacyField::Plain { .. } => {}
            }
        }
        for s in &p.sidecars {
            match s {
                LegacySidecar::Client {
                    vector_name,
                    vector,
                } => match &trust.client_ckks {
                    Some(policy) => {
                        match verify_client_ckks(coll, &p.id, vector_name, vector, policy) {
                            Ok(()) => r.client_ckks_verified += 1,
                            Err(e) => r.fail(&p.id, vector_name, e),
                        }
                    }
                    None => missing_ckks_policy = true,
                },
                LegacySidecar::Trusted {
                    vector_name,
                    vector,
                } => match worker {
                    Some(w) => {
                        let res = if vector.version != 1 || vector.scheme != LEGACY_CKKS_SCHEME {
                            fail(
                                ErrorCode::UnsupportedCapability,
                                "unsupported trusted CKKS sidecar",
                            )
                        } else {
                            w.open_trusted_ckks(coll, &p.id, vector_name, &vector.envelope)
                                .and_then(|v| match &trust.trusted_ckks_context_digest {
                                    Some(d) if *d != v.context_digest => fail(
                                        ErrorCode::ContextMismatch,
                                        "trusted CKKS context digest does not match",
                                    ),
                                    _ => Ok(()),
                                })
                        };
                        match res {
                            Ok(()) => r.trusted_ckks_opened += 1,
                            Err(e) => r.fail(&p.id, vector_name, e),
                        }
                    }
                    None => r.trusted_ckks_unchecked += 1,
                },
            }
        }
    }
    if missing_client_policy {
        r.not_verified.push(
            "client payload envelopes: no client_payload trust policy (signing keys) given".into(),
        );
    }
    if missing_ckks_policy {
        r.not_verified
            .push("client CKKS vectors: no client_ckks trust policy (signing keys) given".into());
    }
    if r.managed_unchecked > 0 || r.trusted_ckks_unchecked > 0 {
        r.not_verified.push(
            "server-managed envelopes: only an authorized trusted migration worker can open them"
                .into(),
        );
    }
    if let Some(private) = &descriptor.private {
        if let Some(h) = &private.hnsw {
            let res = if h.collection_id != coll {
                fail(
                    ErrorCode::ContextMismatch,
                    "HNSW manifest names another collection",
                )
            } else if h.provider != PROVIDER_PRIVATE_HNSW {
                fail(
                    ErrorCode::UnsupportedCapability,
                    "unexpected HNSW manifest provider",
                )
            } else if h.signature.key_id != h.owner_signing_key_id {
                fail(
                    ErrorCode::SignatureInvalid,
                    "HNSW manifest signed by a key other than its owner key",
                )
            } else {
                h.verify(&trust.private_signing_keys)
            };
            match res {
                Ok(()) => r
                    .private_manifests_verified
                    .push(PROVIDER_PRIVATE_HNSW.into()),
                Err(e) => r.fail("-", "private-hnsw/manifest", e),
            }
        }
        if let Some(m) = &private.result {
            let res = if m.collection_id != coll {
                fail(
                    ErrorCode::ContextMismatch,
                    "result manifest names another collection",
                )
            } else if m.provider != PROVIDER_PRIVATE_RESULT {
                fail(
                    ErrorCode::UnsupportedCapability,
                    "unexpected result manifest provider",
                )
            } else {
                m.verify(&trust.private_signing_keys)
            };
            match res {
                Ok(()) => r
                    .private_manifests_verified
                    .push(PROVIDER_PRIVATE_RESULT.into()),
                Err(e) => r.fail("-", "private-result-oram/manifest", e),
            }
        }
        if private.v2_manifest.is_some() {
            r.not_verified.push(
                "private V2 manifest: V2 collections stay on the legacy service and are not verified here"
                    .into(),
            );
        }
    }
    r
}
