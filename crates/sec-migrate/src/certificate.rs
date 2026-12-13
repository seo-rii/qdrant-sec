//! Owner-signed migration certificate (spec §21.2 step 7).
//!
//! `{source lineage, destination collection/incarnation, revision/roots, digests}` encoded as
//! one canonical message of the `MIGRATION_CERTIFICATE` domain and signed with the owner's
//! signing key. [`verify_certificate`] checks the signature against a pinned owner key and,
//! optionally, that the certificate names exactly a given destination state and legacy
//! source (wrong collection, incarnation, context or checkpoint are refused).
//!
//! Format v2 states what binds the imported plaintext to the legacy data
//! ([`TrustBasis`]): `legacy_decryption`, or `owner_attested_plaintext` with the digest of
//! the owner's plaintext export ([`verify_certificate_plaintext`] recomputes it). A
//! certificate never implies a decryption it did not perform. `source_frozen` is the
//! operator's assertion; `source_rechecked` says that the source was read again after the
//! validation and had not changed.

use std::path::Path;

use sec_client::OwnerKeys;
use sec_crypto::sign::verify_message;
use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::domains;
use sec_protocol::head::RootEntry;
use sec_protocol::ids::{CollectionId, IncarnationId, TenantId};
use sec_protocol::manifest::{Signature, SigningKeyRef};
use sec_protocol::profile::Profile;
use sec_protocol::wire::CollectionView;
use sec_protocol::{Digest32, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::descriptor::LegacyCollectionDescriptor;
use crate::error::{Result, err, fail, io, json};
use crate::extract::{DroppedCounts, SourceDataset};
use crate::inventory::{CollectionInventory, MigrationPath};
use crate::owner::{LegacyCheckpointRef, PlaintextSource, TrustBasis};
use crate::scroll::LegacySnapshot;
use crate::validate::ValidationReport;

pub const CERTIFICATE_FORMAT: &str = "qdrant-sec-migrate/certificate/v2";
pub const CERTIFICATE_VERSION: u32 = 2;
const MAX_CERTIFICATE_FILE: u64 = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLineage {
    pub source_label: String,
    pub legacy_collection: String,
    pub crypto_collection_id: String,
    pub migration_path: MigrationPath,
    /// Providers in use (sorted).
    pub providers: Vec<String>,
    /// `provider/key_id/rk_id/rk_epoch` of every legacy key in use (sorted).
    pub legacy_keys: Vec<String>,
    pub point_count: u64,
    /// Digest of the legacy scroll points as read (ciphertext form).
    pub source_digest: Digest32,
    /// Private rebuilds: the verified legacy checkpoint the plaintext export was taken at.
    pub legacy_checkpoint: Option<LegacyCheckpointRef>,
    /// The operator's assertion that the source takes no writes (descriptor).
    pub source_frozen: bool,
    pub dropped: DroppedCounts,
    /// What binds the imported plaintext to the legacy ciphertexts.
    pub trust_basis: TrustBasis,
    /// `owner_attested_plaintext`: digest of the owner's plaintext export.
    pub plaintext_digest: Option<Digest32>,
    /// The source was read again after the validation and its digest had not changed.
    pub source_rechecked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationState {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub profile: Profile,
    pub context_digest: Option<Digest32>,
    pub manifest_digest: Digest32,
    pub policy_digest: Digest32,
    pub data_generation: u64,
    pub access_revision: u64,
    pub root_set: Vec<RootEntry>,
    pub checkpoint_commitment: Option<Digest32>,
    pub record_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateDigests {
    /// Legacy point id -> v2 logical id.
    pub id_map: Digest32,
    /// Destination records as stored (private: roots and checkpoint commitment).
    pub records: Digest32,
    /// The validation report below.
    pub validation: Digest32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateBody {
    pub format: String,
    pub version: u32,
    pub source: SourceLineage,
    pub destination: DestinationState,
    pub digests: CertificateDigests,
    pub validation: ValidationReport,
    pub issued_at_unix_ms: u64,
    pub owner_key: SigningKeyRef,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationCertificate {
    pub body: CertificateBody,
    pub signature: Signature,
}

fn path_tag(p: MigrationPath) -> u8 {
    match p {
        MigrationPath::ManagedReencrypt => 1,
        MigrationPath::TrustedCkksPlaintextIngest => 2,
        MigrationPath::ClientRebind => 3,
        MigrationPath::PrivateRebuild => 4,
    }
}

/// The canonical message the owner signs.
pub fn signing_message(b: &CertificateBody) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domains::MIGRATION_CERTIFICATE);
    let s = &b.source;
    let d = &b.destination;
    w.str(&b.format)
        .u32(b.version)
        // source lineage
        .str(&s.source_label)
        .str(&s.legacy_collection)
        .str(&s.crypto_collection_id)
        .u8(path_tag(s.migration_path))
        .list(s.providers.iter(), |w, p| {
            w.str(p);
        })
        .list(s.legacy_keys.iter(), |w, k| {
            w.str(k);
        })
        .u64(s.point_count)
        .digest(&s.source_digest)
        .opt(s.legacy_checkpoint.as_ref(), |w, c| {
            w.u64(c.hnsw_index_epoch)
                .str(&c.hnsw_root_hash)
                .opt(c.result_index_epoch, |w, e| {
                    w.u64(e);
                })
                .opt(c.result_root_hash.as_deref(), |w, h| {
                    w.str(h);
                });
        })
        .bool(s.source_frozen)
        .u64(s.dropped.blind_index_tokens)
        .u64(s.dropped.plain_fields)
        .u8(s.trust_basis.tag())
        .opt(s.plaintext_digest.as_ref(), |w, d| {
            w.digest(d);
        })
        .bool(s.source_rechecked)
        // destination
        .str(d.tenant_id.as_str())
        .uuid(d.collection_id.as_uuid())
        .uuid(d.incarnation_id.as_uuid())
        .u8(d.profile.tag())
        .opt(d.context_digest.as_ref(), |w, c| {
            w.digest(c);
        })
        .digest(&d.manifest_digest)
        .digest(&d.policy_digest)
        .u64(d.data_generation)
        .u64(d.access_revision)
        .list(d.root_set.iter(), |w, r| {
            w.str(r.index.as_str()).digest(&r.root);
        })
        .opt(d.checkpoint_commitment.as_ref(), |w, c| {
            w.digest(c);
        })
        .u64(d.record_count)
        // digests
        .digest(&b.digests.id_map)
        .digest(&b.digests.records)
        .digest(&b.digests.validation)
        .u64(b.issued_at_unix_ms)
        .str(b.owner_key.key_id.as_str())
        .bytes(&b.owner_key.public_key);
    w.finish()
}

/// Digest of the legacy id -> logical id map (sorted by legacy id).
pub fn id_map_digest(ds: &SourceDataset) -> Digest32 {
    let mut pairs: Vec<(&str, &str)> = ds
        .records
        .iter()
        .map(|r| (r.legacy_id.as_str(), r.logical_id.as_str()))
        .collect();
    pairs.sort();
    let mut w = CanonicalWriter::nested();
    w.u8(2).list(pairs, |w, (a, b)| {
        w.str(a).str(b);
    });
    w.digest_sha256()
}

/// Everything the certificate states, from the migration's own artifacts.
#[allow(clippy::too_many_arguments)]
pub fn certificate_body(
    snapshot: &LegacySnapshot,
    descriptor: &LegacyCollectionDescriptor,
    inventory: &CollectionInventory,
    ds: &SourceDataset,
    view: &CollectionView,
    validation: &ValidationReport,
    owner_key: SigningKeyRef,
    issued_at_unix_ms: u64,
) -> CertificateBody {
    let m = &view.manifest.manifest;
    let h = &view.head.head;
    let mut legacy_keys: Vec<String> = inventory
        .key_uses
        .iter()
        .map(|k| {
            format!(
                "{}/{}/{}/{}",
                k.provider,
                k.key_id,
                k.rk_id.as_deref().unwrap_or("-"),
                k.rk_epoch
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "-".into())
            )
        })
        .collect();
    legacy_keys.sort();
    legacy_keys.dedup();
    CertificateBody {
        format: CERTIFICATE_FORMAT.into(),
        version: CERTIFICATE_VERSION,
        source: SourceLineage {
            source_label: snapshot.source_label.clone(),
            legacy_collection: descriptor.name.clone(),
            crypto_collection_id: descriptor.crypto_collection_id.clone(),
            migration_path: ds.path,
            providers: inventory.providers.keys().cloned().collect(),
            legacy_keys,
            point_count: inventory.point_count,
            source_digest: snapshot.source_digest(),
            legacy_checkpoint: ds.legacy_checkpoint.clone(),
            source_frozen: descriptor.source_frozen,
            dropped: ds.dropped.clone(),
            trust_basis: ds.trust_basis,
            plaintext_digest: ds.plaintext_digest,
            source_rechecked: false,
        },
        destination: DestinationState {
            tenant_id: m.tenant_id.clone(),
            collection_id: m.collection_id,
            incarnation_id: m.incarnation_id,
            profile: m.profile,
            context_digest: m.context_digest,
            manifest_digest: view.manifest_digest,
            policy_digest: view.policy_digest,
            data_generation: h.data_generation,
            access_revision: h.access_revision,
            root_set: h.root_set.clone(),
            checkpoint_commitment: h.client_checkpoint_commitment,
            record_count: validation.destination_records,
        },
        digests: CertificateDigests {
            id_map: id_map_digest(ds),
            records: validation.records_digest,
            validation: validation.digest(),
        },
        validation: validation.clone(),
        issued_at_unix_ms,
        owner_key,
    }
}

/// Sign `body` with the owner's signing key.
pub fn sign_certificate(owner: &OwnerKeys, body: CertificateBody) -> Result<MigrationCertificate> {
    if body.owner_key != owner.signing_key_ref() {
        return fail(
            ErrorCode::PolicyMismatch,
            "the certificate names another owner key",
        );
    }
    if !body.validation.ok() {
        return fail(
            ErrorCode::IntegrityViolation,
            "a failed validation cannot be certified",
        );
    }
    let signature = owner.sign_migration_certificate(&signing_message(&body))?;
    Ok(MigrationCertificate { body, signature })
}

/// Verify the certificate's signature (by the pinned `owner` key), format and internal
/// digests, and — when given — that it names exactly `view` (collection, incarnation,
/// manifest/policy digests, revision, roots, checkpoint) and the legacy `source`.
pub fn verify_certificate(
    cert: &MigrationCertificate,
    owner: &SigningKeyRef,
    view: Option<&CollectionView>,
    source: Option<(&LegacySnapshot, &LegacyCollectionDescriptor)>,
) -> Result<()> {
    let b = &cert.body;
    if b.format != CERTIFICATE_FORMAT || b.version != CERTIFICATE_VERSION {
        return fail(
            ErrorCode::UnsupportedCapability,
            "unknown migration certificate format",
        );
    }
    if b.owner_key != *owner {
        return fail(
            ErrorCode::SignatureInvalid,
            "certificate is signed by another owner key",
        );
    }
    verify_message(owner, &signing_message(b), &cert.signature).map_err(|_| {
        err(
            ErrorCode::SignatureInvalid,
            "certificate signature is invalid",
        )
    })?;
    check_trust_basis(&b.source)?;
    if b.digests.validation != b.validation.digest()
        || b.digests.records != b.validation.records_digest
        || !b.validation.ok()
    {
        return fail(
            ErrorCode::IntegrityViolation,
            "certificate validation section is inconsistent",
        );
    }
    if let Some(v) = view {
        let m = &v.manifest.manifest;
        let h = &v.head.head;
        let d = &b.destination;
        if d.tenant_id != m.tenant_id
            || d.collection_id != m.collection_id
            || d.incarnation_id != m.incarnation_id
        {
            return fail(
                ErrorCode::ContextMismatch,
                "certificate names another collection identity",
            );
        }
        if d.profile != m.profile
            || d.context_digest != m.context_digest
            || d.manifest_digest != v.manifest_digest
            || d.policy_digest != v.policy_digest
        {
            return fail(
                ErrorCode::ContextMismatch,
                "certificate names another manifest, policy or context",
            );
        }
        if d.data_generation != h.data_generation
            || d.access_revision != h.access_revision
            || d.root_set != h.root_set
            || d.checkpoint_commitment != h.client_checkpoint_commitment
        {
            return fail(
                ErrorCode::StaleRevision,
                "certificate names another revision or checkpoint of the collection",
            );
        }
    }
    if let Some((snap, desc)) = source {
        let s = &b.source;
        if s.crypto_collection_id != desc.crypto_collection_id || s.legacy_collection != desc.name {
            return fail(
                ErrorCode::ContextMismatch,
                "certificate names another legacy collection",
            );
        }
        if s.source_digest != snap.source_digest() || s.point_count != snap.points.len() as u64 {
            return fail(
                ErrorCode::StaleRevision,
                "certificate was issued for another legacy source state",
            );
        }
    }
    Ok(())
}

/// The trust basis must be consistent: owner-attested plaintext names its digest, a legacy
/// decryption names none, and a private rebuild (the legacy ORAM is never decrypted) is
/// always owner-attested.
fn check_trust_basis(s: &SourceLineage) -> Result<()> {
    let ok = match s.trust_basis {
        TrustBasis::OwnerAttestedPlaintext => s.plaintext_digest.is_some(),
        TrustBasis::LegacyDecryption => {
            s.plaintext_digest.is_none() && s.migration_path != MigrationPath::PrivateRebuild
        }
    };
    if !ok {
        return fail(
            ErrorCode::IntegrityViolation,
            "certificate trust basis is inconsistent with its plaintext digest or migration path",
        );
    }
    Ok(())
}

/// Check that an owner-attested certificate names exactly this plaintext export.
pub fn verify_certificate_plaintext(
    cert: &MigrationCertificate,
    plaintext: &PlaintextSource,
) -> Result<()> {
    let s = &cert.body.source;
    if s.trust_basis != TrustBasis::OwnerAttestedPlaintext {
        return fail(
            ErrorCode::PolicyMismatch,
            "certificate is not based on an owner-attested plaintext export",
        );
    }
    if plaintext.crypto_collection_id != s.crypto_collection_id
        || s.plaintext_digest != Some(plaintext.digest())
    {
        return fail(
            ErrorCode::IntegrityViolation,
            "certificate names another plaintext export",
        );
    }
    Ok(())
}

impl MigrationCertificate {
    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).map_err(json("migration certificate"))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(json("migration certificate"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let md = fs_err::metadata(path).map_err(io)?;
        if md.len() > MAX_CERTIFICATE_FILE {
            return fail(ErrorCode::LimitExceeded, "certificate file too large");
        }
        Self::from_json(&fs_err::read(path).map_err(io)?)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use sec_protocol::ids::{IndexName, KeyId};
    use sec_protocol::profile::SignatureAlgorithm;

    use super::*;
    use crate::validate::SearchCheck;

    fn d(b: u8) -> Digest32 {
        Digest32([b; 32])
    }

    /// The migration certificate message is long-lived (verified again long after the
    /// migration): its canonical bytes are pinned.
    #[test]
    fn signing_message_is_pinned() {
        let body = CertificateBody {
            format: CERTIFICATE_FORMAT.to_owned(),
            version: CERTIFICATE_VERSION,
            source: SourceLineage {
                source_label: "legacy-a".into(),
                legacy_collection: "docs".into(),
                crypto_collection_id: "c-1".into(),
                migration_path: MigrationPath::PrivateRebuild,
                providers: vec!["local".into()],
                legacy_keys: vec!["local/k/rk/1".into()],
                point_count: 3,
                source_digest: d(1),
                legacy_checkpoint: Some(LegacyCheckpointRef {
                    hnsw_index_epoch: 4,
                    hnsw_root_hash: "root".into(),
                    result_index_epoch: Some(5),
                    result_root_hash: None,
                }),
                source_frozen: true,
                dropped: DroppedCounts {
                    blind_index_tokens: 2,
                    plain_fields: 1,
                },
                trust_basis: TrustBasis::OwnerAttestedPlaintext,
                plaintext_digest: Some(d(10)),
                source_rechecked: true,
            },
            destination: DestinationState {
                tenant_id: TenantId::new("tenant-a").unwrap(),
                collection_id: CollectionId::from_str("32345678-90ab-cdef-1234-567890abcdef")
                    .unwrap(),
                incarnation_id: IncarnationId::from_str("00000000-0000-4000-8000-000000000001")
                    .unwrap(),
                profile: Profile::PrivateAnnIdsHidden,
                context_digest: None,
                manifest_digest: d(2),
                policy_digest: d(3),
                data_generation: 1,
                access_revision: 6,
                root_set: vec![RootEntry {
                    index: IndexName::new("hnsw").unwrap(),
                    root: d(4),
                }],
                checkpoint_commitment: Some(d(5)),
                record_count: 3,
            },
            digests: CertificateDigests {
                id_map: d(6),
                records: d(7),
                validation: d(8),
            },
            validation: ValidationReport {
                source_records: 3,
                destination_records: 3,
                manifest_digest: d(2),
                policy_digest: d(3),
                data_generation: 1,
                key_bindings_checked: 3,
                payloads_compared: 3,
                vectors_compared: 3,
                search: SearchCheck::NotRun { reason: "x".into() },
                records_digest: d(7),
                failures: vec![],
            },
            issued_at_unix_ms: 1_700_000_000_000,
            owner_key: SigningKeyRef {
                key_id: KeyId::new("tenant-a/owner-v1").unwrap(),
                alg: SignatureAlgorithm::Ed25519,
                public_key: vec![9; 32],
            },
        };
        let msg = signing_message(&body);
        assert_eq!(
            sec_protocol::sha256(&msg).to_b64(),
            "GFtJCL7YZeBnDKPUr6kffqqnFSLJJw0MbWCrD1lP8u4",
            "migration certificate message changed: a new CERTIFICATE_VERSION is required"
        );
    }
}
