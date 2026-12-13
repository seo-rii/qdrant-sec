//! Owner-signed migration certificate (spec §21.2 step 7).
//!
//! `{source lineage, destination collection/incarnation, revision/roots, digests}` encoded as
//! one canonical message of the `MIGRATION_CERTIFICATE` domain and signed with the owner's
//! signing key. [`verify_certificate`] checks the signature against a pinned owner key and,
//! optionally, that the certificate names exactly a given destination state and legacy
//! source (wrong collection, incarnation, context or checkpoint are refused).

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
use crate::owner::LegacyCheckpointRef;
use crate::scroll::LegacySnapshot;
use crate::validate::ValidationReport;

pub const CERTIFICATE_FORMAT: &str = "qdrant-sec-migrate/certificate/v1";
pub const CERTIFICATE_VERSION: u32 = 1;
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
    pub source_frozen: bool,
    pub dropped: DroppedCounts,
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
