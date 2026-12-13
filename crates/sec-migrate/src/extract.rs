//! Transform step 1 (owner side / trusted worker): legacy envelopes -> verified plaintext
//! records for the destination profile.
//!
//! | path | legacy input | output |
//! |---|---|---|
//! | managed re-encrypt | `$qdrant_sec` opened by the authorized trusted worker | plaintext `protected` fields (the v2 service seals them again) |
//! | trusted CKKS | sidecar opened by the trusted worker; vector from the owner's plaintext or a trusted re-encryption input | plaintext ingest vector |
//! | client re-bind | verified `$qdrant_client_aead` / client CKKS opened with the owner's legacy keys (or plaintext) | plaintext re-encrypted and re-signed for the new identity by [`crate::import`] |
//! | private rebuild | owner plaintext source pinned to the verified legacy checkpoint | bulk-build records of a new incarnation |
//!
//! Every envelope is verified again right before it is used; nothing that fails is copied.

use std::collections::BTreeMap;
use std::fmt;

use sec_crypto::legacy::encoding::b64_decode_bounded;
use sec_protocol::ids::{FieldPath, LogicalId};
use sec_protocol::profile::{Distance, Profile, PublicFieldKind};
use sec_protocol::wire::{PublicFields, PublicValue};
use sec_protocol::{Digest32, ErrorCode};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::classify::{ClassifiedPoint, LegacyField, LegacySidecar, classify};
use crate::descriptor::LegacyCollectionDescriptor;
use crate::error::{Result, at, err, fail};
use crate::inventory::{CollectionInventory, MigrationPath, Verdict, destination_distance};
use crate::keys::{LegacyTrust, TrustedMigrationWorker};
use crate::owner::{
    LegacyCheckpointRef, LegacyCkksDecryptor, LegacyCkksInput, LegacyCkksKind,
    LegacyClientPayloadOpener, PlaintextSource, TrustBasis,
};
use crate::plan::{DestinationPlan, PlainFieldPolicy};
use crate::scroll::{LegacySnapshot, LegacyVector, parse_vectors};
use crate::verify::{verify_client_ckks, verify_client_payload};

/// Largest legacy CKKS ciphertext accepted (legacy bound: 16 MiB).
const MAX_LEGACY_CIPHERTEXT: usize = 16 << 20;

/// One record in plaintext, ready for the destination.
#[derive(Clone)]
pub struct SourceRecord {
    pub logical_id: LogicalId,
    pub legacy_id: String,
    pub vector: Option<Vec<f32>>,
    /// Protected plaintext fields (managed: sealed by the service; client/private: the
    /// client payload).
    pub protected: BTreeMap<FieldPath, Zeroizing<String>>,
    pub public: PublicFields,
}

impl fmt::Debug for SourceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceRecord")
            .field("logical_id", &self.logical_id)
            .finish_non_exhaustive()
    }
}

impl SourceRecord {
    /// Client/private payload bytes: the protected fields as a JSON object (`{path: text}`),
    /// `None` when the record has none.
    pub fn client_payload(&self) -> Option<Zeroizing<Vec<u8>>> {
        if self.protected.is_empty() {
            return None;
        }
        let m: BTreeMap<&str, &str> = self
            .protected
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        Some(Zeroizing::new(serde_json::to_vec(&m).unwrap_or_default()))
    }

    /// Add a protected field; a path that is already set (public or protected) is an error.
    fn put_protected(&mut self, path: FieldPath, text: Zeroizing<String>) -> Result<()> {
        if self.public.contains_key(&path) || self.protected.contains_key(&path) {
            return fail(
                ErrorCode::InvalidArgument,
                format!(
                    "point {}: field {} occurs twice after flattening",
                    self.legacy_id,
                    path.as_str()
                ),
            );
        }
        self.protected.insert(path, text);
        Ok(())
    }

    /// Add a public field; a path that is already set (public or protected) is an error.
    fn put_public(&mut self, path: FieldPath, v: PublicValue) -> Result<()> {
        if self.public.contains_key(&path) || self.protected.contains_key(&path) {
            return fail(
                ErrorCode::InvalidArgument,
                format!(
                    "point {}: field {} occurs twice after flattening",
                    self.legacy_id,
                    path.as_str()
                ),
            );
        }
        self.public.insert(path, v);
        Ok(())
    }

    pub fn protected_plain(&self) -> BTreeMap<FieldPath, String> {
        self.protected
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DroppedCounts {
    pub blind_index_tokens: u64,
    pub plain_fields: u64,
}

/// Everything the destination needs, in plaintext (owner/trusted-worker memory only).
pub struct SourceDataset {
    pub target: Profile,
    pub path: MigrationPath,
    pub crypto_collection_id: String,
    pub dimension: u32,
    pub distance: Distance,
    pub records: Vec<SourceRecord>,
    pub dropped: DroppedCounts,
    pub legacy_checkpoint: Option<LegacyCheckpointRef>,
    /// What binds the plaintext to the legacy data (recorded in the certificate).
    pub trust_basis: TrustBasis,
    /// Owner-attested datasets: digest of the owner's plaintext export.
    pub plaintext_digest: Option<Digest32>,
}

impl fmt::Debug for SourceDataset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceDataset")
            .field("target", &self.target)
            .field("records", &self.records.len())
            .field("trust_basis", &self.trust_basis)
            .finish_non_exhaustive()
    }
}

/// The plaintext digest an owner-attested dataset needs (the export itself must be given).
fn attested_digest(basis: TrustBasis, inputs: &ExtractInputs<'_>) -> Result<Option<Digest32>> {
    match basis {
        TrustBasis::LegacyDecryption => Ok(None),
        TrustBasis::OwnerAttestedPlaintext => inputs.plaintext.map(|p| Some(p.digest())).ok_or_else(|| {
            err(
                ErrorCode::PermissionDenied,
                "owner-attested plaintext needs the plaintext export itself so the certificate can record its digest",
            )
        }),
    }
}

/// Owner and trusted-worker inputs.
#[derive(Default, Clone, Copy)]
pub struct ExtractInputs<'a> {
    pub trust: Option<&'a LegacyTrust>,
    pub worker: Option<&'a TrustedMigrationWorker>,
    pub client_payload_opener: Option<&'a dyn LegacyClientPayloadOpener>,
    pub ckks_decryptor: Option<&'a dyn LegacyCkksDecryptor>,
    pub plaintext: Option<&'a PlaintextSource>,
}

fn logical_id(legacy: &str) -> Result<LogicalId> {
    LogicalId::new(legacy).map_err(|_| {
        err(
            ErrorCode::InvalidArgument,
            "point id is not a valid logical id",
        )
    })
}

fn field_path(p: &str) -> Result<FieldPath> {
    FieldPath::new(p).map_err(|_| {
        err(
            ErrorCode::InvalidArgument,
            format!("field path {p:?} cannot be represented in v2"),
        )
    })
}

fn public_value(v: &Value, kind: PublicFieldKind) -> Option<PublicValue> {
    match (kind, v) {
        (PublicFieldKind::Keyword, Value::String(s)) => Some(PublicValue::Keyword(s.clone())),
        (PublicFieldKind::Integer, Value::Number(n)) => n.as_i64().map(PublicValue::Integer),
        (PublicFieldKind::Float, Value::Number(n)) => {
            n.as_f64().filter(|f| f.is_finite()).map(PublicValue::Float)
        }
        (PublicFieldKind::Bool, Value::Bool(b)) => Some(PublicValue::Bool(*b)),
        _ => None,
    }
}

struct Builder<'a> {
    plan: &'a DestinationPlan,
    dropped: DroppedCounts,
    /// Client payloads and private payloads can protect; trusted_ckks cannot.
    can_protect: bool,
}

impl Builder<'_> {
    fn plain(&mut self, rec: &mut SourceRecord, path: &str, value: &Value) -> Result<()> {
        if let Some(pf) = self
            .plan
            .public_fields
            .iter()
            .find(|f| f.path.as_str() == path)
        {
            let v = public_value(value, pf.kind).ok_or_else(|| {
                at(
                    &rec.legacy_id,
                    err(
                        ErrorCode::PolicyMismatch,
                        format!("public field {path:?} does not have kind {}", pf.kind),
                    ),
                )
            })?;
            return rec.put_public(pf.path.clone(), v);
        }
        match self.plan.plain_fields {
            PlainFieldPolicy::Drop => {
                self.dropped.plain_fields += 1;
                Ok(())
            }
            PlainFieldPolicy::Reject => fail(
                ErrorCode::PolicyMismatch,
                format!(
                    "point {}: plaintext field {path:?} is neither public nor allowed",
                    rec.legacy_id
                ),
            ),
            PlainFieldPolicy::Protect if !self.can_protect => fail(
                ErrorCode::PolicyMismatch,
                format!(
                    "point {}: the destination profile cannot protect plaintext field {path:?} (make it public or drop it)",
                    rec.legacy_id
                ),
            ),
            PlainFieldPolicy::Protect => {
                let text = match value {
                    Value::String(s) => s.clone(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                let fp = field_path(path).map_err(|e| at(&rec.legacy_id, e))?;
                rec.put_protected(fp, Zeroizing::new(text))
            }
        }
    }
}

fn utf8(point: &str, bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>> {
    match std::str::from_utf8(&bytes) {
        Ok(s) => Ok(Zeroizing::new(s.to_owned())),
        Err(_) => fail(
            ErrorCode::InvalidArgument,
            format!("point {point}: decrypted payload is not UTF-8 text"),
        ),
    }
}

/// Decrypt/verify the whole collection into plaintext records.
pub fn extract(
    snapshot: &LegacySnapshot,
    descriptor: &LegacyCollectionDescriptor,
    inventory: &CollectionInventory,
    plan: &DestinationPlan,
    inputs: ExtractInputs<'_>,
) -> Result<SourceDataset> {
    let (target, path) = match &inventory.verdict {
        Verdict::Migratable { target, path, .. } => (*target, *path),
        Verdict::StaysOnLegacy { reasons } => {
            return fail(
                ErrorCode::UnsupportedCapability,
                format!(
                    "collection stays on the legacy service: {}",
                    reasons.join("; ")
                ),
            );
        }
    };
    if inventory.source_digest != snapshot.source_digest() {
        return fail(
            ErrorCode::StaleRevision,
            "the inventory was taken from a different source state",
        );
    }
    let distance = destination_distance(descriptor)
        .ok_or_else(|| err(ErrorCode::PolicyMismatch, "unsupported legacy distance"))?;
    if path == MigrationPath::PrivateRebuild {
        return extract_private(snapshot, descriptor, plan, inputs, target, distance);
    }
    let coll = descriptor.crypto_collection_id.as_str();
    let mut b = Builder {
        plan,
        dropped: DroppedCounts::default(),
        can_protect: target != Profile::TrustedCkks,
    };
    let vector_name = descriptor.vector_name.clone();
    let mut basis = TrustBasis::LegacyDecryption;
    let mut records = Vec::with_capacity(snapshot.points.len());
    let mut dim: Option<usize> = None;
    for p in &snapshot.points {
        let c: ClassifiedPoint = classify(p)?;
        let mut rec = SourceRecord {
            logical_id: logical_id(&c.id)?,
            legacy_id: c.id.clone(),
            vector: None,
            protected: BTreeMap::new(),
            public: PublicFields::new(),
        };
        for f in &c.fields {
            match f {
                LegacyField::Plain { path, value } => b.plain(&mut rec, path, value)?,
                LegacyField::BlindIndexToken { .. } => b.dropped.blind_index_tokens += 1,
                LegacyField::Managed { path, stored } => {
                    if target != Profile::ManagedPayload {
                        return fail(
                            ErrorCode::PolicyMismatch,
                            format!("point {}: managed payload in a {target} migration", c.id),
                        );
                    }
                    let w = inputs.worker.ok_or_else(|| {
                        err(
                            ErrorCode::PermissionDenied,
                            "managed payloads need an authorized trusted migration worker",
                        )
                    })?;
                    let pt = w
                        .open_payload(coll, &c.id, path, stored)
                        .map_err(|e| at(&c.id, e))?;
                    let fp = field_path(path).map_err(|e| at(&c.id, e))?;
                    rec.put_protected(fp, utf8(&c.id, pt)?)?;
                }
                LegacyField::Client { path, envelope } => {
                    if target != Profile::ClientCkksStorage {
                        return fail(
                            ErrorCode::PolicyMismatch,
                            format!("point {}: client payload in a {target} migration", c.id),
                        );
                    }
                    let policy = inputs
                        .trust
                        .and_then(|t| t.client_payload.as_ref())
                        .ok_or_else(|| {
                            err(
                                ErrorCode::SignatureInvalid,
                                "client payloads need the legacy client payload trust policy",
                            )
                        })?;
                    verify_client_payload(coll, &c.id, path, envelope, policy)
                        .map_err(|e| at(&c.id, e))?;
                    let opener = inputs.client_payload_opener.ok_or_else(|| {
                        err(
                            ErrorCode::PermissionDenied,
                            "client payloads need the owner's legacy payload keys or plaintext",
                        )
                    })?;
                    basis = basis.weakest(opener.trust_basis());
                    let pt = opener
                        .open(coll, &c.id, path, envelope)
                        .map_err(|e| at(&c.id, e))?;
                    let fp = field_path(path).map_err(|e| at(&c.id, e))?;
                    rec.put_protected(fp, utf8(&c.id, pt)?)?;
                }
            }
        }
        // ---- vector ----
        match target {
            Profile::ManagedPayload => {
                let vs = parse_vectors(p.vector.as_ref()).map_err(|e| at(&c.id, e))?;
                let chosen = match &vector_name {
                    Some(n) => vs.get(n),
                    None if vs.len() == 1 => vs.values().next(),
                    None => None,
                };
                match chosen {
                    Some(LegacyVector::Dense(v)) => rec.vector = Some(v.clone()),
                    _ => {
                        return fail(
                            ErrorCode::InvalidArgument,
                            format!("point {}: no dense vector to migrate", c.id),
                        );
                    }
                }
            }
            Profile::TrustedCkks | Profile::ClientCkksStorage => {
                if let Some(d) = inputs.ckks_decryptor {
                    basis = basis.weakest(d.trust_basis());
                }
                rec.vector = Some(ckks_vector(
                    &c,
                    coll,
                    target,
                    vector_name.as_deref(),
                    inputs,
                )?);
            }
            Profile::PrivateAnnIdsVisible | Profile::PrivateAnnIdsHidden => {}
        }
        if let Some(v) = &rec.vector {
            match dim {
                None => dim = Some(v.len()),
                Some(d) if d != v.len() => {
                    return fail(
                        ErrorCode::InvalidArgument,
                        format!("point {}: inconsistent vector dimension", c.id),
                    );
                }
                _ => {}
            }
        }
        records.push(rec);
    }
    let dimension = u32::try_from(dim.unwrap_or(0))
        .ok()
        .filter(|d| *d > 0)
        .ok_or_else(|| err(ErrorCode::InvalidArgument, "no vectors to migrate"))?;
    Ok(SourceDataset {
        target,
        path,
        crypto_collection_id: coll.to_owned(),
        dimension,
        distance,
        records,
        dropped: b.dropped,
        legacy_checkpoint: None,
        trust_basis: basis,
        plaintext_digest: attested_digest(basis, &inputs)?,
    })
}

fn ckks_vector(
    c: &ClassifiedPoint,
    coll: &str,
    target: Profile,
    vector_name: Option<&str>,
    inputs: ExtractInputs<'_>,
) -> Result<Vec<f32>> {
    let side = match vector_name {
        Some(n) => c.sidecars.iter().find(|s| s.vector_name() == n),
        None if c.sidecars.len() == 1 => c.sidecars.first(),
        None => None,
    }
    .ok_or_else(|| {
        err(
            ErrorCode::InvalidArgument,
            format!("point {}: no CKKS vector to migrate", c.id),
        )
    })?;
    let decryptor = inputs.ckks_decryptor.ok_or_else(|| {
        err(
            ErrorCode::PermissionDenied,
            "legacy CKKS ciphertexts need the owner's legacy CKKS key, a trusted re-encryption input or the plaintext vectors",
        )
    })?;
    let out = match (side, target) {
        (
            LegacySidecar::Client {
                vector_name,
                vector,
            },
            Profile::ClientCkksStorage,
        ) => {
            let policy = inputs
                .trust
                .and_then(|t| t.client_ckks.as_ref())
                .ok_or_else(|| {
                    err(
                        ErrorCode::SignatureInvalid,
                        "client CKKS vectors need the legacy client CKKS trust policy",
                    )
                })?;
            verify_client_ckks(coll, &c.id, vector_name, vector, policy)
                .map_err(|e| at(&c.id, e))?;
            let ct = b64_decode_bounded(&vector.ciphertext, 1, MAX_LEGACY_CIPHERTEXT)
                .map_err(|e| at(&c.id, e))?;
            decryptor.decrypt(&LegacyCkksInput {
                kind: LegacyCkksKind::Client,
                crypto_collection_id: coll,
                point_id: &c.id,
                vector_name,
                context_digest: &vector.context_digest,
                slots: vector.slots,
                ciphertext: &ct,
            })
        }
        (
            LegacySidecar::Trusted {
                vector_name,
                vector,
            },
            Profile::TrustedCkks,
        ) => {
            let w = inputs.worker.ok_or_else(|| {
                err(
                    ErrorCode::PermissionDenied,
                    "trusted CKKS sidecars need an authorized trusted migration worker",
                )
            })?;
            if vector.version != 1 || vector.scheme != crate::verify::LEGACY_CKKS_SCHEME {
                return fail(
                    ErrorCode::UnsupportedCapability,
                    format!("point {}: unsupported trusted CKKS sidecar", c.id),
                );
            }
            let opened = w
                .open_trusted_ckks(coll, &c.id, vector_name, &vector.envelope)
                .map_err(|e| at(&c.id, e))?;
            if let Some(expected) = inputs
                .trust
                .and_then(|t| t.trusted_ckks_context_digest.as_ref())
                && *expected != opened.context_digest
            {
                return fail(
                    ErrorCode::ContextMismatch,
                    format!("point {}: trusted CKKS context digest does not match", c.id),
                );
            }
            let ct = b64_decode_bounded(&opened.ciphertext, 1, MAX_LEGACY_CIPHERTEXT)
                .map_err(|e| at(&c.id, e))?;
            decryptor.decrypt(&LegacyCkksInput {
                kind: LegacyCkksKind::Trusted,
                crypto_collection_id: coll,
                point_id: &c.id,
                vector_name,
                context_digest: &opened.context_digest,
                slots: opened.slots,
                ciphertext: &ct,
            })
        }
        _ => {
            return fail(
                ErrorCode::PolicyMismatch,
                format!(
                    "point {}: CKKS vector kind does not match the target profile",
                    c.id
                ),
            );
        }
    }
    .map_err(|e| at(&c.id, e))?;
    if out.is_empty() || out.iter().any(|x| !x.is_finite()) {
        return fail(
            ErrorCode::InvalidArgument,
            format!("point {}: decrypted vector is empty or not finite", c.id),
        );
    }
    Ok(out)
}

fn extract_private(
    snapshot: &LegacySnapshot,
    descriptor: &LegacyCollectionDescriptor,
    plan: &DestinationPlan,
    inputs: ExtractInputs<'_>,
    target: Profile,
    distance: Distance,
) -> Result<SourceDataset> {
    let coll = descriptor.crypto_collection_id.as_str();
    let private = descriptor.private.as_ref().ok_or_else(|| {
        err(
            ErrorCode::InvalidArgument,
            "descriptor lacks the private manifests",
        )
    })?;
    let hnsw = private.hnsw.as_ref().ok_or_else(|| {
        err(
            ErrorCode::InvalidArgument,
            "descriptor lacks the HNSW manifest",
        )
    })?;
    // The manifests must verify before anything is pinned to them.
    let trust = inputs.trust.ok_or_else(|| {
        err(
            ErrorCode::SignatureInvalid,
            "private manifests need the legacy private signing keys",
        )
    })?;
    if hnsw.collection_id != coll {
        return fail(
            ErrorCode::ContextMismatch,
            "HNSW manifest names another collection",
        );
    }
    hnsw.verify(&trust.private_signing_keys)?;
    if let Some(r) = &private.result {
        if r.collection_id != coll {
            return fail(
                ErrorCode::ContextMismatch,
                "result manifest names another collection",
            );
        }
        r.verify(&trust.private_signing_keys)?;
    }
    if !snapshot.points.is_empty() {
        return fail(
            ErrorCode::PolicyMismatch,
            "a private ORAM collection also holds regular points; migrate them separately",
        );
    }
    let source = inputs.plaintext.ok_or_else(|| {
        err(
            ErrorCode::PermissionDenied,
            "private collections are rebuilt from the owner's plaintext source",
        )
    })?;
    if source.crypto_collection_id != coll {
        return fail(
            ErrorCode::ContextMismatch,
            "plaintext source belongs to another legacy collection",
        );
    }
    // Checkpoint pin: the export must reflect exactly the verified legacy state (a stale or
    // foreign export is refused, spec §22 "migration").
    let cp = source.checkpoint.as_ref().ok_or_else(|| {
        err(
            ErrorCode::StaleRevision,
            "plaintext source does not name the legacy checkpoint it was taken at",
        )
    })?;
    if cp.hnsw_index_epoch != hnsw.index_epoch || cp.hnsw_root_hash != hnsw.root_hash {
        return fail(
            ErrorCode::StaleRevision,
            "plaintext source was taken at another HNSW checkpoint",
        );
    }
    if let Some(r) = &private.result
        && (cp.result_index_epoch != Some(r.index_epoch)
            || cp.result_root_hash.as_deref() != Some(r.root_hash.as_str()))
    {
        return fail(
            ErrorCode::StaleRevision,
            "plaintext source was taken at another result ORAM checkpoint",
        );
    }
    if source.records.len() as u64 != hnsw.logical_node_count
        || private
            .result
            .as_ref()
            .is_some_and(|r| r.logical_result_count != hnsw.logical_node_count)
    {
        return fail(
            ErrorCode::IntegrityViolation,
            "plaintext source record count does not match the legacy manifests",
        );
    }
    let mut b = Builder {
        plan,
        dropped: DroppedCounts::default(),
        can_protect: true,
    };
    let mut records = Vec::with_capacity(source.records.len());
    for r in &source.records {
        let v = r.vector.clone().ok_or_else(|| {
            err(
                ErrorCode::InvalidArgument,
                format!("point {}: plaintext source lacks the vector", r.id),
            )
        })?;
        if v.len() != hnsw.dim as usize || v.iter().any(|x| !x.is_finite()) {
            return fail(
                ErrorCode::InvalidArgument,
                format!("point {}: vector does not match the legacy dimension", r.id),
            );
        }
        let mut rec = SourceRecord {
            logical_id: logical_id(&r.id)?,
            legacy_id: r.id.clone(),
            vector: Some(v),
            protected: BTreeMap::new(),
            public: PublicFields::new(),
        };
        for (k, text) in &r.payload {
            b.plain(&mut rec, k, &Value::String(text.clone()))?;
        }
        if !rec.public.is_empty() {
            // The private bulk build carries no public fields (and ids_hidden forbids them):
            // refuse instead of dropping them.
            return fail(
                ErrorCode::PolicyMismatch,
                "private rebuilds carry no public fields; remove them from the plan so the fields stay in the encrypted client payload",
            );
        }
        records.push(rec);
    }
    Ok(SourceDataset {
        target,
        path: MigrationPath::PrivateRebuild,
        crypto_collection_id: coll.to_owned(),
        dimension: hnsw.dim,
        distance,
        records,
        dropped: b.dropped,
        legacy_checkpoint: Some(cp.clone()),
        // The legacy ORAM is not decrypted: the export is pinned to the verified checkpoint
        // and its record count, and is otherwise attested by the owner.
        trust_basis: TrustBasis::OwnerAttestedPlaintext,
        plaintext_digest: Some(source.digest()),
    })
}
