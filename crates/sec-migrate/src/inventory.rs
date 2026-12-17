//! Inventory and compatibility verdict per legacy collection (spec §21.2 steps 1–2).
//!
//! The report lists the providers in use (from the envelope markers), key ids and epochs,
//! CKKS contexts, counts, the spec §9 capability each usage needs, and the verdict: the v2
//! profile the collection can move to (with the migration path and what the owner/operator
//! must supply), or why it stays on the legacy service.

use std::collections::{BTreeMap, BTreeSet};

use sec_protocol::Digest32;
use sec_protocol::capability::support;
use sec_protocol::manifest::hard_limits;
use sec_protocol::profile::{Distance, Operation, Profile};
use serde::{Deserialize, Serialize};

use crate::classify::{
    ClassifiedPoint, LegacyField, LegacySidecar, PROVIDER_BLIND_INDEX, PROVIDER_CLIENT_CKKS,
    PROVIDER_CLIENT_PAYLOAD, PROVIDER_MANAGED_METADATA, PROVIDER_MANAGED_PAYLOAD,
    PROVIDER_PRIVATE_HNSW, PROVIDER_PRIVATE_HNSW_V2, PROVIDER_PRIVATE_RESULT,
    PROVIDER_TRUSTED_CKKS, classify,
};
use crate::descriptor::{ApiNeed, LegacyApi, LegacyCollectionDescriptor, v2_distance};
use crate::error::Result;
use crate::scroll::{LegacySnapshot, LegacyVector, parse_vectors};

pub const INVENTORY_FORMAT: &str = "qdrant-sec-migrate/inventory/v1";

/// One key in use.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KeyUse {
    pub provider: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rk_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rk_epoch: Option<u64>,
    /// Managed payloads: `(schema_version, encryption_epoch)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_epoch: Option<(u16, u64)>,
}

/// One CKKS context in use.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ContextUse {
    pub provider: String,
    pub vector_name: String,
    /// `None` for trusted-bridge sidecars: their context is inside the sealed plaintext.
    pub context_digest: Option<String>,
    pub security_profile: Option<String>,
    pub slots: Option<u64>,
}

/// Which spec §9 capability a usage needs and whether the target profile offers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityNeed {
    pub usage: String,
    pub operation: Option<Operation>,
    pub supported: bool,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPath {
    /// Trusted migration worker decrypts with the legacy resource keys; the v2 service seals
    /// again (spec §21.1).
    ManagedReencrypt,
    /// Legacy trusted-bridge ciphertexts cannot be re-bound without the old bridge secret
    /// key: plaintext vectors (owner source or trusted re-encryption input) are ingested and
    /// the v2 trusted worker encrypts them.
    TrustedCkksPlaintextIngest,
    /// Owner side: decrypt legacy client payloads/CKKS with the owner's legacy keys,
    /// re-encrypt and re-sign for the new collection identity.
    ClientRebind,
    /// Never copied: rebuilt from the owner's plaintext source into a new incarnation with
    /// fresh keys, layout and position maps (spec §19).
    PrivateRebuild,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    LegacyResourceKeys,
    TrustedWorkerAuthorization,
    OwnerLegacyClientPayloadKeys,
    OwnerLegacyCkksKeysOrPlaintext,
    TrustedCkksPlaintextOrReencryptionInput,
    OwnerPlaintextSource,
    NewOwnerKeys,
    ManagedKeyOnDestination,
    CkksContextOnDestination,
    SourceFreeze,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    Migratable {
        target: Profile,
        path: MigrationPath,
        requirements: Vec<Requirement>,
        notes: Vec<String>,
    },
    StaysOnLegacy {
        reasons: Vec<String>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldInventory {
    pub managed: BTreeSet<String>,
    pub client: BTreeSet<String>,
    pub blind_index: BTreeSet<String>,
    pub plain: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorInventory {
    /// name (`""` = unnamed) -> dimensions seen.
    pub dense: BTreeMap<String, BTreeSet<usize>>,
    pub sparse: BTreeSet<String>,
    pub multi: BTreeSet<String>,
    /// CKKS sidecar name -> provider.
    pub ckks_sidecars: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateInventory {
    pub providers: Vec<String>,
    pub distance: Option<String>,
    pub dim: Option<u32>,
    pub result_privacy: Option<String>,
    pub logical_node_count: Option<u64>,
    pub logical_result_count: Option<u64>,
    pub hnsw_checkpoint: Option<(u64, String)>,
    pub result_checkpoint: Option<(u64, String)>,
    pub v2_manifest: bool,
    pub distributed_owner: bool,
    pub resharding: bool,
    pub checkpoint_owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollectionInventory {
    pub name: String,
    pub crypto_collection_id: String,
    pub source: String,
    pub source_digest: Digest32,
    pub pages: usize,
    pub point_count: u64,
    /// provider -> number of envelopes (or 1 for a private index manifest).
    pub providers: BTreeMap<String, u64>,
    pub keys: BTreeMap<String, u64>,
    pub key_uses: Vec<KeyUse>,
    pub contexts: Vec<ContextUse>,
    pub signature_key_ids: BTreeMap<String, u64>,
    /// Crypto collection ids named inside client envelopes (must all equal the descriptor's).
    pub envelope_collection_ids: BTreeSet<String>,
    pub fields: FieldInventory,
    pub vectors: VectorInventory,
    pub shard_keys: bool,
    pub cluster_enabled: bool,
    pub used_apis: Vec<LegacyApi>,
    pub private: Option<PrivateInventory>,
    pub capabilities: Vec<CapabilityNeed>,
    pub verdict: Verdict,
    /// Problems found while reading (unknown markers, malformed envelopes).
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventoryReport {
    pub format: String,
    pub collections: Vec<CollectionInventory>,
}

/// Classify every point; malformed points become issues (the verdict then refuses).
pub fn classify_all(snapshot: &LegacySnapshot) -> (Vec<ClassifiedPoint>, Vec<String>) {
    let mut out = Vec::with_capacity(snapshot.points.len());
    let mut issues = Vec::new();
    for p in &snapshot.points {
        match classify(p) {
            Ok(c) => out.push(c),
            Err(e) => issues.push(e.message),
        }
    }
    (out, issues)
}

/// Build the inventory of one collection.
pub fn inventory(
    snapshot: &LegacySnapshot,
    descriptor: &LegacyCollectionDescriptor,
) -> Result<CollectionInventory> {
    let (points, mut issues) = classify_all(snapshot);
    let mut providers: BTreeMap<String, u64> = BTreeMap::new();
    let mut key_uses: BTreeMap<KeyUse, u64> = BTreeMap::new();
    let mut contexts: BTreeSet<ContextUse> = BTreeSet::new();
    let mut sig_ids: BTreeMap<String, u64> = BTreeMap::new();
    let mut env_colls = BTreeSet::new();
    let mut fields = FieldInventory::default();
    let mut vectors = VectorInventory::default();
    let bump = |m: &mut BTreeMap<String, u64>, k: &str| *m.entry(k.to_owned()).or_default() += 1;

    for c in &points {
        for f in &c.fields {
            match f {
                LegacyField::Managed { path, stored } => {
                    let provider = if stored.kind == "metadata_value" {
                        PROVIDER_MANAGED_METADATA
                    } else {
                        PROVIDER_MANAGED_PAYLOAD
                    };
                    bump(&mut providers, provider);
                    fields.managed.insert(path.clone());
                    let e = &stored.envelope;
                    *key_uses
                        .entry(KeyUse {
                            provider: provider.into(),
                            key_id: e.key_id.clone(),
                            material_fingerprint: Some(e.material_fingerprint.clone()),
                            rk_id: (!e.rk_id.is_empty()).then(|| e.rk_id.clone()),
                            rk_epoch: e.rk_epoch,
                            encryption_epoch: Some((
                                stored.schema_version,
                                stored.encryption_epoch,
                            )),
                        })
                        .or_default() += 1;
                }
                LegacyField::Client { path, envelope } => {
                    bump(&mut providers, PROVIDER_CLIENT_PAYLOAD);
                    if !envelope.blind_indexes.is_empty() {
                        bump(&mut providers, PROVIDER_BLIND_INDEX);
                        for b in &envelope.blind_indexes {
                            fields.blind_index.insert(b.field_path.clone());
                        }
                    }
                    fields.client.insert(path.clone());
                    env_colls.insert(envelope.aad.collection_id.clone());
                    if let Some(s) = &envelope.signature {
                        bump(&mut sig_ids, &s.key_id);
                    }
                    *key_uses
                        .entry(KeyUse {
                            provider: PROVIDER_CLIENT_PAYLOAD.into(),
                            key_id: envelope.key_id.clone().unwrap_or_default(),
                            material_fingerprint: None,
                            rk_id: envelope.rk_id.clone(),
                            rk_epoch: envelope.rk_epoch,
                            encryption_epoch: None,
                        })
                        .or_default() += 1;
                }
                LegacyField::BlindIndexToken { path } => {
                    bump(&mut providers, PROVIDER_BLIND_INDEX);
                    fields.blind_index.insert(path.clone());
                }
                LegacyField::Plain { path, .. } => {
                    fields.plain.insert(path.clone());
                }
            }
        }
        for s in &c.sidecars {
            match s {
                LegacySidecar::Trusted {
                    vector_name,
                    vector,
                } => {
                    bump(&mut providers, PROVIDER_TRUSTED_CKKS);
                    vectors
                        .ckks_sidecars
                        .insert(vector_name.clone(), PROVIDER_TRUSTED_CKKS.into());
                    contexts.insert(ContextUse {
                        provider: PROVIDER_TRUSTED_CKKS.into(),
                        vector_name: vector_name.clone(),
                        context_digest: None,
                        security_profile: None,
                        slots: None,
                    });
                    let e = &vector.envelope;
                    *key_uses
                        .entry(KeyUse {
                            provider: PROVIDER_TRUSTED_CKKS.into(),
                            key_id: e.key_id.clone(),
                            material_fingerprint: Some(e.material_fingerprint.clone()),
                            rk_id: (!e.rk_id.is_empty()).then(|| e.rk_id.clone()),
                            rk_epoch: e.rk_epoch,
                            encryption_epoch: None,
                        })
                        .or_default() += 1;
                }
                LegacySidecar::Client {
                    vector_name,
                    vector,
                } => {
                    bump(&mut providers, PROVIDER_CLIENT_CKKS);
                    vectors
                        .ckks_sidecars
                        .insert(vector_name.clone(), PROVIDER_CLIENT_CKKS.into());
                    env_colls.insert(vector.collection_id.clone());
                    if let Some(s) = &vector.signature {
                        bump(&mut sig_ids, &s.key_id);
                    }
                    contexts.insert(ContextUse {
                        provider: PROVIDER_CLIENT_CKKS.into(),
                        vector_name: vector_name.clone(),
                        context_digest: Some(vector.context_digest.clone()),
                        security_profile: Some(vector.security_profile.clone()),
                        slots: Some(vector.slots),
                    });
                    *key_uses
                        .entry(KeyUse {
                            provider: PROVIDER_CLIENT_CKKS.into(),
                            key_id: vector.key_id.clone(),
                            material_fingerprint: None,
                            rk_id: Some(vector.rk_id.clone()),
                            rk_epoch: Some(vector.rk_epoch),
                            encryption_epoch: None,
                        })
                        .or_default() += 1;
                }
            }
        }
    }
    let mut shard_keys = false;
    for p in &snapshot.points {
        shard_keys |= p.shard_key.as_ref().is_some_and(|v| !v.is_null());
        match parse_vectors(p.vector.as_ref()) {
            Ok(vs) => {
                for (name, v) in vs {
                    match v {
                        LegacyVector::Dense(d) => {
                            vectors.dense.entry(name).or_default().insert(d.len());
                        }
                        LegacyVector::Sparse { .. } => {
                            vectors.sparse.insert(name);
                        }
                        LegacyVector::Multi { .. } => {
                            vectors.multi.insert(name);
                        }
                    }
                }
            }
            Err(e) => issues.push(format!("point {}: {}", p.id, e.message)),
        }
    }

    let private = descriptor.private.as_ref().map(|p| {
        let mut prov = Vec::new();
        if p.hnsw.is_some() {
            prov.push(PROVIDER_PRIVATE_HNSW.to_owned());
        }
        if p.result.is_some() {
            prov.push(PROVIDER_PRIVATE_RESULT.to_owned());
        }
        if p.v2_manifest.is_some() {
            prov.push(PROVIDER_PRIVATE_HNSW_V2.to_owned());
        }
        PrivateInventory {
            providers: prov,
            distance: p.hnsw.as_ref().map(|h| h.distance.clone()),
            dim: p.hnsw.as_ref().map(|h| h.dim),
            result_privacy: p.hnsw.as_ref().map(|h| h.result_privacy.clone()),
            logical_node_count: p.hnsw.as_ref().map(|h| h.logical_node_count),
            logical_result_count: p.result.as_ref().map(|r| r.logical_result_count),
            hnsw_checkpoint: p
                .hnsw
                .as_ref()
                .map(|h| (h.index_epoch, h.root_hash.clone())),
            result_checkpoint: p
                .result
                .as_ref()
                .map(|r| (r.index_epoch, r.root_hash.clone())),
            v2_manifest: p.v2_manifest.is_some(),
            distributed_owner: p.distributed_owner,
            resharding: p.resharding,
            checkpoint_owner: p.checkpoint_owner.clone(),
        }
    });
    if let Some(p) = &private {
        for prov in &p.providers {
            *providers.entry(prov.clone()).or_default() += 1;
        }
        if let Some(h) = descriptor.private.as_ref().and_then(|p| p.hnsw.as_ref()) {
            *key_uses
                .entry(KeyUse {
                    provider: PROVIDER_PRIVATE_HNSW.into(),
                    key_id: h.key_id.clone(),
                    material_fingerprint: None,
                    rk_id: Some(h.rk_id.clone()),
                    rk_epoch: Some(h.rk_epoch),
                    encryption_epoch: None,
                })
                .or_default() += 1;
        }
        if let Some(r) = descriptor.private.as_ref().and_then(|p| p.result.as_ref()) {
            *key_uses
                .entry(KeyUse {
                    provider: PROVIDER_PRIVATE_RESULT.into(),
                    key_id: r.key_id.clone(),
                    material_fingerprint: None,
                    rk_id: Some(r.rk_id.clone()),
                    rk_epoch: Some(r.rk_epoch),
                    encryption_epoch: None,
                })
                .or_default() += 1;
        }
    }
    for c in &env_colls {
        if *c != descriptor.crypto_collection_id {
            issues.push(format!(
                "an envelope names crypto collection {c:?}, not the descriptor's"
            ));
        }
    }

    let mut inv = CollectionInventory {
        name: descriptor.name.clone(),
        crypto_collection_id: descriptor.crypto_collection_id.clone(),
        source: snapshot.source_label.clone(),
        source_digest: snapshot.source_digest(),
        pages: snapshot.pages,
        point_count: snapshot.points.len() as u64,
        providers,
        keys: key_uses
            .iter()
            .map(|(k, n)| (format!("{}:{}", k.provider, k.key_id), *n))
            .collect(),
        key_uses: key_uses.into_keys().collect(),
        contexts: contexts.into_iter().collect(),
        signature_key_ids: sig_ids,
        envelope_collection_ids: env_colls,
        fields,
        vectors,
        shard_keys,
        cluster_enabled: descriptor.cluster_enabled,
        used_apis: descriptor.used_apis.clone(),
        private,
        capabilities: Vec::new(),
        verdict: Verdict::StaysOnLegacy {
            reasons: Vec::new(),
        },
        issues,
    };
    let (target, path, mut reasons, notes, requirements) = decide(&inv, descriptor);
    let caps = capability_needs(&inv, descriptor, target);
    for c in &caps {
        if !c.supported {
            reasons.push(format!("{}: {}", c.usage, c.note));
        }
    }
    inv.capabilities = caps;
    if !inv.issues.is_empty() {
        reasons.push(format!(
            "{} unreadable or unsupported legacy envelope(s); see issues",
            inv.issues.len()
        ));
    }
    inv.verdict = match (target, path) {
        (Some(target), Some(path)) if reasons.is_empty() => Verdict::Migratable {
            target,
            path,
            requirements,
            notes,
        },
        _ => {
            if reasons.is_empty() {
                reasons.push("no v2 profile matches this collection".into());
            }
            Verdict::StaysOnLegacy { reasons }
        }
    };
    Ok(inv)
}

type Decision = (
    Option<Profile>,
    Option<MigrationPath>,
    Vec<String>,
    Vec<String>,
    Vec<Requirement>,
);

fn decide(inv: &CollectionInventory, d: &LegacyCollectionDescriptor) -> Decision {
    let mut reasons = Vec::new();
    let mut notes = Vec::new();
    let mut req = vec![Requirement::SourceFreeze];
    let has = |p: &str| inv.providers.get(p).copied().unwrap_or(0) > 0;
    let managed = has(PROVIDER_MANAGED_PAYLOAD) || has(PROVIDER_MANAGED_METADATA);
    let client_payload = has(PROVIDER_CLIENT_PAYLOAD);
    let trusted = has(PROVIDER_TRUSTED_CKKS);
    let client_ckks = has(PROVIDER_CLIENT_CKKS);

    if inv.cluster_enabled
        && d.private
            .as_ref()
            .is_some_and(|p| p.distributed_owner || p.resharding)
    {
        reasons.push(
            "private distributed owner/resharding stays on the legacy service (spec §9)".into(),
        );
    }
    if !inv.vectors.sparse.is_empty() || !inv.vectors.multi.is_empty() || d.quantization {
        reasons.push(
            "encrypted sparse/multivector/quantization collections are refused by v2 (spec §9)"
                .into(),
        );
    }
    if !inv.fields.blind_index.is_empty() {
        if d.used_apis.contains(&LegacyApi::FilterBlindIndex) {
            reasons.push("blind-index exact-match filters have no v2 capability".into());
        } else {
            notes.push("blind-index tokens are not carried over (no filter in use)".into());
        }
    }

    // ---- private ORAM ----
    if let Some(p) = &d.private {
        if p.v2_manifest.is_some() {
            reasons.push(
                "private V2 fixed-capacity append collections stay on the legacy service until the V2 state machine is released (spec §9)"
                    .into(),
            );
            return (None, None, reasons, notes, req);
        }
        if p.distributed_owner || p.resharding {
            reasons.push(
                "private distributed owner/resharding stays on the legacy service (spec §9)".into(),
            );
        }
        let Some(h) = &p.hnsw else {
            reasons.push("private result ORAM without an HNSW index has no v2 profile".into());
            return (None, None, reasons, notes, req);
        };
        if v2_distance(&h.distance).is_none() {
            reasons.push(format!(
                "distance {:?} is not offered by v2 (dot and cosine only)",
                h.distance
            ));
        }
        if h.dim == 0 || h.dim > hard_limits::MAX_DIMENSION {
            reasons.push("private index dimension exceeds the v2 limit".into());
        }
        let target = match h.result_privacy.as_str() {
            "ids_visible" => Profile::PrivateAnnIdsVisible,
            "private_payload_oram_required" => {
                if p.result.is_none() {
                    reasons.push(
                        "ids-hidden private collection lacks its result ORAM manifest".into(),
                    );
                }
                Profile::PrivateAnnIdsHidden
            }
            other => {
                reasons.push(format!("unknown legacy result privacy {other:?}"));
                return (None, None, reasons, notes, req);
            }
        };
        if managed || trusted {
            reasons.push("server-managed data cannot be mixed into a private profile".into());
        }
        req.extend([Requirement::OwnerPlaintextSource, Requirement::NewOwnerKeys]);
        notes.push(
            "the ORAM state is never copied: rebuilt from the owner's plaintext into a new incarnation with fresh keys, layout and position maps"
                .into(),
        );
        return (
            Some(target),
            Some(MigrationPath::PrivateRebuild),
            reasons,
            notes,
            req,
        );
    }

    // ---- vectors ----
    let searched = d.vector_name.clone();
    let dense_names: Vec<&String> = inv.vectors.dense.keys().collect();
    let sidecar_names: Vec<&String> = inv.vectors.ckks_sidecars.keys().collect();
    if inv.vectors.ckks_sidecars.len() > 1 {
        reasons
            .push("v2 collections hold exactly one vector; several CKKS vectors are in use".into());
    }
    if !trusted && !client_ckks {
        if dense_names.len() > 1 && searched.as_ref().is_none_or(|s| !dense_names.contains(&s)) {
            reasons.push(
                "several named vectors are in use; v2 collections hold exactly one (name the searched one in the descriptor)"
                    .into(),
            );
        }
        for (name, dims) in &inv.vectors.dense {
            if searched.as_ref().is_none_or(|s| s == name) && dims.len() > 1 {
                reasons.push(format!("vector {name:?} has inconsistent dimensions"));
            }
        }
    } else if let Some(s) = &searched
        && !sidecar_names.contains(&s)
    {
        reasons.push("the descriptor's vector_name is not a CKKS sidecar".into());
    }
    let distance = d.distance.as_deref().map(v2_distance);
    match distance {
        Some(Some(_)) => {}
        Some(None) => reasons.push(format!(
            "distance {:?} is not offered by v2 (dot and cosine only)",
            d.distance.as_deref().unwrap_or_default()
        )),
        None => reasons.push("the descriptor does not state the distance".into()),
    }

    // ---- profile ----
    if trusted && client_ckks {
        reasons.push("trusted and client CKKS vectors are mixed; v2 fixes one profile per collection (split by the owner)".into());
        return (None, None, reasons, notes, req);
    }
    if client_ckks {
        if managed {
            reasons.push(
                "server-managed payloads cannot be mixed into client_ckks_storage (split by the owner)"
                    .into(),
            );
        }
        req.extend([
            Requirement::OwnerLegacyCkksKeysOrPlaintext,
            Requirement::NewOwnerKeys,
            Requirement::CkksContextOnDestination,
        ]);
        if client_payload {
            req.push(Requirement::OwnerLegacyClientPayloadKeys);
        }
        notes.push(
            "legacy client CKKS ciphertexts use the legacy context (ckks-128-n16384-d4-scale50); the owner decrypts them with the legacy CKKS key (or supplies plaintext) and re-encrypts under the destination context"
                .into(),
        );
        return (
            Some(Profile::ClientCkksStorage),
            Some(MigrationPath::ClientRebind),
            reasons,
            notes,
            req,
        );
    }
    if trusted {
        if managed || client_payload {
            reasons.push(
                "trusted_ckks stores no protected or client payload; split the collection".into(),
            );
        }
        req.extend([
            Requirement::LegacyResourceKeys,
            Requirement::TrustedWorkerAuthorization,
            Requirement::TrustedCkksPlaintextOrReencryptionInput,
            Requirement::ManagedKeyOnDestination,
            Requirement::CkksContextOnDestination,
        ]);
        notes.push(
            "legacy trusted CKKS ciphertexts cannot be re-bound without the old bridge secret key: supply the plaintext vectors or a trusted re-encryption input"
                .into(),
        );
        return (
            Some(Profile::TrustedCkks),
            Some(MigrationPath::TrustedCkksPlaintextIngest),
            reasons,
            notes,
            req,
        );
    }
    if client_payload {
        reasons.push(
            "client AEAD payloads with plaintext vector search have no v2 profile (client payloads exist only with client_ckks_storage and private profiles)"
                .into(),
        );
        return (None, None, reasons, notes, req);
    }
    if inv.vectors.dense.is_empty() && inv.point_count > 0 {
        reasons.push("managed_payload needs a vector per record".into());
    }
    if inv
        .vectors
        .dense
        .values()
        .flatten()
        .any(|d| *d == 0 || *d as u32 > hard_limits::MAX_DIMENSION)
    {
        reasons.push("vector dimension outside the v2 limits".into());
    }
    req.push(Requirement::ManagedKeyOnDestination);
    if managed {
        req.extend([
            Requirement::LegacyResourceKeys,
            Requirement::TrustedWorkerAuthorization,
        ]);
    }
    (
        Some(Profile::ManagedPayload),
        Some(MigrationPath::ManagedReencrypt),
        reasons,
        notes,
        req,
    )
}

fn capability_needs(
    inv: &CollectionInventory,
    d: &LegacyCollectionDescriptor,
    target: Option<Profile>,
) -> Vec<CapabilityNeed> {
    let private = target.is_some_and(Profile::is_private);
    let mut out = Vec::new();
    let check = |usage: String, op: Operation| -> CapabilityNeed {
        let (supported, note) = match target {
            Some(p) => {
                let s = support(p, op);
                (
                    s.is_supported(),
                    match s {
                        sec_protocol::capability::Support::Unsupported { reason } => {
                            format!("{} does not support {}: {reason}", p, op)
                        }
                        _ => format!("{} supports {}", p, op),
                    },
                )
            }
            None => (false, "no target profile".into()),
        };
        CapabilityNeed {
            usage,
            operation: Some(op),
            supported,
            note,
        }
    };
    // Data that exists must be importable.
    if inv.point_count > 0 || private {
        out.push(check(
            "import existing data".into(),
            if private {
                Operation::PrivateBulkLoad
            } else {
                Operation::WriteRecords
            },
        ));
    }
    let mut apis: Vec<LegacyApi> = d.used_apis.clone();
    apis.sort();
    apis.dedup();
    for api in apis {
        match api.need(private) {
            ApiNeed::Op(op) => out.push(check(format!("{api:?}"), op)),
            ApiNeed::NoV2Capability(why) => out.push(CapabilityNeed {
                usage: format!("{api:?}"),
                operation: None,
                supported: false,
                note: why.into(),
            }),
        }
    }
    out
}

/// The distance the destination will use.
pub fn destination_distance(d: &LegacyCollectionDescriptor) -> Option<Distance> {
    match d.private.as_ref().and_then(|p| p.hnsw.as_ref()) {
        Some(h) => v2_distance(&h.distance),
        None => d.distance.as_deref().and_then(v2_distance),
    }
}

impl InventoryReport {
    pub fn new(collections: Vec<CollectionInventory>) -> Self {
        InventoryReport {
            format: INVENTORY_FORMAT.into(),
            collections,
        }
    }
}
