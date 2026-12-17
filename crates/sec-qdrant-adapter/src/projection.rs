//! Immutable projection generations (spec §16, design doc §8).
//!
//! A generation is an independent Qdrant collection
//! `secp_<tenant_tag>_<collection_uuid_simple>_g<n>` built from one fixed source revision. The
//! adapter builds and verifies it; the caller activates it by switching the authoritative
//! pointer in the security database, and later drops the previous generation once no query
//! holds it. This module never decides activation.
//!
//! Point ids are `UUIDv8(SHA256(canonical(PROJECTION_POINT; tenant, collection_id,
//! incarnation_id, logical_id))[..16])`: deterministic (idempotent rebuilds) and scoped to one
//! tenant's collection incarnation. The payload holds only allowlisted public fields (nested), `_sec_rev` and
//! `_sec_lid`.
//!
//! Projection is restricted to `managed_payload` (the only profile whose vectors are public).
//! `private_ann_ids_hidden` forbids per-record projection and query-dependent Qdrant calls
//! outright; every entry point refuses it with `POLICY_MISMATCH`.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde_json::{Value, json};
use uuid::Uuid;

use sec_protocol::canonical::CanonicalWriter;
use sec_protocol::domains;
use sec_protocol::ids::{CollectionId, IncarnationId, LogicalId, TenantId};
use sec_protocol::manifest::PublicField;
use sec_protocol::profile::{Distance, Profile};
use sec_protocol::wire::{PublicFields, PublicFilter};
use sec_protocol::{ErrorCode, SecError};

use crate::client::{
    MAX_DIMENSION, MAX_QUERY_LIMIT, PayloadIndexKind, QdrantClient, QdrantPoint, QueryPoints,
};
use crate::payload::{KEY_LOGICAL_ID, KEY_REVISION};
use crate::{errors, filter, payload};

/// Prefix of every adapter-owned Qdrant collection. Reserved: the compat layer refuses it.
pub const PROJECTION_PREFIX: &str = "secp_";
/// Maximum ids per retrieve call.
pub const MAX_RETRIEVE_IDS: usize = 10_000;

/// Deterministic Qdrant point id of a logical record in one tenant's collection incarnation.
pub fn projection_point_id(
    tenant: &TenantId,
    collection: &CollectionId,
    incarnation: &IncarnationId,
    logical_id: &LogicalId,
) -> Uuid {
    let mut w = CanonicalWriter::new(domains::PROJECTION_POINT);
    w.str(tenant.as_str())
        .uuid(collection.as_uuid())
        .uuid(incarnation.as_uuid())
        .str(logical_id.as_str());
    let digest = w.digest_sha256();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest.as_bytes()[..16]);
    // RFC 9562 version 8 (custom) and the RFC variant.
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid::from_bytes(b)
}

/// Length of the tenant tag in a generation name (hex characters).
pub const TENANT_TAG_LEN: usize = 16;

/// Tenant tag of projection names: the first 16 hex characters of
/// `SHA-256(canonical(PROJECTION_NAME; str tenant))`. Collection ids are also globally unique
/// in the state store; the tag keeps one tenant's projections apart from another's even if a
/// collection id were reused.
pub fn tenant_tag(tenant: &TenantId) -> String {
    let mut w = CanonicalWriter::new(domains::PROJECTION_NAME);
    w.str(tenant.as_str());
    let d = w.digest_sha256();
    let mut out = String::with_capacity(TENANT_TAG_LEN);
    for b in &d.as_bytes()[..TENANT_TAG_LEN / 2] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Name of a projection generation collection:
/// `secp_<tenant_tag>_<collection_uuid_simple>_g<generation>`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct GenerationName {
    tenant_tag: String,
    collection_id: CollectionId,
    generation: u64,
    name: String,
}

impl GenerationName {
    pub fn new(tenant: &TenantId, collection_id: CollectionId, generation: u64) -> Self {
        Self::from_parts(tenant_tag(tenant), collection_id, generation)
    }

    fn from_parts(tenant_tag: String, collection_id: CollectionId, generation: u64) -> Self {
        let name = format!(
            "{PROJECTION_PREFIX}{tenant_tag}_{}_g{generation}",
            collection_id.as_uuid().simple()
        );
        GenerationName {
            tenant_tag,
            collection_id,
            generation,
            name,
        }
    }

    /// Parse a name in its canonical form only (lowercase hex, no leading zeros).
    pub fn parse(s: &str) -> Result<Self, SecError> {
        let bad = || errors::invalid("invalid projection generation name");
        let rest = s.strip_prefix(PROJECTION_PREFIX).ok_or_else(bad)?;
        let (tag, rest) = rest.split_once('_').ok_or_else(bad)?;
        let (hex, gen_text) = rest.split_once("_g").ok_or_else(bad)?;
        if !is_lower_hex(tag, TENANT_TAG_LEN) || !is_lower_hex(hex, 32) {
            return Err(bad());
        }
        let uuid = Uuid::parse_str(hex).map_err(|_| bad())?;
        let generation: u64 = gen_text.parse().map_err(|_| bad())?;
        let parsed = GenerationName::from_parts(tag.to_owned(), CollectionId(uuid), generation);
        if parsed.name != s {
            return Err(bad());
        }
        Ok(parsed)
    }

    /// Whether this generation belongs to `tenant`.
    pub fn belongs_to(&self, tenant: &TenantId) -> bool {
        self.tenant_tag == tenant_tag(tenant)
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }

    pub fn collection_id(&self) -> CollectionId {
        self.collection_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl fmt::Display for GenerationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

impl fmt::Debug for GenerationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GenerationName({})", self.name)
    }
}

/// Everything that identifies and shapes one generation. The caller takes it from the
/// security database (manifest + active-generation row); the same value is passed to build,
/// search and retrieve.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectionTarget {
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub profile: Profile,
    pub generation: u64,
    /// Immutable source data revision the generation is built from (stored as `_sec_rev`).
    pub source_revision: u64,
    pub dimension: u32,
    pub distance: Distance,
    pub public_fields: Vec<PublicField>,
}

impl ProjectionTarget {
    pub fn generation_name(&self) -> GenerationName {
        GenerationName::new(&self.tenant_id, self.collection_id, self.generation)
    }

    /// Profile gate plus structural checks.
    pub fn validate(&self) -> Result<(), SecError> {
        match self.profile {
            Profile::ManagedPayload => {}
            Profile::PrivateAnnIdsHidden => {
                return Err(errors::policy(
                    "projection is forbidden for private_ann_ids_hidden",
                ));
            }
            _ => {
                return Err(errors::policy(
                    "projection is only available for managed_payload",
                ));
            }
        }
        if self.dimension == 0 || self.dimension > MAX_DIMENSION {
            return Err(errors::invalid("invalid vector dimension"));
        }
        if i64::try_from(self.source_revision).is_err() {
            return Err(errors::invalid("source revision out of range"));
        }
        payload::validate_schema(&self.public_fields)
    }

    fn point_id(&self, lid: &LogicalId) -> Uuid {
        projection_point_id(
            &self.tenant_id,
            &self.collection_id,
            &self.incarnation_id,
            lid,
        )
    }

    fn check_vector(&self, v: &[f32]) -> Result<(), SecError> {
        if v.len() != self.dimension as usize {
            return Err(errors::invalid(
                "vector dimension does not match the collection",
            ));
        }
        if v.iter().any(|x| !x.is_finite()) {
            return Err(errors::invalid("vector contains a non-finite value"));
        }
        Ok(())
    }

    /// Check `_sec_lid`/`_sec_rev` of a stored point against its id and this target.
    fn verify_stored(
        &self,
        id: Uuid,
        payload: Option<&serde_json::Map<String, Value>>,
    ) -> Result<LogicalId, SecError> {
        let bad = || errors::integrity("projection point failed verification");
        let payload = payload.ok_or_else(bad)?;
        let lid = payload
            .get(KEY_LOGICAL_ID)
            .and_then(Value::as_str)
            .and_then(|s| LogicalId::new(s).ok())
            .ok_or_else(bad)?;
        let rev = payload
            .get(KEY_REVISION)
            .and_then(Value::as_u64)
            .ok_or_else(bad)?;
        if rev != self.source_revision || self.point_id(&lid) != id {
            tracing::error!(
                generation = %self.generation_name(),
                "projection point does not match its generation"
            );
            return Err(bad());
        }
        Ok(lid)
    }
}

/// One record to project.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedRecord {
    pub logical_id: LogicalId,
    pub vector: Vec<f32>,
    pub public: PublicFields,
}

/// A built and count-verified generation, ready to be activated by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationReport {
    pub name: GenerationName,
    pub point_count: u64,
    pub source_revision: u64,
}

/// A nearest-neighbour query against a generation.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectionQuery {
    pub vector: Vec<f32>,
    pub filter: Option<PublicFilter>,
    pub limit: u32,
    pub with_public: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedHit {
    pub logical_id: LogicalId,
    pub score: f32,
    pub public: Option<PublicFields>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedPoint {
    pub logical_id: LogicalId,
    pub public: Option<PublicFields>,
}

/// Builds, queries and drops projection generations.
#[derive(Debug, Clone)]
pub struct ProjectionBuilder {
    client: QdrantClient,
}

impl ProjectionBuilder {
    pub fn new(client: QdrantClient) -> Self {
        ProjectionBuilder { client }
    }

    pub fn client(&self) -> &QdrantClient {
        &self.client
    }

    /// Build generation `target.generation` from `records` (the complete content of
    /// `target.source_revision`).
    ///
    /// If the generation collection already exists it is a leftover of a failed, never
    /// activated attempt: it is deleted and rebuilt, which makes retries idempotent. The caller
    /// must never pass a generation number that was activated. On success the exact point
    /// count equals the number of records.
    pub async fn build_generation<I>(
        &self,
        target: &ProjectionTarget,
        records: I,
    ) -> Result<GenerationReport, SecError>
    where
        I: IntoIterator<Item = ProjectedRecord>,
    {
        target.validate()?;
        let name = target.generation_name();
        tracing::info!(
            tenant = %target.tenant_id,
            generation = %name,
            source_revision = target.source_revision,
            "building projection generation"
        );
        if self.client.collection_exists(name.as_str()).await? {
            tracing::warn!(generation = %name, "replacing an unfinished projection generation");
            self.client.delete_collection(name.as_str()).await?;
        }
        self.client
            .create_collection(name.as_str(), target.dimension, target.distance)
            .await?;
        match self.fill(target, &name, records).await {
            Ok(report) => Ok(report),
            Err(e) => {
                // Best effort: the generation was never activated, so removing it is safe; a
                // retry would delete it anyway.
                if self.client.delete_collection(name.as_str()).await.is_err() {
                    tracing::warn!(generation = %name, "could not remove a failed projection generation");
                }
                Err(e)
            }
        }
    }

    async fn fill<I>(
        &self,
        target: &ProjectionTarget,
        name: &GenerationName,
        records: I,
    ) -> Result<GenerationReport, SecError>
    where
        I: IntoIterator<Item = ProjectedRecord>,
    {
        let rev_path =
            sec_protocol::ids::FieldPath::new(KEY_REVISION).map_err(|_| SecError::internal())?;
        self.client
            .create_payload_index(name.as_str(), &rev_path, PayloadIndexKind::Integer)
            .await?;
        for f in &target.public_fields {
            self.client
                .create_payload_index(name.as_str(), &f.path, f.kind.into())
                .await?;
        }
        let batch_size = self.client.upsert_batch_size();
        let mut seen: HashSet<Uuid> = HashSet::new();
        let mut batch: Vec<QdrantPoint> = Vec::with_capacity(batch_size);
        let mut expected: u64 = 0;
        for rec in records {
            target.check_vector(&rec.vector)?;
            let id = target.point_id(&rec.logical_id);
            if !seen.insert(id) {
                return Err(errors::invalid("duplicate logical id in projection source"));
            }
            let mut p = payload::public_to_nested(&rec.public, &target.public_fields)?;
            p.insert(KEY_REVISION.to_string(), json!(target.source_revision));
            p.insert(KEY_LOGICAL_ID.to_string(), json!(rec.logical_id.as_str()));
            batch.push(QdrantPoint {
                id,
                vector: rec.vector,
                payload: p,
            });
            expected += 1;
            if batch.len() >= batch_size {
                self.client.upsert_points(name.as_str(), &batch).await?;
                batch.clear();
            }
        }
        if !batch.is_empty() {
            self.client.upsert_points(name.as_str(), &batch).await?;
        }
        let count = self.client.count_points(name.as_str()).await?;
        if count != expected {
            tracing::error!(generation = %name, expected, count, "projection count mismatch");
            return Err(SecError::new(
                ErrorCode::Internal,
                "projection generation failed verification",
            ));
        }
        Ok(GenerationReport {
            name: name.clone(),
            point_count: count,
            source_revision: target.source_revision,
        })
    }

    /// Delete a generation collection. Returns `false` if it did not exist.
    pub async fn drop_generation(&self, name: &GenerationName) -> Result<bool, SecError> {
        self.client.delete_collection(name.as_str()).await
    }

    /// Whether the generation collection exists (it may be unfinished: only the security
    /// database knows whether it was activated).
    pub async fn generation_exists(&self, name: &GenerationName) -> Result<bool, SecError> {
        self.client.collection_exists(name.as_str()).await
    }

    /// Eventual-consistency nearest search on one explicit generation (spec §16). Results carry
    /// logical ids and, if requested, the allowlisted public fields.
    pub async fn search_generation(
        &self,
        target: &ProjectionTarget,
        query: &ProjectionQuery,
    ) -> Result<Vec<ProjectedHit>, SecError> {
        target.validate()?;
        target.check_vector(&query.vector)?;
        if query.limit == 0 || query.limit > MAX_QUERY_LIMIT {
            return Err(SecError::new(
                ErrorCode::LimitExceeded,
                "query limit out of range",
            ));
        }
        let rev_cond = json!({ "key": KEY_REVISION, "match": { "value": target.source_revision } });
        let mut must = vec![rev_cond];
        if let Some(f) = &query.filter {
            must.push(filter::to_qdrant(f, &target.public_fields)?);
        }
        let name = target.generation_name();
        let hits = self
            .client
            .query_points(
                name.as_str(),
                &QueryPoints {
                    vector: query.vector.clone(),
                    filter: Some(json!({ "must": must })),
                    limit: query.limit,
                    // `_sec_lid` is always needed; the payload holds nothing but public data.
                    with_payload: true,
                },
            )
            .await?;
        hits.into_iter()
            .map(|h| {
                let logical_id = target.verify_stored(h.id, h.payload.as_ref())?;
                let public = match (&h.payload, query.with_public) {
                    (Some(p), true) => Some(payload::nested_to_public(p, &target.public_fields)?),
                    _ => None,
                };
                Ok(ProjectedHit {
                    logical_id,
                    score: h.score,
                    public,
                })
            })
            .collect()
    }

    /// Retrieve records by logical id, in request order; unknown ids are omitted and
    /// duplicates returned once.
    pub async fn retrieve_generation(
        &self,
        target: &ProjectionTarget,
        logical_ids: &[LogicalId],
        with_public: bool,
    ) -> Result<Vec<ProjectedPoint>, SecError> {
        target.validate()?;
        if logical_ids.len() > MAX_RETRIEVE_IDS {
            return Err(SecError::new(ErrorCode::LimitExceeded, "too many ids"));
        }
        let mut order = Vec::with_capacity(logical_ids.len());
        let mut seen = HashSet::new();
        for lid in logical_ids {
            let id = target.point_id(lid);
            if seen.insert(id) {
                order.push(id);
            }
        }
        let name = target.generation_name();
        let records = self
            .client
            .retrieve_points(name.as_str(), &order, true)
            .await?;
        let mut by_id = HashMap::with_capacity(records.len());
        for r in records {
            let lid = target.verify_stored(r.id, r.payload.as_ref())?;
            let public = match (&r.payload, with_public) {
                (Some(p), true) => Some(payload::nested_to_public(p, &target.public_fields)?),
                _ => None,
            };
            by_id.insert(
                r.id,
                ProjectedPoint {
                    logical_id: lid,
                    public,
                },
            );
        }
        Ok(order.iter().filter_map(|id| by_id.remove(id)).collect())
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn generation_names() {
        let c = CollectionId::from_str("0123ABCD-0000-4000-8000-00000000FFFF").unwrap();
        let t = TenantId::new("tenant-a").unwrap();
        let tb = TenantId::new("tenant-b").unwrap();
        let n = GenerationName::new(&t, c, 7);
        let tag = tenant_tag(&t);
        // Pin the tag derivation: first 8 bytes of SHA-256(canonical(PROJECTION_NAME; tenant)).
        let mut msg = Vec::new();
        let domain = domains::PROJECTION_NAME.as_bytes();
        msg.extend_from_slice(&(domain.len() as u32).to_be_bytes());
        msg.extend_from_slice(domain);
        msg.extend_from_slice(&8u32.to_be_bytes());
        msg.extend_from_slice(b"tenant-a");
        let d = sec_protocol::sha256(&msg);
        let expect: String = d.0[..8].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(tag, expect);
        let hex = "0123abcd00004000800000000000ffff";
        assert_eq!(n.as_str(), format!("secp_{tag}_{hex}_g7"));
        assert_eq!(GenerationName::parse(n.as_str()).unwrap(), n);
        assert_eq!(n.collection_id(), c);
        assert_eq!(n.generation(), 7);
        assert!(n.belongs_to(&t));
        assert!(!n.belongs_to(&tb));
        // Same collection id and generation in another tenant: another Qdrant collection.
        assert_ne!(GenerationName::new(&tb, c, 7).as_str(), n.as_str());
        assert_eq!(
            GenerationName::new(&t, c, u64::MAX).as_str(),
            format!("secp_{tag}_{hex}_g18446744073709551615")
        );
        assert_eq!(
            GenerationName::parse(&format!("secp_{tag}_{hex}_g0"))
                .unwrap()
                .generation(),
            0
        );
        for bad in [
            format!("secp_{tag}_{}_g7", hex.to_uppercase()),
            format!("secp_{}_{hex}_g7", tag.to_uppercase()),
            format!("secp_{hex}_g7"),
            format!("secp_{}_{hex}_g7", &tag[1..]),
            format!("secp_{tag}_{hex}_g07"),
            format!("secp_{tag}_{hex}_g"),
            format!("secp_{tag}_{hex}_g+7"),
            format!("secp_{tag}_{hex}_g-7"),
            format!("secp_{tag}_0123abcd-0000-4000-8000-00000000ffff_g7"),
            format!("secp_{tag}_{hex}_g7_x"),
            format!("secq_{tag}_{hex}_g7"),
            format!("SECP_{tag}_{hex}_g7"),
            format!("secp_{tag}_{}_g7", &hex[1..]),
            format!("secp_{tag}_{hex}0_g7"),
            format!("secp_{tag}_{hex}_g18446744073709551616"),
        ] {
            assert!(GenerationName::parse(&bad).is_err(), "{bad}");
        }
        crate::client::validate_collection_name(n.as_str()).unwrap();
    }

    #[test]
    fn point_ids_are_deterministic_v8() {
        let c = CollectionId::from_str("11111111-1111-4111-8111-111111111111").unwrap();
        let c2 = CollectionId::from_str("22222222-2222-4222-8222-222222222222").unwrap();
        let i = IncarnationId::from_str("33333333-3333-4333-8333-333333333333").unwrap();
        let i2 = IncarnationId::from_str("44444444-4444-4444-8444-444444444444").unwrap();
        let l = LogicalId::new("doc-1").unwrap();
        let t = TenantId::new("t1").unwrap();
        let t2 = TenantId::new("t2").unwrap();
        let a = projection_point_id(&t, &c, &i, &l);
        assert_eq!(a, projection_point_id(&t, &c, &i, &l));
        assert_ne!(a, projection_point_id(&t2, &c, &i, &l));
        assert_eq!(a.get_version_num(), 8);
        assert_eq!(a.get_variant(), uuid::Variant::RFC4122);
        assert_ne!(a, projection_point_id(&t, &c2, &i, &l));
        assert_ne!(a, projection_point_id(&t, &c, &i2, &l));
        assert_ne!(
            a,
            projection_point_id(&t, &c, &i, &LogicalId::new("doc-2").unwrap())
        );

        // Pin the exact derivation: SHA256 of the canonical message, first 16 bytes, v8 bits.
        let mut msg = Vec::new();
        let domain = domains::PROJECTION_POINT.as_bytes();
        msg.extend_from_slice(&(domain.len() as u32).to_be_bytes());
        msg.extend_from_slice(domain);
        msg.extend_from_slice(&2u32.to_be_bytes());
        msg.extend_from_slice(b"t1");
        msg.extend_from_slice(c.as_uuid().as_bytes());
        msg.extend_from_slice(i.as_uuid().as_bytes());
        msg.extend_from_slice(&5u32.to_be_bytes());
        msg.extend_from_slice(b"doc-1");
        let d = sec_protocol::sha256(&msg);
        let mut expect = [0u8; 16];
        expect.copy_from_slice(&d.0[..16]);
        expect[6] = (expect[6] & 0x0f) | 0x80;
        expect[8] = (expect[8] & 0x3f) | 0x80;
        assert_eq!(a, Uuid::from_bytes(expect));
        // Only the version/variant bits differ from the raw digest prefix.
        for (k, (x, y)) in a.as_bytes().iter().zip(&d.0[..16]).enumerate() {
            match k {
                6 => assert_eq!(x & 0x0f, y & 0x0f),
                8 => assert_eq!(x & 0x3f, y & 0x3f),
                _ => assert_eq!(x, y),
            }
        }
    }

    fn target(profile: Profile) -> ProjectionTarget {
        ProjectionTarget {
            tenant_id: TenantId::new("t1").unwrap(),
            collection_id: CollectionId::new_random(),
            incarnation_id: IncarnationId::new_random(),
            profile,
            generation: 1,
            source_revision: 5,
            dimension: 4,
            distance: Distance::Cosine,
            public_fields: vec![],
        }
    }

    #[test]
    fn profile_gate() {
        assert!(target(Profile::ManagedPayload).validate().is_ok());
        for p in Profile::ALL
            .iter()
            .copied()
            .filter(|p| *p != Profile::ManagedPayload)
        {
            assert_eq!(
                target(p).validate().unwrap_err().code,
                ErrorCode::PolicyMismatch
            );
        }
        let mut t = target(Profile::ManagedPayload);
        t.source_revision = u64::MAX;
        assert_eq!(t.validate().unwrap_err().code, ErrorCode::InvalidArgument);
        let mut t = target(Profile::ManagedPayload);
        t.dimension = 0;
        assert!(t.validate().is_err());
    }

    #[tokio::test]
    async fn ids_hidden_is_refused_before_any_network_call() {
        // Unroutable address: any network attempt would fail with UNAVAILABLE, not
        // POLICY_MISMATCH.
        let client =
            QdrantClient::new(crate::QdrantConfig::new("http://127.0.0.1:9", None)).unwrap();
        let b = ProjectionBuilder::new(client);
        let t = target(Profile::PrivateAnnIdsHidden);
        let rec = ProjectedRecord {
            logical_id: LogicalId::new("a").unwrap(),
            vector: vec![1.0; 4],
            public: PublicFields::new(),
        };
        assert_eq!(
            b.build_generation(&t, vec![rec]).await.unwrap_err().code,
            ErrorCode::PolicyMismatch
        );
        let q = ProjectionQuery {
            vector: vec![1.0; 4],
            filter: None,
            limit: 3,
            with_public: false,
        };
        assert_eq!(
            b.search_generation(&t, &q).await.unwrap_err().code,
            ErrorCode::PolicyMismatch
        );
        assert_eq!(
            b.retrieve_generation(&t, &[LogicalId::new("a").unwrap()], true)
                .await
                .unwrap_err()
                .code,
            ErrorCode::PolicyMismatch
        );
        // And an unreachable server is UNAVAILABLE for an allowed profile.
        let t = target(Profile::ManagedPayload);
        assert_eq!(
            b.search_generation(&t, &q).await.unwrap_err().code,
            ErrorCode::Unavailable
        );
    }
}
