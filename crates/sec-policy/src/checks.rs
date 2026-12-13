//! Shared checks: request binding, vectors, public fields, filters, CKKS material.

use sec_protocol::ids::FieldPath;
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::profile::{Distance, Operation, Profile, PublicFieldKind, ResultPrivacy};
use sec_protocol::request::RequestMeta;
use sec_protocol::wire::{
    CkksCiphertextWire, CkksProfileInfo, PublicFields, PublicFilter, PublicValue,
};
use sec_protocol::{ErrorCode, SecError};

use crate::context::{CollectionContext, PolicyConfig};

pub(crate) fn fail<T>(code: ErrorCode, message: &'static str) -> Result<T, SecError> {
    Err(SecError::new(code, message))
}

/// Maximum nesting depth of a [`PublicFilter`].
pub const MAX_FILTER_DEPTH: usize = 8;
/// Maximum number of nodes in a [`PublicFilter`].
pub const MAX_FILTER_NODES: usize = 64;
/// Largest integer that widens to `f64` without loss (float public fields).
const MAX_EXACT_F64_INT: i64 = 1 << 53;

/// Whether `expected_revision` must be present for a mutation (spec §11, `RequestMeta` docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionRule {
    /// The caller must state the `access_revision` it builds on (compare-and-set).
    Required,
    /// `None` means "apply on top of whatever is current"; `Some` is still a CAS.
    Optional,
}

/// Presence rule of `RequestMeta::expected_revision`:
///
/// - `client_ckks_storage` writes/deletes: **required**. The owner signs each record and keeps
///   its own view of the collection; an unconditional write could silently interleave with a
///   concurrent owner writer.
/// - `managed_payload` / `trusted_ckks` writes/deletes: optional. The trusted gateway produces
///   immutable per-revision record versions, so last-writer-wins per logical id is the
///   documented default; a supplied value is enforced as CAS by the executor.
///
/// Private commits always carry `old_access_revision` in the signed binding; other commands
/// carry no `RequestMeta`.
pub fn expected_revision_rule(profile: Profile, op: Operation) -> RevisionRule {
    match (profile, op) {
        (Profile::ClientCkksStorage, Operation::WriteRecords | Operation::DeleteRecords) => {
            RevisionRule::Required
        }
        _ => RevisionRule::Optional,
    }
}

/// Request binding checks for a **new execution** (see the crate docs for the idempotency
/// contract: exact retries of committed requests never reach this function).
pub(crate) fn check_meta(
    meta: &RequestMeta,
    op: Operation,
    ctx: &CollectionContext,
    cfg: &PolicyConfig,
) -> Result<(), SecError> {
    if meta.collection_id != ctx.collection_id() {
        return fail(
            ErrorCode::InvalidArgument,
            "request is bound to a different collection",
        );
    }
    if &meta.policy_digest != ctx.policy_digest() {
        return fail(
            ErrorCode::PolicyMismatch,
            "policy digest does not match the collection policy",
        );
    }
    check_expiry(meta.expires_at_unix_ms, cfg)?;
    if expected_revision_rule(ctx.profile(), op) == RevisionRule::Required
        && meta.expected_revision.is_none()
    {
        return fail(
            ErrorCode::InvalidArgument,
            "expected_revision is required for this operation",
        );
    }
    Ok(())
}

/// `expires_at` must lie in `(now - skew, now + max_request_ttl + skew]`.
pub(crate) fn check_expiry(expires_at_unix_ms: u64, cfg: &PolicyConfig) -> Result<(), SecError> {
    if expires_at_unix_ms.saturating_add(cfg.max_clock_skew_ms) <= cfg.now_ms {
        return fail(ErrorCode::InvalidArgument, "request expired");
    }
    if expires_at_unix_ms
        > cfg
            .now_ms
            .saturating_add(cfg.max_request_ttl_ms)
            .saturating_add(cfg.max_clock_skew_ms)
    {
        return fail(
            ErrorCode::InvalidArgument,
            "request expiry is too far in the future",
        );
    }
    Ok(())
}

fn check_dimension_finite(v: &[f32], manifest: &SecurityManifest) -> Result<f64, SecError> {
    if v.len() != manifest.dimension as usize {
        return fail(
            ErrorCode::InvalidArgument,
            "vector dimension does not match the collection",
        );
    }
    let mut norm2 = 0.0f64;
    for x in v {
        if !x.is_finite() {
            return fail(
                ErrorCode::InvalidArgument,
                "vector contains a non-finite value",
            );
        }
        norm2 += f64::from(*x) * f64::from(*x);
    }
    if !norm2.is_finite() {
        return fail(ErrorCode::InvalidArgument, "vector norm is not finite");
    }
    Ok(norm2.sqrt())
}

/// Plaintext vector for f64 consumers (trusted CKKS): dimension-checked, finite, and
/// L2-normalized for cosine (zero vectors rejected).
pub(crate) fn normalize_f64(v: &[f32], manifest: &SecurityManifest) -> Result<Vec<f64>, SecError> {
    let norm = check_dimension_finite(v, manifest)?;
    match manifest.distance {
        Distance::Dot => Ok(v.iter().map(|x| f64::from(*x)).collect()),
        Distance::Cosine => {
            if norm == 0.0 {
                return fail(ErrorCode::InvalidArgument, "cosine vector must not be zero");
            }
            Ok(v.iter().map(|x| f64::from(*x) / norm).collect())
        }
    }
}

/// Public vector (Qdrant projection): same rules, kept as f32.
pub(crate) fn normalize_f32(v: &[f32], manifest: &SecurityManifest) -> Result<Vec<f32>, SecError> {
    let normalized = normalize_f64(v, manifest)?;
    // Values are in [-1, 1] for cosine or were f32 to begin with, so the cast is exact or
    // rounds; it cannot overflow.
    Ok(normalized.into_iter().map(|x| x as f32).collect())
}

/// Validate one record's public fields: allowlisted path, matching kind, finite floats, no
/// overlap with protected paths (`protected`). Integers are widened for float fields.
pub(crate) fn check_public_fields<'a>(
    public: PublicFields,
    manifest: &SecurityManifest,
    protected: impl Iterator<Item = &'a FieldPath> + Clone,
) -> Result<PublicFields, SecError> {
    if !public.is_empty() && manifest.result_privacy == ResultPrivacy::IdsHidden {
        return fail(
            ErrorCode::PolicyMismatch,
            "ids_hidden collections have no per-record public projection",
        );
    }
    let mut out = PublicFields::new();
    for (path, value) in public {
        reject_protected_overlap(&path, protected.clone())?;
        let Some(kind) = manifest.is_public_field(&path) else {
            return fail(
                ErrorCode::PolicyMismatch,
                "field is not in the public allowlist",
            );
        };
        let value = match (kind, value) {
            (PublicFieldKind::Keyword, v @ PublicValue::Keyword(_))
            | (PublicFieldKind::Integer, v @ PublicValue::Integer(_))
            | (PublicFieldKind::Bool, v @ PublicValue::Bool(_)) => v,
            (PublicFieldKind::Float, PublicValue::Float(f)) => {
                if !f.is_finite() {
                    return fail(ErrorCode::InvalidArgument, "public float must be finite");
                }
                PublicValue::Float(f)
            }
            (PublicFieldKind::Float, PublicValue::Integer(i)) => {
                if !(-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&i) {
                    return fail(
                        ErrorCode::PolicyMismatch,
                        "integer does not fit a float public field exactly",
                    );
                }
                PublicValue::Float(i as f64)
            }
            _ => {
                return fail(
                    ErrorCode::PolicyMismatch,
                    "public field value has the wrong kind",
                );
            }
        };
        out.insert(path, value);
    }
    Ok(out)
}

/// A path that equals, is a parent of, or is a child of a protected path is never public.
pub(crate) fn reject_protected_overlap<'a>(
    path: &FieldPath,
    mut protected: impl Iterator<Item = &'a FieldPath>,
) -> Result<(), SecError> {
    if protected.any(|p| p.overlaps(path)) {
        return fail(ErrorCode::PolicyMismatch, "path overlaps a protected field");
    }
    Ok(())
}

/// Validate a search filter against the manifest allowlist and known protected paths.
pub(crate) fn check_filter(
    filter: &PublicFilter,
    manifest: &SecurityManifest,
    protected: &[FieldPath],
) -> Result<(), SecError> {
    let mut nodes = 0usize;
    check_filter_node(filter, manifest, protected, 1, &mut nodes)
}

fn check_filter_node(
    filter: &PublicFilter,
    manifest: &SecurityManifest,
    protected: &[FieldPath],
    depth: usize,
    nodes: &mut usize,
) -> Result<(), SecError> {
    *nodes += 1;
    if depth > MAX_FILTER_DEPTH || *nodes > MAX_FILTER_NODES {
        return fail(ErrorCode::LimitExceeded, "filter is too large");
    }
    let field_kind = |path: &FieldPath| -> Result<PublicFieldKind, SecError> {
        reject_protected_overlap(path, protected.iter())?;
        manifest.is_public_field(path).ok_or_else(|| {
            SecError::new(
                ErrorCode::PolicyMismatch,
                "filter path is not in the public allowlist",
            )
        })
    };
    match filter {
        PublicFilter::And(items) | PublicFilter::Or(items) => {
            if items.is_empty() {
                return fail(ErrorCode::InvalidArgument, "empty filter clause");
            }
            for item in items {
                check_filter_node(item, manifest, protected, depth + 1, nodes)?;
            }
            Ok(())
        }
        PublicFilter::Not(inner) => check_filter_node(inner, manifest, protected, depth + 1, nodes),
        PublicFilter::Match { path, value } => {
            let kind = field_kind(path)?;
            match (kind, value) {
                (_, PublicValue::Float(_)) | (PublicFieldKind::Float, _) => fail(
                    ErrorCode::UnsupportedCapability,
                    "equality match on floats is not supported",
                ),
                (PublicFieldKind::Keyword, PublicValue::Keyword(_))
                | (PublicFieldKind::Integer, PublicValue::Integer(_))
                | (PublicFieldKind::Bool, PublicValue::Bool(_)) => Ok(()),
                _ => fail(
                    ErrorCode::PolicyMismatch,
                    "match value has the wrong kind for the field",
                ),
            }
        }
        PublicFilter::Range { path, gte, lte } => {
            let kind = field_kind(path)?;
            if !matches!(kind, PublicFieldKind::Integer | PublicFieldKind::Float) {
                return fail(
                    ErrorCode::PolicyMismatch,
                    "range filter needs a numeric field",
                );
            }
            if gte.is_none() && lte.is_none() {
                return fail(ErrorCode::InvalidArgument, "range filter needs a bound");
            }
            if gte.is_some_and(|x| !x.is_finite()) || lte.is_some_and(|x| !x.is_finite()) {
                return fail(ErrorCode::InvalidArgument, "range bound must be finite");
            }
            if let (Some(a), Some(b)) = (gte, lte)
                && a > b
            {
                return fail(ErrorCode::InvalidArgument, "empty range");
            }
            Ok(())
        }
    }
}

/// client_ckks_storage: the CKKS context belongs to the owner. The profile name must be a known
/// CKKS profile whose slot count fits the dimension, and the digest must not be a context
/// that a configured worker serves: every configured worker holds its secret key, so the
/// service could decrypt every stored vector (SECURITY_MODEL §2.3).
pub(crate) fn check_client_ckks_context(
    manifest: &SecurityManifest,
    cfg: &PolicyConfig,
) -> Result<(), SecError> {
    let Some(ckks) = &manifest.ckks else {
        return fail(ErrorCode::PolicyMismatch, "collection has no CKKS profile");
    };
    let Some(slots) = sec_protocol::manifest::ckks_profile_slots(&ckks.profile_name) else {
        return fail(ErrorCode::ContextMismatch, "unknown CKKS profile");
    };
    if manifest.dimension > slots {
        return fail(
            ErrorCode::InvalidArgument,
            "dimension not supported by the CKKS profile",
        );
    }
    if cfg
        .ckks_profiles
        .iter()
        .any(|p| p.context_digest == ckks.context_digest)
    {
        return fail(
            ErrorCode::ContextMismatch,
            "client_ckks_storage needs a client-owned CKKS context; the service holds the \
             secret key of this one",
        );
    }
    Ok(())
}

/// The configured worker that serves `manifest.ckks` (name and context digest must match).
pub(crate) fn check_ckks_worker<'c>(
    manifest: &SecurityManifest,
    cfg: &'c PolicyConfig,
) -> Result<&'c CkksProfileInfo, SecError> {
    let Some(ckks) = &manifest.ckks else {
        return fail(ErrorCode::PolicyMismatch, "collection has no CKKS profile");
    };
    let Some(info) = cfg
        .ckks_profiles
        .iter()
        .find(|p| p.context_digest == ckks.context_digest)
    else {
        return fail(
            ErrorCode::ContextMismatch,
            "no configured CKKS worker serves this context",
        );
    };
    if !cfg.ckks_context_allows(&info.context_digest, &manifest.tenant_id) {
        // Same answer as an unknown context: the tenant learns nothing about other contexts.
        return fail(
            ErrorCode::ContextMismatch,
            "no configured CKKS worker serves this context",
        );
    }
    if info.profile_name != ckks.profile_name {
        return fail(
            ErrorCode::ContextMismatch,
            "CKKS profile name does not match the worker context",
        );
    }
    if !info.real_backend && !cfg.allow_fake_ckks {
        return fail(
            ErrorCode::UnsupportedCapability,
            "fake CKKS backend is not allowed",
        );
    }
    if manifest.dimension > info.max_dimension || !info.distances.contains(&manifest.distance) {
        return fail(
            ErrorCode::InvalidArgument,
            "dimension or distance not supported by the CKKS profile",
        );
    }
    Ok(info)
}

/// Client CKKS ciphertext: manifest context digest, non-empty, within `max_ciphertext_bytes`.
pub(crate) fn check_ckks_ciphertext(
    ct: &CkksCiphertextWire,
    manifest: &SecurityManifest,
) -> Result<(), SecError> {
    if Some(ct.context_digest) != manifest.context_digest {
        return fail(
            ErrorCode::ContextMismatch,
            "ciphertext context does not match the collection",
        );
    }
    if ct.ciphertext.is_empty() {
        return fail(ErrorCode::InvalidArgument, "empty ciphertext");
    }
    if ct.ciphertext.len() > manifest.limits.max_ciphertext_bytes as usize {
        return fail(ErrorCode::LimitExceeded, "ciphertext too large");
    }
    Ok(())
}

/// `1..=max_top_k`.
pub(crate) fn check_limit(limit: u32, manifest: &SecurityManifest) -> Result<(), SecError> {
    if limit == 0 {
        return fail(ErrorCode::InvalidArgument, "limit must be positive");
    }
    if limit > manifest.limits.max_top_k {
        return fail(ErrorCode::LimitExceeded, "limit exceeds max_top_k");
    }
    Ok(())
}

/// Non-empty, unique, at most `max` ids.
pub(crate) fn check_id_batch<T: Ord>(ids: &[T], max: u32) -> Result<(), SecError> {
    if ids.is_empty() {
        return fail(ErrorCode::InvalidArgument, "empty batch");
    }
    if ids.len() > max as usize {
        return fail(ErrorCode::LimitExceeded, "batch exceeds max_batch_records");
    }
    let mut sorted: Vec<&T> = ids.iter().collect();
    sorted.sort();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return fail(ErrorCode::InvalidArgument, "duplicate logical id in batch");
    }
    Ok(())
}
