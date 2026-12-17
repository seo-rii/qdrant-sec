//! Every v2 domain-separation string. Legacy (v1) domains live only in `sec-crypto::legacy`
//! and never share the `qdrant-sec/v2/` prefix (spec §20).

pub const POLICY: &str = "qdrant-sec/v2/policy";
pub const MANIFEST: &str = "qdrant-sec/v2/manifest";
pub const MANIFEST_SIGNATURE: &str = "qdrant-sec/v2/manifest-signature";
pub const STATE_HEAD: &str = "qdrant-sec/v2/state-head";
pub const STATE_HEAD_SIGNATURE: &str = "qdrant-sec/v2/state-head-signature";
pub const REQUEST: &str = "qdrant-sec/v2/request";
pub const REQUEST_SIGNATURE: &str = "qdrant-sec/v2/request-signature";
pub const RECORD_WRITE: &str = "qdrant-sec/v2/record-write";
pub const RECORD_SIGNATURE: &str = "qdrant-sec/v2/record-signature";
/// Version 2 of the owner record signature: also binds the owner record version
/// (`RecordWrite::owner_version`), so an older signed version cannot be replayed undetected.
pub const RECORD_SIGNATURE_V2: &str = "qdrant-sec/v2/record-signature/2";
/// Write body digest of a batch in which any record carries an owner record version.
pub const RECORD_WRITE_V2: &str = "qdrant-sec/v2/record-write/2";
pub const ENVELOPE_AAD: &str = "qdrant-sec/v2/envelope-aad";
pub const ENVELOPE: &str = "qdrant-sec/v2/envelope";
pub const KDF: &str = "qdrant-sec/v2/kdf";
pub const ORAM_NODE: &str = "qdrant-sec/v2/oram-node";
pub const READ_WINDOW: &str = "qdrant-sec/v2/read-window";
pub const READ_TRANSCRIPT: &str = "qdrant-sec/v2/read-transcript";
pub const PRIVATE_COMMIT: &str = "qdrant-sec/v2/private-commit";
pub const PRIVATE_COMMIT_SIGNATURE: &str = "qdrant-sec/v2/private-commit-signature";
pub const RECOVERY_APPROVAL: &str = "qdrant-sec/v2/recovery-approval";
pub const RECEIPT: &str = "qdrant-sec/v2/receipt";
pub const RECEIPT_SIGNATURE: &str = "qdrant-sec/v2/receipt-signature";
pub const SESSION_GRANT_SIGNATURE: &str = "qdrant-sec/v2/session-grant-signature";
pub const CHECKPOINT: &str = "qdrant-sec/v2/checkpoint";
pub const CHECKPOINT_AAD: &str = "qdrant-sec/v2/checkpoint-aad";
/// Version 2 of the CKKS query authorization: also binds the filter digest, `with_public` and
/// an expiry (the first version bound neither).
pub const CKKS_QUERY: &str = "qdrant-sec/v2/ckks-query/2";
pub const CKKS_WORKER_FRAME: &str = "qdrant-sec/v2/ckks-worker-frame";
pub const CKKS_EVAL_PLAN: &str = "qdrant-sec/v2/ckks-eval-plan";
pub const CKKS_CONTEXT: &str = "qdrant-sec/v2/ckks-context";
pub const PROJECTION_POINT: &str = "qdrant-sec/v2/projection-point/2";
pub const EXPORT_MANIFEST: &str = "qdrant-sec/v2/export-manifest";
pub const EXPORT_MANIFEST_SIGNATURE: &str = "qdrant-sec/v2/export-manifest-signature";
pub const MIGRATION_CERTIFICATE: &str = "qdrant-sec/v2/migration-certificate";
pub const BLIND_INDEX: &str = "qdrant-sec/v2/blind-index";
/// Owner authorization of a private session open.
pub const PRIVATE_OPEN: &str = "qdrant-sec/v2/private-open";
/// Owner authorization to abandon an unresolved private operation without a commit.
pub const PRIVATE_ABANDON: &str = "qdrant-sec/v2/private-abandon";
/// Tenant namespace of projection generation names.
pub const PROJECTION_NAME: &str = "qdrant-sec/v2/projection-name";
/// Tenant namespace of compat passthrough collection names.
pub const COMPAT_NAMESPACE: &str = "qdrant-sec/v2/compat-namespace";
/// Canonical digest of one export item.
pub const EXPORT_ITEM: &str = "qdrant-sec/v2/export-item";
/// Canonical digest of a public filter (CKKS query authorization).
pub const PUBLIC_FILTER: &str = "qdrant-sec/v2/public-filter";

pub const ALL: &[&str] = &[
    POLICY,
    MANIFEST,
    MANIFEST_SIGNATURE,
    STATE_HEAD,
    STATE_HEAD_SIGNATURE,
    REQUEST,
    REQUEST_SIGNATURE,
    RECORD_WRITE,
    RECORD_SIGNATURE,
    RECORD_SIGNATURE_V2,
    RECORD_WRITE_V2,
    ENVELOPE_AAD,
    ENVELOPE,
    KDF,
    ORAM_NODE,
    READ_WINDOW,
    READ_TRANSCRIPT,
    PRIVATE_COMMIT,
    PRIVATE_COMMIT_SIGNATURE,
    RECOVERY_APPROVAL,
    RECEIPT,
    RECEIPT_SIGNATURE,
    SESSION_GRANT_SIGNATURE,
    CHECKPOINT,
    CHECKPOINT_AAD,
    CKKS_QUERY,
    CKKS_WORKER_FRAME,
    CKKS_EVAL_PLAN,
    CKKS_CONTEXT,
    PROJECTION_POINT,
    EXPORT_MANIFEST,
    EXPORT_MANIFEST_SIGNATURE,
    MIGRATION_CERTIFICATE,
    BLIND_INDEX,
    PRIVATE_OPEN,
    PRIVATE_ABANDON,
    PROJECTION_NAME,
    COMPAT_NAMESPACE,
    EXPORT_ITEM,
    PUBLIC_FILTER,
];

#[cfg(test)]
mod tests {
    #[test]
    fn domains_are_unique_and_prefixed() {
        let mut seen = std::collections::HashSet::new();
        for d in super::ALL {
            assert!(d.starts_with("qdrant-sec/v2/"), "{d}");
            assert!(!d.contains('\0'));
            assert!(seen.insert(*d), "duplicate domain {d}");
        }
    }
}
