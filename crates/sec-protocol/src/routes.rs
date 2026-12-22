//! REST route templates of `/sec/v1`. The service registers exactly these templates and the
//! SDK fills them ([`path`]), so a renamed route breaks both sides at compile time or in the
//! shared route test instead of drifting.

/// API prefix.
pub const API: &str = "/sec/v1";

pub const CAPABILITIES: &str = "/sec/v1/capabilities";
pub const CKKS_PUBLIC: &str = "/sec/v1/ckks/{context_digest}/public";
pub const COLLECTIONS: &str = "/sec/v1/collections";
pub const MANIFEST: &str = "/sec/v1/collections/{collection_id}/manifest";
pub const COLLECTION: &str = "/sec/v1/collections/{collection_id}";
pub const RECORDS_WRITE: &str = "/sec/v1/collections/{collection_id}/records:write";
pub const RECORDS_DELETE: &str = "/sec/v1/collections/{collection_id}/records:delete";
pub const RECORDS_GET: &str = "/sec/v1/collections/{collection_id}/records:get";
pub const SEARCH: &str = "/sec/v1/collections/{collection_id}/search";
pub const SEARCH_BATCH: &str = "/sec/v1/collections/{collection_id}/search:batch";
pub const EXPORTS: &str = "/sec/v1/collections/{collection_id}/exports";
pub const KEYS_ROTATE: &str = "/sec/v1/collections/{collection_id}/keys:rotate";
pub const PRIVATE_SESSIONS: &str = "/sec/v1/collections/{collection_id}/private/sessions";
pub const PRIVATE_READ: &str =
    "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/read";
pub const PRIVATE_STAGE: &str =
    "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/stage";
pub const PRIVATE_COMMIT: &str =
    "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/commit";
pub const PRIVATE_ABORT: &str =
    "/sec/v1/collections/{collection_id}/private/sessions/{session_id}/abort";
pub const PRIVATE_ABANDON: &str = "/sec/v1/collections/{collection_id}/private/abandon";
pub const ADVANCED_QUERY: &str = "/sec/v1/collections/{collection_id}/query/{operation}";
pub const OPERATION: &str = "/sec/v1/operations/{request_id}";
pub const OPERATION_ACK: &str = "/sec/v1/operations/{request_id}/ack";
pub const EXPORT: &str = "/sec/v1/exports/{export_id}";
pub const EXPORT_PAGE: &str = "/sec/v1/exports/{export_id}/page";
pub const EXPORT_FINISH: &str = "/sec/v1/exports/{export_id}/finish";
pub const IMPORTS: &str = "/sec/v1/imports";

/// Every template, for route tests.
pub const ALL: &[&str] = &[
    CAPABILITIES,
    CKKS_PUBLIC,
    COLLECTIONS,
    MANIFEST,
    COLLECTION,
    RECORDS_WRITE,
    RECORDS_DELETE,
    RECORDS_GET,
    SEARCH,
    SEARCH_BATCH,
    EXPORTS,
    KEYS_ROTATE,
    PRIVATE_SESSIONS,
    PRIVATE_READ,
    PRIVATE_STAGE,
    PRIVATE_COMMIT,
    PRIVATE_ABORT,
    PRIVATE_ABANDON,
    ADVANCED_QUERY,
    OPERATION,
    OPERATION_ACK,
    EXPORT,
    EXPORT_PAGE,
    EXPORT_FINISH,
    IMPORTS,
];

/// Fill `{name}` placeholders of `template` with `params` (`(name, value)`). Values are
/// identifiers whose syntax excludes `/`, `?` and `{`; a placeholder without a value is left
/// as is (and the service answers 404).
pub fn path(template: &str, params: &[(&str, &str)]) -> String {
    let mut out = template.to_owned();
    for (name, value) in params {
        out = out.replace(&format!("{{{name}}}"), value);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn templates_are_unique_and_prefixed() {
        let mut seen = std::collections::HashSet::new();
        for t in super::ALL {
            assert!(t.starts_with(super::API), "{t}");
            assert!(seen.insert(*t), "{t}");
        }
        assert_eq!(
            super::path(
                super::PRIVATE_READ,
                &[("collection_id", "c"), ("session_id", "s")]
            ),
            "/sec/v1/collections/c/private/sessions/s/read"
        );
    }
}
