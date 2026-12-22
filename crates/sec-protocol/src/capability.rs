//! The single capability table (spec §9, §20).
//!
//! `docs/SPEC.md` embeds the Markdown rendering of this table between the
//! `<!-- capability-table:begin -->` / `<!-- capability-table:end -->` markers. A test in this
//! crate fails when the document drifts from the code.

use serde::Serialize;

use crate::profile::{Consistency, Operation, Permission, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Support {
    Supported {
        /// Consistency of results, if the operation returns search results.
        consistency: Option<Consistency>,
        note: &'static str,
    },
    Unsupported {
        reason: &'static str,
    },
}

impl Support {
    pub fn is_supported(&self) -> bool {
        matches!(self, Support::Supported { .. })
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CapabilityRow {
    pub profile: Profile,
    pub operation: Operation,
    pub support: Support,
    /// Permission the caller must hold. `None` means the operation is gated by request
    /// signatures/ownership only in addition to authentication (never unauthenticated).
    pub permission: Option<Permission>,
    /// Every permission the operation requires (`permission` is the first one).
    pub permissions: &'static [Permission],
}

const fn yes(note: &'static str) -> Support {
    Support::Supported {
        consistency: None,
        note,
    }
}

const fn yes_c(c: Consistency, note: &'static str) -> Support {
    Support::Supported {
        consistency: Some(c),
        note,
    }
}

const fn no(reason: &'static str) -> Support {
    Support::Unsupported { reason }
}

const LATER: &str = "not in the initial release (spec §9)";
const ADVANCED: &str = "rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)";
const PRIVATE_ONLY_SESSION: &str = "private profiles search only through client ORAM sessions";
const NOT_PRIVATE: &str = "only for private_ann profiles";
const OPAQUE: &str = "opaque_storage_only: the server cannot score client CKKS ciphertexts";

/// Decide support for one (profile, operation) pair. Exhaustive `match` keeps the table closed:
/// adding an operation or profile does not compile until every cell is decided.
pub const fn support(profile: Profile, op: Operation) -> Support {
    use Operation as O;
    use Profile as P;
    match op {
        O::CreateCollection | O::GetManifest | O::DeleteCollection => yes(""),
        O::GetOperation | O::AckOperation => yes(""),
        O::CreateExport => match profile {
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => {
                yes("blocks new sessions and pins a revision; owner keeps the matching checkpoint")
            }
            _ => yes("pins a revision; ciphertext only; whole or in pages"),
        },
        O::Import => match profile {
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => {
                yes("creates an empty collection; the owner bulk-loads it")
            }
            _ => yes("creates a new collection/incarnation; records also need write_data"),
        },
        O::DeleteRecords => match profile {
            P::ManagedPayload | P::TrustedCkks | P::ClientCkksStorage => {
                yes("tombstones by logical id")
            }
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => {
                no("private collections are bulk-built; append is a later release (spec §9)")
            }
        },
        O::WriteRecords => match profile {
            P::ManagedPayload => {
                yes("protected fields sealed by the gateway before first durable write")
            }
            P::TrustedCkks => yes("trusted plaintext ingest or client CKKS ciphertext"),
            P::ClientCkksStorage => yes("signed opaque CKKS envelopes"),
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => {
                no("private collections are bulk-built; append is a later release (spec §9)")
            }
        },
        O::GetRecords => match profile {
            P::ManagedPayload => yes("ciphertext unless the caller also holds managed_decrypt"),
            P::TrustedCkks | P::ClientCkksStorage => yes("ciphertext only"),
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => no(PRIVATE_ONLY_SESSION),
        },
        O::Search => match profile {
            P::ManagedPayload => yes_c(
                Consistency::Eventual,
                "Qdrant projection of the public vector; result carries applied revision",
            ),
            P::TrustedCkks => yes_c(
                Consistency::Authoritative,
                "full scan of a pinned revision; scores visible to the trusted worker",
            ),
            P::ClientCkksStorage => no(OPAQUE),
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => no(PRIVATE_ONLY_SESSION),
        },
        O::SearchBatch => match profile {
            P::ManagedPayload => no(
                "send one search per query: eventual searches of the projection share no snapshot",
            ),
            P::TrustedCkks => yes_c(
                Consistency::Authoritative,
                "one scan of one pinned revision for up to 32 queries; each query is authorized, single-use and answered like a single search",
            ),
            P::ClientCkksStorage => no(OPAQUE),
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => no(PRIVATE_ONLY_SESSION),
        },
        O::SearchByStoredPoint => no(LATER),
        O::Recommend
        | O::Discover
        | O::Group
        | O::Mmr
        | O::Fusion
        | O::Matrix
        | O::Facet
        | O::OrderBy => no(ADVANCED),
        O::PrivateBulkLoad
        | O::PrivateOpenSession
        | O::PrivateRead
        | O::PrivateCommit
        | O::PrivateAbort
        | O::PrivateRecover => match profile {
            P::PrivateAnnIdsVisible | P::PrivateAnnIdsHidden => {
                yes("single active session, single checkpoint owner")
            }
            _ => no(NOT_PRIVATE),
        },
        O::ManagedDecrypt => match profile {
            P::ManagedPayload => yes("trusted gateway decrypts; requires managed_decrypt"),
            _ => no("no managed decryption authority in this profile"),
        },
        O::RotateKey => match profile {
            P::ManagedPayload => yes(
                "new authority-signed manifest at the newest configured key epoch, then re-encrypts protected fields (data-key change)",
            ),
            _ => no(LATER),
        },
    }
}

/// Every permission an operation requires, independent of profile (the first one is
/// [`permission`]). `import` needs `create` and `restore`; an import that carries records is
/// additionally a record write (`write_data`, checked by the policy layer).
pub const fn permissions(op: Operation) -> &'static [Permission] {
    use Operation as O;
    match op {
        O::Import => &[Permission::Create, Permission::Restore],
        O::CreateCollection => &[Permission::Create],
        O::GetManifest
        | O::GetOperation
        | O::AckOperation
        | O::Search
        | O::SearchBatch
        | O::SearchByStoredPoint
        | O::Recommend
        | O::Discover
        | O::Group
        | O::Mmr
        | O::Fusion
        | O::Matrix
        | O::Facet
        | O::OrderBy
        | O::PrivateOpenSession
        | O::PrivateRead
        | O::PrivateCommit
        | O::PrivateAbort
        | O::PrivateRecover => &[Permission::Search],
        O::DeleteCollection => &[Permission::Delete],
        O::WriteRecords | O::DeleteRecords | O::PrivateBulkLoad => &[Permission::WriteData],
        O::GetRecords => &[Permission::ReadCiphertext],
        O::CreateExport => &[Permission::Export],
        O::ManagedDecrypt => &[Permission::ManagedDecrypt],
        O::RotateKey => &[Permission::RotateKey],
    }
}

/// Primary permission required for an operation, independent of profile.
pub const fn permission(op: Operation) -> Option<Permission> {
    use Operation as O;
    match op {
        O::CreateCollection | O::Import => Some(Permission::Create),
        O::GetManifest | O::GetOperation => Some(Permission::Search),
        O::DeleteCollection => Some(Permission::Delete),
        O::WriteRecords | O::DeleteRecords | O::PrivateBulkLoad => Some(Permission::WriteData),
        O::GetRecords => Some(Permission::ReadCiphertext),
        O::Search
        | O::SearchBatch
        | O::SearchByStoredPoint
        | O::Recommend
        | O::Discover
        | O::Group
        | O::Mmr
        | O::Fusion
        | O::Matrix
        | O::Facet
        | O::OrderBy => Some(Permission::Search),
        // Private ORAM search is also a writer (spec §13.2): it needs search permission and
        // the owner's signature on every commit.
        O::PrivateOpenSession
        | O::PrivateRead
        | O::PrivateCommit
        | O::PrivateAbort
        | O::PrivateRecover => Some(Permission::Search),
        O::AckOperation => Some(Permission::Search),
        O::CreateExport => Some(Permission::Export),
        O::ManagedDecrypt => Some(Permission::ManagedDecrypt),
        O::RotateKey => Some(Permission::RotateKey),
    }
}

pub fn row(profile: Profile, operation: Operation) -> CapabilityRow {
    CapabilityRow {
        profile,
        operation,
        support: support(profile, operation),
        permission: permission(operation),
        permissions: permissions(operation),
    }
}

pub fn all_rows() -> Vec<CapabilityRow> {
    let mut out = Vec::new();
    for p in Profile::ALL {
        for o in Operation::ALL {
            out.push(row(*p, *o));
        }
    }
    out
}

/// Markdown rendering embedded in `docs/SPEC.md`.
pub fn markdown_table() -> String {
    let mut s = String::new();
    s.push_str("| operation | permission |");
    for p in Profile::ALL {
        s.push_str(&format!(" `{}` |", p.as_str()));
    }
    s.push('\n');
    s.push_str("| --- | --- |");
    for _ in Profile::ALL {
        s.push_str(" --- |");
    }
    s.push('\n');
    for o in Operation::ALL {
        let perms = permissions(*o);
        let perm = if perms.is_empty() {
            "-".to_string()
        } else {
            perms
                .iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join(" + ")
        };
        s.push_str(&format!("| `{}` | {} |", o.as_str(), perm));
        for p in Profile::ALL {
            let cell = match support(*p, *o) {
                Support::Supported {
                    consistency: Some(c),
                    ..
                } => format!(" yes ({}) |", c.as_str()),
                Support::Supported { .. } => " yes |".to_string(),
                Support::Unsupported { .. } => " no |".to_string(),
            };
            s.push_str(&cell);
        }
        s.push('\n');
    }
    s.push_str("\nRejection reasons and notes:\n\n");
    for o in Operation::ALL {
        for p in Profile::ALL {
            match support(*p, *o) {
                Support::Unsupported { reason } => s.push_str(&format!(
                    "- `{}` / `{}`: {}\n",
                    p.as_str(),
                    o.as_str(),
                    reason
                )),
                Support::Supported { note, .. } if !note.is_empty() => s.push_str(&format!(
                    "- `{}` / `{}`: {}\n",
                    p.as_str(),
                    o.as_str(),
                    note
                )),
                _ => {}
            }
        }
    }
    s
}

pub const DOC_BEGIN: &str = "<!-- capability-table:begin -->";
pub const DOC_END: &str = "<!-- capability-table:end -->";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_start_with_the_primary_permission() {
        for o in Operation::ALL {
            assert_eq!(permissions(*o).first().copied(), permission(*o), "{o:?}");
        }
        assert_eq!(
            permissions(Operation::Import),
            &[Permission::Create, Permission::Restore]
        );
    }

    #[test]
    fn import_and_delete_notes_are_their_own() {
        for p in Profile::ALL {
            let import = support(*p, Operation::Import);
            let export = support(*p, Operation::CreateExport);
            if let (Support::Supported { note: a, .. }, Support::Supported { note: b, .. }) =
                (import, export)
            {
                assert_ne!(a, b, "{p:?}");
                assert!(!a.contains("pins a revision"), "{p:?}");
            }
            if let Support::Supported { note, .. } = support(*p, Operation::DeleteRecords) {
                assert!(!note.contains("sealed"), "{p:?}");
            }
        }
    }

    #[test]
    fn private_profiles_never_expose_server_search() {
        for p in [Profile::PrivateAnnIdsVisible, Profile::PrivateAnnIdsHidden] {
            for o in [
                Operation::Search,
                Operation::GetRecords,
                Operation::WriteRecords,
                Operation::ManagedDecrypt,
            ] {
                assert!(!support(p, o).is_supported(), "{p:?} {o:?}");
            }
        }
    }

    #[test]
    fn client_ckks_storage_is_opaque() {
        assert!(!support(Profile::ClientCkksStorage, Operation::Search).is_supported());
    }

    #[test]
    fn advanced_ckks_features_are_rejected() {
        for o in [
            Operation::Recommend,
            Operation::Discover,
            Operation::Group,
            Operation::Mmr,
            Operation::Fusion,
            Operation::Matrix,
            Operation::SearchByStoredPoint,
        ] {
            for p in Profile::ALL {
                assert!(!support(*p, o).is_supported());
            }
        }
    }

    #[test]
    fn only_managed_payload_decrypts() {
        for p in Profile::ALL {
            assert_eq!(
                support(*p, Operation::ManagedDecrypt).is_supported(),
                *p == Profile::ManagedPayload
            );
        }
    }

    #[test]
    fn every_operation_has_a_permission() {
        for o in Operation::ALL {
            assert!(permission(*o).is_some(), "{o:?}");
        }
    }

    /// `docs/SPEC.md` must embed exactly the generated table.
    #[test]
    fn spec_document_matches_code() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/SPEC.md");
        let Ok(doc) = std::fs::read_to_string(path) else {
            panic!(
                "docs/SPEC.md missing; regenerate with `cargo run -p sec-protocol --example capability_table`"
            );
        };
        let begin = doc.find(DOC_BEGIN).expect("begin marker") + DOC_BEGIN.len();
        let end = doc.find(DOC_END).expect("end marker");
        let embedded = doc[begin..end].trim();
        assert_eq!(
            embedded,
            markdown_table().trim(),
            "docs/SPEC.md capability table is stale; run `cargo run -p sec-protocol --example capability_table -- --write`"
        );
    }
}
