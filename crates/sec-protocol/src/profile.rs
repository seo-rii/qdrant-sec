//! Closed enumerations: security profiles, operations, permissions, metrics (spec §9, §11, §12.2).
//!
//! Each enum has a stable `u8` tag used in canonical encodings. Tags are never reused.

use serde::{Deserialize, Serialize};

use crate::ProtocolError;

macro_rules! tagged_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident = $tag:literal => $wire:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn tag(self) -> u8 {
                match self { $($name::$variant => $tag),+ }
            }

            pub fn from_tag(tag: u8) -> Result<Self, ProtocolError> {
                match tag {
                    $($tag => Ok($name::$variant),)+
                    _ => Err(ProtocolError::Decode(concat!("unknown ", stringify!($name), " tag"))),
                }
            }

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $wire),+ }
            }

            pub fn parse(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == text)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

tagged_enum!(
    /// Search security profile, fixed at collection creation (spec §9).
    Profile {
        ManagedPayload = 1 => "managed_payload",
        TrustedCkks = 2 => "trusted_ckks",
        ClientCkksStorage = 3 => "client_ckks_storage",
        PrivateAnnIdsVisible = 4 => "private_ann_ids_visible",
        PrivateAnnIdsHidden = 5 => "private_ann_ids_hidden",
    }
);

impl Profile {
    pub fn is_private(self) -> bool {
        matches!(
            self,
            Profile::PrivateAnnIdsVisible | Profile::PrivateAnnIdsHidden
        )
    }

    /// Profiles in which the service never holds a key that decrypts protected data.
    pub fn is_client_keyed(self) -> bool {
        matches!(
            self,
            Profile::ClientCkksStorage
                | Profile::PrivateAnnIdsVisible
                | Profile::PrivateAnnIdsHidden
        )
    }
}

tagged_enum!(
    /// Every operation the service knows about. Anything not listed is rejected before parsing.
    Operation {
        CreateCollection = 1 => "create_collection",
        GetManifest = 2 => "get_manifest",
        DeleteCollection = 3 => "delete_collection",
        WriteRecords = 4 => "write_records",
        DeleteRecords = 5 => "delete_records",
        GetRecords = 6 => "get_records",
        Search = 7 => "search",
        SearchByStoredPoint = 8 => "search_by_stored_point",
        Recommend = 9 => "recommend",
        Discover = 10 => "discover",
        Group = 11 => "group",
        Mmr = 12 => "mmr",
        Fusion = 13 => "fusion",
        Matrix = 14 => "matrix",
        Facet = 15 => "facet",
        OrderBy = 16 => "order_by",
        PrivateBulkLoad = 17 => "private_bulk_load",
        PrivateOpenSession = 18 => "private_open_session",
        PrivateRead = 19 => "private_read",
        PrivateCommit = 20 => "private_commit",
        PrivateAbort = 21 => "private_abort",
        PrivateRecover = 22 => "private_recover",
        GetOperation = 23 => "get_operation",
        AckOperation = 24 => "ack_operation",
        CreateExport = 25 => "create_export",
        Import = 26 => "import",
        ManagedDecrypt = 27 => "managed_decrypt",
        RotateKey = 28 => "rotate_key",
        SearchBatch = 29 => "search_batch",
    }
);

tagged_enum!(
    /// Authorization permissions (spec §11).
    Permission {
        Create = 1 => "create",
        WriteData = 2 => "write_data",
        Search = 3 => "search",
        ReadCiphertext = 4 => "read_ciphertext",
        ManagedDecrypt = 5 => "managed_decrypt",
        RotateKey = 6 => "rotate_key",
        Export = 7 => "export",
        Restore = 8 => "restore",
        Delete = 9 => "delete",
    }
);

tagged_enum!(
    /// Initial mandatory metrics (spec §12.2). Euclid/Manhattan are deliberately absent.
    Distance {
        Dot = 1 => "dot",
        Cosine = 2 => "cosine",
    }
);

impl Distance {
    /// Larger score is better for both supported metrics.
    pub fn larger_is_better(self) -> bool {
        true
    }
}

tagged_enum!(
    ResultPrivacy {
        IdsVisible = 1 => "ids_visible",
        IdsHidden = 2 => "ids_hidden",
    }
);

tagged_enum!(
    PayloadProtection {
        None = 0 => "none",
        ManagedAead = 1 => "managed_aead",
        ClientAead = 2 => "client_aead",
    }
);

tagged_enum!(
    /// Consistency label attached to search results (spec §16).
    Consistency {
        Authoritative = 1 => "authoritative",
        Eventual = 2 => "eventual",
    }
);

tagged_enum!(
    /// Kind of a public (allowlisted, unencrypted) payload field.
    PublicFieldKind {
        Keyword = 1 => "keyword",
        Integer = 2 => "integer",
        Float = 3 => "float",
        Bool = 4 => "bool",
    }
);

tagged_enum!(
    SignatureAlgorithm {
        Ed25519 = 1 => "ed25519",
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_roundtrip_and_unique() {
        fn check<T: Copy + Eq + std::fmt::Debug>(
            all: &[T],
            tag: fn(T) -> u8,
            from: fn(u8) -> Result<T, ProtocolError>,
        ) {
            let mut seen = std::collections::HashSet::new();
            for v in all {
                assert!(seen.insert(tag(*v)));
                assert_eq!(from(tag(*v)).unwrap(), *v);
            }
            assert!(from(250).is_err());
        }
        check(Profile::ALL, Profile::tag, Profile::from_tag);
        check(Operation::ALL, Operation::tag, Operation::from_tag);
        check(Permission::ALL, Permission::tag, Permission::from_tag);
        check(Distance::ALL, Distance::tag, Distance::from_tag);
        check(
            ResultPrivacy::ALL,
            ResultPrivacy::tag,
            ResultPrivacy::from_tag,
        );
        check(
            PayloadProtection::ALL,
            PayloadProtection::tag,
            PayloadProtection::from_tag,
        );
    }

    #[test]
    fn serde_names_match_as_str() {
        for p in Profile::ALL {
            assert_eq!(
                serde_json::to_string(p).unwrap(),
                format!("\"{}\"", p.as_str())
            );
        }
        for o in Operation::ALL {
            assert_eq!(
                serde_json::to_string(o).unwrap(),
                format!("\"{}\"", o.as_str())
            );
        }
        assert!(serde_json::from_str::<Distance>("\"euclid\"").is_err());
    }
}
