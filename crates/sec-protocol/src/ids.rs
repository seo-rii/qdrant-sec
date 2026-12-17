//! Validated identifiers (spec §10, design doc §2.2).
//!
//! Every identifier validates on construction, on `FromStr` and on deserialization.
//! Display names, Qdrant aliases and Qdrant point ids are never cryptographic identities.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ProtocolError;

macro_rules! string_id {
    ($(#[$m:meta])* $name:ident, $what:literal, $check:expr) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, ProtocolError> {
                let value = value.into();
                let check: fn(&str) -> bool = $check;
                if check(&value) {
                    Ok($name(value))
                } else {
                    Err(ProtocolError::InvalidIdentifier($what))
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = ProtocolError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                $name::new(value)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl FromStr for $name {
            type Err = ProtocolError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $name::new(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }
    };
}

fn ascii_charset(s: &str, min: usize, max: usize, extra: &[u8]) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

string_id!(
    /// `^[a-z0-9][a-z0-9_-]{0,62}$`
    TenantId,
    "tenant_id",
    |s| {
        let b = s.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
    }
);

string_id!(
    /// Retry idempotency key: `^[A-Za-z0-9._:-]{1,128}$`.
    RequestId,
    "request_id",
    |s| ascii_charset(s, 1, 128, b"._:-")
);

string_id!(
    /// Key identifier: `^[A-Za-z0-9._:/@-]{1,128}$`.
    KeyId,
    "key_id",
    |s| ascii_charset(s, 1, 128, b"._:/@-")
);

string_id!(
    /// Index name inside a private collection, e.g. `hnsw`, `result`.
    IndexName,
    "index_name",
    |s| {
        let b = s.as_bytes();
        !b.is_empty()
            && b.len() <= 32
            && b[0].is_ascii_lowercase()
            && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
    }
);

string_id!(
    /// Application-level logical record id: 1..=256 bytes of UTF-8 without control characters.
    LogicalId,
    "logical_id",
    |s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
);

string_id!(
    /// Human-facing collection name. Never used as a cryptographic identity.
    DisplayName,
    "display_name",
    |s| ascii_charset(s, 1, 128, b"._-")
);

string_id!(
    /// Dotted path of a payload field, e.g. `document.title`. Segments are `[A-Za-z0-9_]+`.
    FieldPath,
    "field_path",
    |s| {
        !s.is_empty()
            && s.len() <= 128
            && s.split('.').all(|seg| {
                !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
    }
);

impl FieldPath {
    /// True when `self` equals `other` or one is a dotted ancestor of the other.
    pub fn overlaps(&self, other: &FieldPath) -> bool {
        let a = self.as_str();
        let b = other.as_str();
        a == b
            || (a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'.')
            || (b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'.')
    }
}

macro_rules! uuid_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new_random() -> Self {
                $name(Uuid::new_v4())
            }

            pub fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = ProtocolError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s)
                    .map($name)
                    .map_err(|_| ProtocolError::InvalidIdentifier(stringify!($name)))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }
    };
}

uuid_id!(
    /// Stable collection identity, separate from its display name.
    CollectionId
);
uuid_id!(
    /// A new state lineage created by replication, rebuild, restore or migration.
    IncarnationId
);
uuid_id!(
    /// Private ORAM session.
    SessionId
);
uuid_id!(
    /// Export job.
    ExportId
);

/// Per-request replay nonce (distinct from the idempotency key, spec §11).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestNonce(pub [u8; 16]);

impl RequestNonce {
    pub fn from_slice(b: &[u8]) -> Result<Self, ProtocolError> {
        Ok(RequestNonce(b.try_into().map_err(|_| {
            ProtocolError::InvalidLength("request_nonce")
        })?))
    }
}

impl fmt::Debug for RequestNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestNonce({})", crate::b64::encode(&self.0))
    }
}

impl Serialize for RequestNonce {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::b64::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for RequestNonce {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let t = String::deserialize(d)?;
        let b = crate::b64::decode(&t).map_err(serde::de::Error::custom)?;
        RequestNonce::from_slice(&b).map_err(serde::de::Error::custom)
    }
}

macro_rules! u64_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub u64);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }
    };
}

u64_id!(
    /// Key rotation generation.
    KeyEpoch
);
u64_id!(
    /// Monotonic lease fencing token, issued by the state store.
    FenceToken
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_rules() {
        assert!(TenantId::new("tenant-a").is_ok());
        assert!(TenantId::new("0abc_d").is_ok());
        assert!(TenantId::new("").is_err());
        assert!(TenantId::new("Tenant").is_err());
        assert!(TenantId::new("-a").is_err());
        assert!(TenantId::new("a".repeat(64)).is_err());
        assert!(serde_json::from_str::<TenantId>("\"BAD\"").is_err());
        assert_eq!(
            serde_json::from_str::<TenantId>("\"ok\"").unwrap().as_str(),
            "ok"
        );
    }

    #[test]
    fn logical_and_paths() {
        assert!(LogicalId::new("point-1").is_ok());
        assert!(LogicalId::new("a\nb").is_err());
        assert!(LogicalId::new("").is_err());
        let p = |s| FieldPath::new(s).unwrap();
        assert!(FieldPath::new("a..b").is_err());
        assert!(FieldPath::new("a-b").is_err());
        assert!(p("doc.body").overlaps(&p("doc")));
        assert!(p("doc").overlaps(&p("doc.body")));
        assert!(p("doc").overlaps(&p("doc")));
        assert!(!p("doc").overlaps(&p("document")));
        assert!(!p("doc.a").overlaps(&p("doc.b")));
    }

    #[test]
    fn index_names() {
        assert!(IndexName::new("hnsw").is_ok());
        assert!(IndexName::new("result_2").is_ok());
        assert!(IndexName::new("2x").is_err());
        assert!(IndexName::new("Hnsw").is_err());
    }
}
