//! The only base64 flavour used on the wire: URL-safe alphabet, no padding.

use data_encoding::BASE64URL_NOPAD;

pub fn encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub fn decode(text: &str) -> Result<Vec<u8>, crate::ProtocolError> {
    BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|_| crate::ProtocolError::InvalidBase64)
}

/// serde helper for `Vec<u8>` fields: `#[serde(with = "sec_protocol::b64::serde_bytes")]`.
pub mod serde_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        super::decode(&text).map_err(serde::de::Error::custom)
    }
}

/// serde helper for `Option<Vec<u8>>`.
pub mod serde_opt_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => s.serialize_some(&super::encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let text = Option::<String>::deserialize(d)?;
        text.map(|t| super::decode(&t).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip_and_reject_padding() {
        assert_eq!(super::encode(b"hi"), "aGk");
        assert_eq!(super::decode("aGk").unwrap(), b"hi");
        assert!(super::decode("aGk=").is_err());
        assert!(super::decode("a+b/").is_err());
    }
}
