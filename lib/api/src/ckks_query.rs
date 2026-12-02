use data_encoding::BASE64URL_NOPAD;
use validator::ValidationError;

const CIPHERTEXT_MAX_BYTES: usize = 16 * 1024 * 1024;
pub(super) const CKKS_ENCRYPTED_QUERY_CIPHERTEXT_MAX_ENCODED_BYTES: usize =
    (CIPHERTEXT_MAX_BYTES * 4).div_ceil(3);

pub(super) fn validate_ciphertext(ciphertext: &str) -> Result<(), ValidationError> {
    if ciphertext.is_empty() {
        return Err(ValidationError::new(
            "empty_ckks_encrypted_query_ciphertext",
        ));
    }
    if ciphertext.len() > CKKS_ENCRYPTED_QUERY_CIPHERTEXT_MAX_ENCODED_BYTES {
        return Err(ValidationError::new(
            "oversized_ckks_encrypted_query_ciphertext",
        ));
    }

    // Validate complete base64 quanta with a fixed scratch buffer. Only the last
    // chunk may contain a partial quantum and must have canonical trailing bits.
    const QUANTA_PER_CHUNK: usize = 1024;
    let mut decoded = [0; 3 * QUANTA_PER_CHUNK];
    let malformed = || ValidationError::new("invalid_ckks_encrypted_query_ciphertext_base64url");
    for chunk in ciphertext.as_bytes().chunks(4 * QUANTA_PER_CHUNK) {
        let len = BASE64URL_NOPAD
            .decode_len(chunk.len())
            .map_err(|_| malformed())?;
        BASE64URL_NOPAD
            .decode_mut(chunk, &mut decoded[..len])
            .map_err(|_| malformed())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ckks_ciphertext_matches_unpadded_base64url_across_chunks() {
        for len in [1, 2, 3, 3071, 3072, 3073, 3074, 3075, 6200] {
            let encoded = BASE64URL_NOPAD.encode(&vec![0xfb; len]);
            assert!(validate_ciphertext(&encoded).is_ok());
            for tail in ["!", "A", "AB", "AA=", "_", "AA"] {
                let input = format!("{encoded}{tail}");
                assert_eq!(
                    validate_ciphertext(&input).is_ok(),
                    BASE64URL_NOPAD.decode(input.as_bytes()).is_ok()
                );
            }
        }
    }

    #[test]
    fn ckks_ciphertext_limit_matches_unpadded_encoding() {
        assert_eq!(
            CKKS_ENCRYPTED_QUERY_CIPHERTEXT_MAX_ENCODED_BYTES,
            BASE64URL_NOPAD.encode_len(CIPHERTEXT_MAX_BYTES)
        );
        let mut encoded = "A".repeat(CKKS_ENCRYPTED_QUERY_CIPHERTEXT_MAX_ENCODED_BYTES);
        assert!(validate_ciphertext(&encoded).is_ok());
        encoded.push('A');
        assert_eq!(
            validate_ciphertext(&encoded).unwrap_err().code,
            "oversized_ckks_encrypted_query_ciphertext"
        );
    }
}
