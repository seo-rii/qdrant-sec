//! Bearer-token authentication (spec §11).
//!
//! The configuration lists `sha256(token)` per principal. A presented token is hashed and
//! compared against **every** configured hash in constant time (no early exit), so the timing
//! does not reveal which entry, or how much of a hash, matched. Private owner signatures never
//! replace this authentication.

use sec_policy::Principal;
use sec_protocol::{ErrorCode, SecError, sha256};

use crate::config::{ConfigResult, TokenConfig, cfg_err, parse_hex32};

/// Largest accepted bearer token.
pub const MAX_TOKEN_BYTES: usize = 4096;

struct Entry {
    hash: [u8; 32],
    principal: Principal,
}

/// Configured principals keyed by token hash.
pub struct TokenTable {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for TokenTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenTable")
            .field("entries", &self.entries.len())
            .finish()
    }
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    // `black_box` keeps the optimizer from short-circuiting the fold.
    std::hint::black_box(diff) == 0
}

fn unauthenticated() -> SecError {
    SecError::new(ErrorCode::Unauthenticated, "authentication required")
}

impl TokenTable {
    pub fn from_config(tokens: &[TokenConfig]) -> ConfigResult<TokenTable> {
        let mut entries = Vec::with_capacity(tokens.len());
        for t in tokens {
            let hash = parse_hex32(&t.token_sha256)
                .ok_or_else(|| cfg_err("auth token hashes must be 64 hex characters"))?;
            if entries.iter().any(|e: &Entry| e.hash == hash) {
                return Err(cfg_err("duplicate auth token hash"));
            }
            entries.push(Entry {
                hash,
                principal: Principal::new(
                    t.subject.clone(),
                    t.tenant_id.clone(),
                    t.permissions.iter().copied(),
                ),
            });
        }
        Ok(TokenTable { entries })
    }

    /// Authenticate the value of an `Authorization` header (`Bearer <token>`).
    pub fn authenticate(&self, authorization: Option<&str>) -> Result<Principal, SecError> {
        let value = authorization.ok_or_else(unauthenticated)?;
        let token = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
            .ok_or_else(unauthenticated)?
            .trim();
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(unauthenticated());
        }
        let presented = sha256(token.as_bytes()).0;
        let mut found: Option<&Principal> = None;
        for e in &self.entries {
            let hit = ct_eq(&presented, &e.hash);
            if hit && found.is_none() {
                found = Some(&e.principal);
            }
        }
        found.cloned().ok_or_else(unauthenticated)
    }
}

/// Hex SHA-256 of a token, as written into the configuration.
pub fn token_hash_hex(token: &str) -> String {
    hex::encode(sha256(token.as_bytes()).0)
}

#[cfg(test)]
mod tests {
    use sec_protocol::ids::TenantId;
    use sec_protocol::profile::Permission;

    use super::*;

    #[test]
    fn authenticates_only_configured_tokens() {
        let table = TokenTable::from_config(&[TokenConfig {
            token_sha256: token_hash_hex("s3cret-token"),
            tenant_id: TenantId::new("t1").unwrap(),
            subject: "app".into(),
            permissions: vec![Permission::Search],
        }])
        .unwrap();
        let p = table.authenticate(Some("Bearer s3cret-token")).unwrap();
        assert_eq!(p.subject, "app");
        assert!(p.has(Permission::Search));
        for bad in [
            None,
            Some("Bearer other"),
            Some("Basic s3cret-token"),
            Some("Bearer "),
            Some("s3cret-token"),
        ] {
            assert_eq!(
                table.authenticate(bad).unwrap_err().code,
                ErrorCode::Unauthenticated
            );
        }
    }
}
