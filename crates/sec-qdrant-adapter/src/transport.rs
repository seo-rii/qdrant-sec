//! Transport policy of the Qdrant link (and of other service-side HTTP clients).
//!
//! - `https` is verified against the public web PKI roots plus the PEM CA certificates of the
//!   deployment (`ca_pem`, for an internal PKI).
//! - `http` is accepted only to a loopback host (`localhost`, `127.0.0.0/8`, `::1`) unless the
//!   caller explicitly allows plaintext: the link carries the Qdrant API key, public vectors
//!   and fields, and search hits that an on-path attacker could read or alter.

use sec_protocol::SecError;

use crate::errors;

/// `true` for `localhost` and loopback IP literals.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Refuse `http://` to a non-loopback host unless `allow_insecure_http`; refuse schemes other
/// than `http`/`https`.
pub fn check_transport(url: &str, allow_insecure_http: bool) -> Result<(), SecError> {
    let parsed = reqwest::Url::parse(url).map_err(|_| errors::invalid("invalid url"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| errors::invalid("url has no host"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if allow_insecure_http || is_loopback_host(host) => Ok(()),
        "http" => Err(errors::invalid(
            "plaintext http to a non-loopback host is refused (use https, or allow_insecure_http)",
        )),
        _ => Err(errors::invalid("url scheme must be http or https")),
    }
}

/// A rustls `reqwest` client builder that also trusts the PEM certificates of `ca_pem`.
pub fn client_builder(ca_pem: Option<&[u8]>) -> Result<reqwest::ClientBuilder, SecError> {
    let mut b = reqwest::Client::builder().use_rustls_tls();
    if let Some(pem) = ca_pem {
        let certs = reqwest::Certificate::from_pem_bundle(pem)
            .map_err(|_| errors::invalid("invalid PEM CA bundle"))?;
        if certs.is_empty() {
            return Err(errors::invalid("the CA bundle holds no certificate"));
        }
        for c in certs {
            b = b.add_root_certificate(c);
        }
    }
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_only_to_loopback_unless_allowed() {
        for ok in [
            "http://127.0.0.1:6333",
            "http://localhost:6333",
            "http://[::1]:6333",
            "https://qdrant.internal:6333",
        ] {
            check_transport(ok, false).unwrap();
        }
        for bad in ["http://qdrant.internal:6333", "http://10.0.0.5:6333"] {
            assert!(check_transport(bad, false).is_err(), "{bad}");
            check_transport(bad, true).unwrap();
        }
        assert!(check_transport("ftp://127.0.0.1", true).is_err());
        assert!(client_builder(Some(b"")).is_err());
        assert!(client_builder(None).is_ok());
    }
}
