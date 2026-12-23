//! `SecClient`: HTTP transport, prepared requests, retries and error decoding.
//!
//! Every request is first turned into a [`PreparedRequest`]: method, path and the **exact
//! body bytes**, serialized once. Retries resend that value unchanged, so a retried write
//! carries the same request id, nonce, expiry and ciphertext (spec §11, §15); nothing is
//! re-serialized or re-encrypted. A prepared request is itself serializable, so a caller can
//! persist it and resend it after a restart.
//!
//! Failure classification (spec §13.3 (7), §15):
//!
//! - the connection could not be established: `UNAVAILABLE` (nothing was delivered);
//! - a timeout, a dropped connection or an unreadable success response after the request was
//!   sent: `OUTCOME_PENDING` — the server may have applied it. Never treat this as an abort;
//!   resend the same prepared request or query `GET /operations/{request_id}`;
//! - an error response: the server's stable [`ErrorCode`].

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use sec_protocol::error::ErrorBody;
use sec_protocol::ids::{CollectionId, RequestId};
use sec_protocol::wire::CollectionView;
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, err, invalid};
use crate::verify::{AuthorityTrust, Verifier};

/// HTTP method of a prepared request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Post,
    Delete,
}

/// A request serialized exactly once. Resending it resends identical bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedRequest {
    method: Method,
    /// Path and query below the base URL, e.g. `/sec/v1/collections/<id>/records:write`.
    path: String,
    /// Idempotency key carried by the body (if the route has one), for diagnostics.
    request_id: Option<RequestId>,
    #[serde(with = "sec_protocol::b64::serde_bytes")]
    body: Vec<u8>,
    #[serde(skip)]
    cached: Option<Bytes>,
}

impl fmt::Debug for PreparedRequest {
    // Bodies carry ciphertext and (managed profiles) plaintext: never print them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedRequest")
            .field("method", &self.method)
            .field("request_id", &self.request_id)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl PreparedRequest {
    pub(crate) fn new(
        method: Method,
        path: String,
        request_id: Option<RequestId>,
        body: Vec<u8>,
    ) -> Self {
        let cached = Some(Bytes::from(body.clone()));
        PreparedRequest {
            method,
            path,
            request_id,
            body,
            cached,
        }
    }

    pub(crate) fn json<T: Serialize>(
        method: Method,
        path: String,
        request_id: Option<RequestId>,
        body: &T,
    ) -> Result<Self> {
        let bytes = serde_json::to_vec(body).map_err(|_| invalid("request is not serializable"))?;
        Ok(Self::new(method, path, request_id, bytes))
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn request_id(&self) -> Option<&RequestId> {
        self.request_id.as_ref()
    }

    /// The exact body bytes every attempt sends.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// SHA-256 of the body bytes (to compare attempts without exposing the body).
    pub fn body_sha256(&self) -> Digest32 {
        sha256(&self.body)
    }

    fn bytes(&self) -> Bytes {
        match &self.cached {
            Some(b) => b.clone(),
            None => Bytes::from(self.body.clone()),
        }
    }
}

/// Retry behaviour for transient failures (`UNAVAILABLE`, `OUTCOME_PENDING`). Every attempt
/// sends the identical prepared request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts including the first (`>= 1`).
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            max_attempts: 4,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
        }
    }
}

impl RetryPolicy {
    /// A single attempt, no retries.
    pub fn none() -> Self {
        RetryPolicy {
            max_attempts: 1,
            ..Self::default()
        }
    }

    fn backoff(&self, attempt: u32) -> Duration {
        let factor = 1u32 << attempt.min(16);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

/// Whether a failure may be retried with the same prepared request.
pub fn retryable(e: &SecError) -> bool {
    matches!(e.code, ErrorCode::Unavailable | ErrorCode::OutcomePending)
}

/// Builder of a [`SecClient`].
pub struct SecClientBuilder {
    base_url: String,
    token: Option<Zeroizing<String>>,
    authority: Option<sec_protocol::manifest::SigningKeyRef>,
    trust_on_first_use: bool,
    retry: RetryPolicy,
    timeout: Duration,
    connect_timeout: Duration,
    no_proxy: bool,
    reuse_connections: bool,
    request_ttl: Duration,
    max_response_bytes: usize,
    ca_pem: Vec<Vec<u8>>,
    allow_insecure_http: bool,
    freshness: Option<Arc<crate::freshness::RecordFreshness>>,
    heads: Option<Arc<crate::head_freshness::HeadFreshness>>,
    owner_pins: Vec<sec_protocol::manifest::SigningKeyRef>,
}

/// `true` for `localhost` and loopback IP literals.
fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl fmt::Debug for SecClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecClientBuilder")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("authority", &self.authority)
            .field("trust_on_first_use", &self.trust_on_first_use)
            .finish_non_exhaustive()
    }
}

impl SecClientBuilder {
    pub fn new(base_url: impl Into<String>) -> Self {
        SecClientBuilder {
            base_url: base_url.into(),
            token: None,
            authority: None,
            trust_on_first_use: false,
            retry: RetryPolicy::default(),
            timeout: Duration::from_secs(120),
            connect_timeout: Duration::from_secs(10),
            no_proxy: false,
            reuse_connections: true,
            request_ttl: Duration::from_secs(60),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            ca_pem: Vec::new(),
            allow_insecure_http: false,
            freshness: None,
            heads: None,
            owner_pins: Vec::new(),
        }
    }

    /// Builder from the environment (examples, bindings):
    ///
    /// - `SEC_URL` (default `http://127.0.0.1:8080`), `SEC_TOKEN` (bearer token);
    /// - `SEC_AUTHORITY_KEY`: the authority key as JSON (`SigningKeyRef`, the line printed by
    ///   `qdrant-sec admin gen-authority-key`), or `SEC_TRUST_ON_FIRST_USE=1`;
    /// - `SEC_NO_PROXY=1`: ignore `HTTP(S)_PROXY`;
    /// - `SEC_CA_FILE`: PEM CA certificates to trust in addition to the web PKI roots;
    /// - `SEC_ALLOW_INSECURE_HTTP=1`: allow `http://` to a non-loopback host;
    /// - `SEC_OWNER_KEY`: an owner signing key as JSON (`SigningKeyRef`) to pin for
    ///   client_ckks_storage reads ([`Self::owner_key`]).
    pub fn from_env() -> Result<Self> {
        let url = std::env::var("SEC_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_owned());
        let mut b = SecClientBuilder::new(url);
        if let Ok(t) = std::env::var("SEC_TOKEN") {
            b = b.bearer_token(t);
        }
        if let Ok(k) = std::env::var("SEC_AUTHORITY_KEY") {
            let key: sec_protocol::manifest::SigningKeyRef = serde_json::from_str(&k)
                .map_err(|_| invalid("SEC_AUTHORITY_KEY is not a signing key JSON object"))?;
            b = b.authority_key(key);
        }
        if std::env::var("SEC_TRUST_ON_FIRST_USE").is_ok_and(|v| v == "1") {
            b = b.trust_on_first_use(true);
        }
        if std::env::var("SEC_NO_PROXY").is_ok_and(|v| v == "1") {
            b = b.no_proxy();
        }
        if let Ok(p) = std::env::var("SEC_CA_FILE") {
            b = b.ca_file(p)?;
        }
        if std::env::var("SEC_ALLOW_INSECURE_HTTP").is_ok_and(|v| v == "1") {
            b = b.allow_insecure_http(true);
        }
        if let Ok(k) = std::env::var("SEC_OWNER_KEY") {
            let key: sec_protocol::manifest::SigningKeyRef = serde_json::from_str(&k)
                .map_err(|_| invalid("SEC_OWNER_KEY is not a signing key JSON object"))?;
            b = b.owner_key(key);
        }
        Ok(b)
    }

    /// Bearer token (`Authorization: Bearer ...`). Redacted in `Debug`, zeroized on drop.
    pub fn bearer_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(Zeroizing::new(token.into()));
        self
    }

    /// Pin the expected service authority key (recommended).
    pub fn authority_key(mut self, key: sec_protocol::manifest::SigningKeyRef) -> Self {
        self.authority = Some(key);
        self
    }

    /// Accept the authority key served on first contact. Off by default; ignored when a key
    /// is pinned.
    pub fn trust_on_first_use(mut self, enabled: bool) -> Self {
        self.trust_on_first_use = enabled;
        self
    }

    pub fn retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Whole-request timeout (a timeout is `OUTCOME_PENDING`, never an abort).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Ignore `HTTP(S)_PROXY` environment settings.
    pub fn no_proxy(mut self) -> Self {
        self.no_proxy = true;
        self
    }

    /// Keep idle connections for reuse (default). Disable for one connection per request.
    pub fn reuse_connections(mut self, reuse: bool) -> Self {
        self.reuse_connections = reuse;
        self
    }

    /// Lifetime of request metas built by [`SecClient::meta`] (default 60 s).
    pub fn request_ttl(mut self, ttl: Duration) -> Self {
        self.request_ttl = ttl;
        self
    }

    /// Largest response body read from the service (default 256 MiB); a larger body is
    /// `LIMIT_EXCEEDED` and is not buffered. Set it to the largest `max_response_bytes` of the
    /// collections in use plus some slack.
    pub fn max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Trust the PEM CA certificates in `pem` (an internal PKI) in addition to the built-in
    /// web PKI roots.
    pub fn add_root_certificates_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.ca_pem.push(pem.into());
        self
    }

    /// [`Self::add_root_certificates_pem`] with the content of a PEM file (at most 1 MiB).
    pub fn ca_file(self, path: impl AsRef<std::path::Path>) -> Result<Self> {
        use std::io::Read;
        let f =
            std::fs::File::open(path.as_ref()).map_err(|_| invalid("cannot open the CA file"))?;
        let mut pem = Vec::new();
        f.take((1 << 20) + 1)
            .read_to_end(&mut pem)
            .map_err(|_| invalid("cannot read the CA file"))?;
        if pem.len() > 1 << 20 {
            return Err(invalid("the CA file is too large"));
        }
        Ok(self.add_root_certificates_pem(pem))
    }

    /// Allow `http://` to a host that is not a loopback address. Off by default: bearer
    /// tokens and, for managed profiles, plaintext vectors and protected fields would cross
    /// the network unencrypted.
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Pin an owner signing key (repeatable) for client_ckks_storage reads. The service
    /// serves the collection's manifest, and with it the owner keys records are verified
    /// against; an operator holds the service authority key and could serve a substitute
    /// manifest naming its own owner key. With pinned keys, `records:get` and export reads of
    /// a client_ckks_storage collection require the served manifest to be signed by one of
    /// them (owner-authorized manifests are signed by an owner key, never by the service), so
    /// the owner keys the records are checked against are the owner's. Without a pin they are
    /// trusted as served (integrity only against the service's own signature).
    ///
    /// Pins are not per collection: a substitute service-signed manifest of another profile
    /// for the same collection id is refused only by a [`Self::record_freshness`] anchor that
    /// already pinned the collection, and by records that still carry client_ckks_storage
    /// fields (owner version, client payload). Use the anchor together with the pins.
    pub fn owner_key(mut self, key: sec_protocol::manifest::SigningKeyRef) -> Self {
        self.owner_pins.push(key);
        self
    }

    /// Owner-kept freshness anchor for client_ckks_storage records
    /// ([`crate::freshness::RecordFreshness`]): reads of the latest revision are checked
    /// against it (rollback, resurrection, manifest swap) and writes and deletes update it.
    pub fn record_freshness(mut self, anchor: Arc<crate::freshness::RecordFreshness>) -> Self {
        self.freshness = Some(anchor);
        self
    }

    /// Client-held freshness anchor for the state of whole collections
    /// ([`crate::head_freshness::HeadFreshness`]): detects a service database that went back
    /// to an older state, whatever the profile.
    pub fn head_freshness(mut self, anchor: Arc<crate::head_freshness::HeadFreshness>) -> Self {
        self.heads = Some(anchor);
        self
    }

    pub fn build(self) -> Result<SecClient> {
        let trust = match (self.authority, self.trust_on_first_use) {
            (Some(k), _) => AuthorityTrust::Pinned(k),
            (None, true) => AuthorityTrust::TrustOnFirstUse,
            (None, false) => {
                return Err(invalid(
                    "the service authority key must be pinned (or trust_on_first_use enabled)",
                ));
            }
        };
        if self.retry.max_attempts == 0 {
            return Err(invalid("retry policy needs at least one attempt"));
        }
        let base = self.base_url.trim_end_matches('/').to_owned();
        let url = reqwest::Url::parse(&base).map_err(|_| invalid("invalid base url"))?;
        let host = url
            .host_str()
            .ok_or_else(|| invalid("base url has no host"))?;
        match url.scheme() {
            "https" => {}
            "http" if self.allow_insecure_http || is_loopback_host(host) => {}
            "http" => {
                return Err(invalid(
                    "plaintext http to a non-loopback host is refused (use https, or \
                     allow_insecure_http)",
                ));
            }
            _ => return Err(invalid("base url must be http(s)")),
        }
        // Never follow redirects: the plaintext check above covers only the base url, and a
        // followed 307/308 would re-send the body (plaintext fields for managed profiles) and,
        // on a same-host scheme downgrade, the bearer token to wherever it points.
        let mut http = reqwest::Client::builder()
            .timeout(self.timeout)
            .connect_timeout(self.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .use_rustls_tls();
        for pem in &self.ca_pem {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_| invalid("invalid PEM CA bundle"))?;
            if certs.is_empty() {
                return Err(invalid("the CA bundle holds no certificate"));
            }
            for c in certs {
                http = http.add_root_certificate(c);
            }
        }
        if self.no_proxy {
            http = http.no_proxy();
        }
        if !self.reuse_connections {
            http = http.pool_max_idle_per_host(0);
        }
        let http = http
            .build()
            .map_err(|_| invalid("cannot build the HTTP client"))?;
        Ok(SecClient {
            inner: Arc::new(Inner {
                http,
                base,
                token: self.token,
                trust,
                retry: self.retry,
                request_ttl: self.request_ttl,
                max_response_bytes: self.max_response_bytes,
                verifier: Mutex::new(None),
                views: Mutex::new(Default::default()),
                freshness: self.freshness,
                heads: self.heads,
                owner_pins: self.owner_pins,
            }),
        })
    }
}

struct Inner {
    http: reqwest::Client,
    base: String,
    token: Option<Zeroizing<String>>,
    trust: AuthorityTrust,
    retry: RetryPolicy,
    request_ttl: Duration,
    max_response_bytes: usize,
    verifier: Mutex<Option<Verifier>>,
    views: Mutex<std::collections::HashMap<CollectionId, CollectionView>>,
    freshness: Option<Arc<crate::freshness::RecordFreshness>>,
    heads: Option<Arc<crate::head_freshness::HeadFreshness>>,
    owner_pins: Vec<sec_protocol::manifest::SigningKeyRef>,
}

/// REST client of the qdrant-sec service. Cheap to clone (shared connection pool and caches).
#[derive(Clone)]
pub struct SecClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for SecClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecClient")
            .field("base_url", &self.inner.base)
            .field("token", &self.inner.token.as_ref().map(|_| "<redacted>"))
            .field("trust", &self.inner.trust)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A poisoned cache only means another task panicked while holding it; the data is a
    // plain cache, so keep using it.
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Map a reqwest failure. A failed connect delivered nothing; anything else may have been
/// applied.
/// Default of [`SecClientBuilder::max_response_bytes`].
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 << 20;

fn response_too_large() -> SecError {
    err(
        ErrorCode::LimitExceeded,
        "service response exceeds the client's max_response_bytes",
    )
}

fn transport_error(e: &reqwest::Error) -> SecError {
    if e.is_connect() {
        err(ErrorCode::Unavailable, "could not connect to the service")
    } else if e.is_timeout() {
        err(
            ErrorCode::OutcomePending,
            "request timed out; the outcome is unknown",
        )
    } else {
        err(
            ErrorCode::OutcomePending,
            "connection failed after the request was sent; the outcome is unknown",
        )
    }
}

/// Decode an error response into the server's stable code.
fn error_from_response(status: u16, body: &[u8]) -> SecError {
    if let Ok(b) = serde_json::from_slice::<ErrorBody>(body) {
        return b.error;
    }
    match status {
        401 => err(ErrorCode::Unauthenticated, "unauthenticated"),
        403 => err(ErrorCode::PermissionDenied, "permission denied"),
        404 => err(ErrorCode::NotFound, "not found"),
        413 => err(ErrorCode::LimitExceeded, "request too large"),
        429 => err(ErrorCode::BudgetExceeded, "too many requests"),
        503 => err(ErrorCode::Unavailable, "service unavailable"),
        // Redirects are never followed (the request may already have been applied).
        300..=399 => err(
            ErrorCode::OutcomePending,
            "the service answered with a redirect, which is not followed; the outcome is unknown",
        ),
        // A gateway may have forwarded the request before failing.
        502 | 504 => err(
            ErrorCode::OutcomePending,
            "gateway failure; the outcome is unknown",
        ),
        _ => err(ErrorCode::Internal, "unexpected error response"),
    }
}

impl SecClient {
    pub fn builder(base_url: impl Into<String>) -> SecClientBuilder {
        SecClientBuilder::new(base_url)
    }

    pub fn base_url(&self) -> &str {
        &self.inner.base
    }

    pub fn retry_policy(&self) -> RetryPolicy {
        self.inner.retry
    }

    pub fn trust(&self) -> &AuthorityTrust {
        &self.inner.trust
    }

    pub(crate) fn request_ttl(&self) -> Duration {
        self.inner.request_ttl
    }

    /// The record freshness anchor, if one was configured.
    pub fn record_freshness(&self) -> Option<&Arc<crate::freshness::RecordFreshness>> {
        self.inner.freshness.as_ref()
    }

    /// The collection freshness anchor, if one was configured.
    pub fn head_freshness(&self) -> Option<&Arc<crate::head_freshness::HeadFreshness>> {
        self.inner.heads.as_ref()
    }

    /// Owner signing keys pinned for client_ckks_storage reads ([`SecClientBuilder::owner_key`]).
    pub fn owner_pins(&self) -> &[sec_protocol::manifest::SigningKeyRef] {
        &self.inner.owner_pins
    }

    pub(crate) fn cached_verifier(&self) -> Option<Verifier> {
        lock(&self.inner.verifier).clone()
    }

    pub(crate) fn set_verifier(&self, v: Verifier) {
        *lock(&self.inner.verifier) = Some(v);
    }

    pub(crate) fn cached_view(&self, id: &CollectionId) -> Option<CollectionView> {
        lock(&self.inner.views).get(id).cloned()
    }

    pub(crate) fn cache_view(&self, v: &CollectionView) {
        lock(&self.inner.views).insert(v.manifest.manifest.collection_id, v.clone());
    }

    pub(crate) fn forget_view(&self, id: &CollectionId) {
        lock(&self.inner.views).remove(id);
    }

    /// One attempt. Returns the raw success body.
    pub async fn send_once(&self, p: &PreparedRequest) -> Result<Bytes> {
        let url = format!("{}{}", self.inner.base, p.path);
        let mut req = match p.method {
            Method::Get => self.inner.http.get(url),
            Method::Post => self
                .inner
                .http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(p.bytes()),
            Method::Delete => self.inner.http.delete(url),
        };
        if let Some(t) = &self.inner.token {
            req = req.bearer_auth(t.as_str());
        }
        let mut resp = req.send().await.map_err(|e| transport_error(&e))?;
        let status = resp.status().as_u16();
        let max = self.inner.max_response_bytes;
        if resp.content_length().is_some_and(|n| n > max as u64) {
            return Err(response_too_large());
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| transport_error(&e))? {
            if buf.len() + chunk.len() > max {
                return Err(response_too_large());
            }
            buf.extend_from_slice(&chunk);
        }
        let body = Bytes::from(buf);
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(error_from_response(status, &body))
        }
    }

    /// Send with the client's retry policy; every attempt sends the identical bytes.
    pub async fn send(&self, p: &PreparedRequest) -> Result<Bytes> {
        self.send_with(p, self.inner.retry).await
    }

    /// Send with an explicit retry policy. If any attempt ended with an unknown outcome
    /// (`OUTCOME_PENDING`: the service may have applied it) and no later attempt succeeded,
    /// the result is `OUTCOME_PENDING`, whatever the last attempt's error was: the caller must
    /// resolve the request (same request id, or `GET /operations/{id}`) instead of treating
    /// it as failed.
    pub async fn send_with(&self, p: &PreparedRequest, retry: RetryPolicy) -> Result<Bytes> {
        let mut attempt = 0u32;
        let mut outcome_unknown = false;
        loop {
            match self.send_once(p).await {
                Ok(b) => return Ok(b),
                Err(e) => {
                    outcome_unknown |= e.code == ErrorCode::OutcomePending;
                    if retryable(&e) && attempt + 1 < retry.max_attempts {
                        tokio::time::sleep(retry.backoff(attempt)).await;
                        attempt += 1;
                        continue;
                    }
                    if outcome_unknown && e.code != ErrorCode::OutcomePending {
                        return Err(err(
                            ErrorCode::OutcomePending,
                            "an earlier attempt's outcome is unknown and the retry failed; \
                             resolve the request by its id",
                        ));
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Send and decode a JSON success body. An unreadable success body is `OUTCOME_PENDING`
    /// (the server applied the request but the result could not be read).
    pub async fn send_json<T: DeserializeOwned>(&self, p: &PreparedRequest) -> Result<T> {
        let body = self.send(p).await?;
        decode(&body)
    }
}

pub(crate) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| {
        err(
            ErrorCode::OutcomePending,
            "response could not be decoded; the outcome is unknown",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_requires_pin_or_explicit_tofu() {
        let e = SecClient::builder("http://127.0.0.1:1")
            .build()
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        let c = SecClient::builder("http://127.0.0.1:1/")
            .trust_on_first_use(true)
            .bearer_token("very-secret-token")
            .build()
            .unwrap();
        assert_eq!(c.base_url(), "http://127.0.0.1:1");
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("very-secret-token"), "{dbg}");
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn prepared_requests_round_trip_byte_identical() {
        let p = PreparedRequest::new(
            Method::Post,
            "/sec/v1/x".into(),
            Some(RequestId::new("r-1").unwrap()),
            br#"{"secret":"plaintext"}"#.to_vec(),
        );
        assert!(!format!("{p:?}").contains("plaintext"));
        let json = serde_json::to_vec(&p).unwrap();
        let back: PreparedRequest = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.body(), p.body());
        assert_eq!(back.bytes(), p.bytes());
        assert_eq!(back.body_sha256(), p.body_sha256());
    }

    #[test]
    fn error_bodies_keep_the_stable_code() {
        let body = br#"{"error":{"code":"REPLAY_CONFLICT","message":"x"}}"#;
        assert_eq!(
            error_from_response(409, body).code,
            ErrorCode::ReplayConflict
        );
        assert_eq!(
            error_from_response(504, b"gateway").code,
            ErrorCode::OutcomePending
        );
        assert_eq!(error_from_response(503, b"").code, ErrorCode::Unavailable);
    }

    /// A 307 from the configured endpoint is not followed: the body and token never reach
    /// the redirect target (regression: reqwest's default policy followed up to 10 hops).
    #[tokio::test]
    async fn redirects_are_not_followed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = target.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
                    .await;
            }
        });
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = front.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://{target_addr}/x\r\n\
                     content-length: 0\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let c = SecClient::builder(format!("http://{front_addr}"))
            .trust_on_first_use(true)
            .bearer_token("secret-token")
            .build()
            .unwrap();
        let p = PreparedRequest::new(
            Method::Post,
            "/sec/v1/x".into(),
            Some(RequestId::new("r-1").unwrap()),
            br#"{"secret":"plaintext"}"#.to_vec(),
        );
        let e = c.send_once(&p).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::OutcomePending);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "redirect was followed");
    }

    #[test]
    fn plaintext_only_to_loopback_unless_allowed() {
        let b = |u: &str| SecClient::builder(u).trust_on_first_use(true);
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
            "https://sec.internal",
        ] {
            b(ok).build().unwrap();
        }
        let e = b("http://sec.internal:8080").build().unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        b("http://sec.internal:8080")
            .allow_insecure_http(true)
            .build()
            .unwrap();
        assert!(b("ftp://127.0.0.1").build().is_err());
        assert!(
            b("https://sec.internal")
                .add_root_certificates_pem(b"no pem here".to_vec())
                .build()
                .is_err()
        );
    }

    /// Attempt 1 times out (outcome unknown), attempt 2 gets a non-JSON 500 (`INTERNAL`):
    /// the caller must still see `OUTCOME_PENDING`.
    #[tokio::test]
    async fn retry_keeps_outcome_pending_after_a_definitive_looking_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // First connection: read the request, never answer.
            let (mut first, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = first.read(&mut buf).await;
            // Second connection: a proxy-style 500 without a JSON body.
            let (mut second, _) = listener.accept().await.unwrap();
            let _ = second.read(&mut buf).await;
            second
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 4\r\n\r\noops")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(first);
        });
        let c = SecClient::builder(format!("http://{addr}"))
            .trust_on_first_use(true)
            .no_proxy()
            .reuse_connections(false)
            .timeout(Duration::from_millis(300))
            .retry_policy(RetryPolicy {
                max_attempts: 2,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(2),
            })
            .build()
            .unwrap();
        let p = PreparedRequest::new(
            Method::Post,
            "/sec/v1/x".into(),
            Some(RequestId::new("r-1").unwrap()),
            b"{}".to_vec(),
        );
        let e = c.send(&p).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::OutcomePending, "{e:?}");
        server.abort();
    }

    #[tokio::test]
    async fn refused_connection_is_unavailable_and_retried() {
        // Bind and drop a listener to get a port nobody listens on.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let c = SecClient::builder(format!("http://{addr}"))
            .trust_on_first_use(true)
            .no_proxy()
            .retry_policy(RetryPolicy {
                max_attempts: 3,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(2),
            })
            .build()
            .unwrap();
        let p = PreparedRequest::new(Method::Get, "/healthz".into(), None, Vec::new());
        let e = c.send(&p).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable);
    }
}
