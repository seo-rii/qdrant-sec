//! A reqwest-based [`PrivateTransport`] for the sec-private-index client against the real
//! service over HTTP, with test hooks: commit tampering (the tampered request is sent first and
//! must be refused; then the genuine one goes through), read-retry idempotency checks, lease
//! expiry right before a commit, and capture of the last commit request.
#![allow(dead_code)]

use std::sync::Mutex;

use async_trait::async_trait;
use sec_crypto::sign::{SigningKey, sign_head, sign_private_commit};
use sec_private_index::transport::PrivateTransport;
use sec_protocol::ids::{CollectionId, KeyId, RequestId, SessionId, TenantId};
use sec_protocol::request::{OperationView, SignedReceipt};
use sec_protocol::wire::{
    AbandonSessionRequest, AbandonSessionResponse, AbortSessionRequest, AckRequest,
    OpenSessionRequest, PrivateCommitRequest, ReadWindowRequest, ReadWindowResponse,
    SignedSessionGrant, StageBucketsRequest, StageBucketsResponse, private_commit_request_digest,
};
use sec_protocol::{ErrorCode, SecError};
use sec_service::clock::Clock;
use serde_json::Value;

/// Commit tampering applied to a copy of the genuine request (re-signed with the owner key
/// where the tamper would otherwise only be a signature failure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitTamper {
    /// Another new root in the binding and the head (both re-signed).
    WrongRoot,
    /// One written bucket is left out of the request (signatures untouched).
    DropBucket,
    /// One written bucket's ciphertext is changed (signatures untouched).
    BucketByte,
    /// The binding signature is corrupted.
    ForgedSignature,
    /// The head is signed by a key that is not the owner's.
    ForeignHeadKey,
    /// Another read transcript digest in the binding (re-signed).
    TranscriptDigest,
    /// Another writeback digest in the binding (re-signed).
    WritebackDigest,
    /// Another fence in the binding (re-signed).
    WrongFence,
}

#[derive(Default)]
struct Hooks {
    tamper: Vec<CommitTamper>,
    tamper_results: Vec<(CommitTamper, ErrorCode)>,
    /// Advance this clock by the given ms right before the next commit (one shot).
    expire_before_commit: Option<(Clock, u64)>,
    last_commit: Option<PrivateCommitRequest>,
    read_retries_checked: u64,
    /// Keep the next commit request (do not send it) and answer `UNAVAILABLE`.
    hold_next_commit: bool,
}

pub struct HttpTransport {
    http: reqwest::Client,
    base: String,
    token: String,
    tenant: TenantId,
    collection: CollectionId,
    owner: SigningKey,
    owner_key_id: KeyId,
    /// Send every read twice and require byte-identical answers.
    pub check_read_retries: bool,
    hooks: Mutex<Hooks>,
}

impl HttpTransport {
    pub fn new(
        base: &str,
        token: &str,
        tenant: TenantId,
        collection: CollectionId,
        owner: SigningKey,
        owner_key_id: KeyId,
    ) -> HttpTransport {
        HttpTransport {
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("http client"),
            base: base.to_owned(),
            token: token.to_owned(),
            tenant,
            collection,
            owner,
            owner_key_id,
            check_read_retries: false,
            hooks: Mutex::new(Hooks::default()),
        }
    }

    fn hooks(&self) -> std::sync::MutexGuard<'_, Hooks> {
        self.hooks.lock().expect("hooks")
    }

    /// Tamper with the next commits, one tamper per commit attempt (in order).
    pub fn tamper_next_commit(&self, t: &[CommitTamper]) {
        self.hooks().tamper.extend_from_slice(t);
    }

    pub fn tamper_results(&self) -> Vec<(CommitTamper, ErrorCode)> {
        std::mem::take(&mut self.hooks().tamper_results)
    }

    pub fn expire_before_next_commit(&self, clock: Clock, ms: u64) {
        self.hooks().expire_before_commit = Some((clock, ms));
    }

    /// The next commit is captured but not sent (the client sees `UNAVAILABLE`).
    pub fn hold_next_commit(&self) {
        self.hooks().hold_next_commit = true;
    }

    pub fn last_commit(&self) -> Option<PrivateCommitRequest> {
        self.hooks().last_commit.clone()
    }

    pub fn read_retries_checked(&self) -> u64 {
        self.hooks().read_retries_checked
    }

    fn coll(&self, suffix: &str) -> String {
        format!(
            "{}/sec/v1/collections/{}{}",
            self.base, self.collection, suffix
        )
    }

    async fn send_raw(
        &self,
        method: reqwest::Method,
        url: String,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, SecError> {
        let mut req = self.http.request(method, url).bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.header("content-type", "application/json").body(b);
        }
        let resp = req
            .send()
            .await
            .map_err(|_| SecError::new(ErrorCode::Unavailable, "transport"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| SecError::new(ErrorCode::Unavailable, "transport"))?
            .to_vec();
        if status.is_success() {
            return Ok(bytes);
        }
        Err(error_from_body(&bytes))
    }

    async fn post<B: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        url: String,
        body: &B,
    ) -> Result<R, SecError> {
        let bytes = self
            .send_raw(
                reqwest::Method::POST,
                url,
                Some(serde_json::to_vec(body).expect("encode")),
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| SecError::internal())
    }

    /// Send a commit request as is (used for replays of captured requests).
    pub async fn send_commit(&self, req: &PrivateCommitRequest) -> Result<SignedReceipt, SecError> {
        let v: Value = self
            .post(
                self.coll(&format!(
                    "/private/sessions/{}/commit",
                    req.binding.session_id
                )),
                req,
            )
            .await?;
        serde_json::from_value(v["receipt"].clone()).map_err(|_| SecError::internal())
    }

    pub fn tampered(&self, t: CommitTamper, req: &PrivateCommitRequest) -> PrivateCommitRequest {
        let mut r = req.clone();
        let flip = |d: &mut sec_protocol::Digest32| d.0[0] ^= 0x01;
        let resign = |r: &mut PrivateCommitRequest, owner: &SigningKey, kid: &KeyId| {
            r.new_head.head.last_request_digest = Some(private_commit_request_digest(&r.binding));
            r.signature = sign_private_commit(owner, kid, &r.binding);
            r.new_head.signature = sign_head(owner, kid, &r.new_head.head);
        };
        match t {
            CommitTamper::WrongRoot => {
                flip(&mut r.binding.new_root_set[0].root);
                flip(&mut r.new_head.head.root_set[0].root);
                resign(&mut r, &self.owner, &self.owner_key_id);
            }
            CommitTamper::DropBucket => {
                assert!(!r.buckets.is_empty(), "inline buckets expected");
                r.buckets.remove(r.buckets.len() / 2);
            }
            CommitTamper::BucketByte => {
                assert!(!r.buckets.is_empty(), "inline buckets expected");
                let n = r.buckets.len() / 3;
                r.buckets[n].bucket.ciphertext[5] ^= 0x40;
            }
            CommitTamper::ForgedSignature => {
                r.signature.bytes[3] ^= 0x01;
            }
            CommitTamper::ForeignHeadKey => {
                let other = SigningKey::from_seed(&[0x5A; 32]).expect("key");
                r.new_head.signature = sign_head(&other, &self.owner_key_id, &r.new_head.head);
            }
            CommitTamper::TranscriptDigest => {
                flip(&mut r.binding.read_transcript_digest);
                resign(&mut r, &self.owner, &self.owner_key_id);
            }
            CommitTamper::WritebackDigest => {
                flip(&mut r.binding.writeback_digest);
                resign(&mut r, &self.owner, &self.owner_key_id);
            }
            CommitTamper::WrongFence => {
                r.binding.fence.0 += 1;
                resign(&mut r, &self.owner, &self.owner_key_id);
            }
        }
        r
    }
}

pub fn error_from_body(bytes: &[u8]) -> SecError {
    let v: Value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
    let code = serde_json::from_value::<ErrorCode>(v["error"]["code"].clone())
        .unwrap_or(ErrorCode::Internal);
    SecError::new(
        code,
        v["error"]["message"].as_str().unwrap_or("").to_owned(),
    )
}

#[async_trait]
impl PrivateTransport for HttpTransport {
    async fn open_session(&self, req: &OpenSessionRequest) -> Result<SignedSessionGrant, SecError> {
        self.post(self.coll("/private/sessions"), req).await
    }

    async fn read_window(&self, req: &ReadWindowRequest) -> Result<ReadWindowResponse, SecError> {
        let url = self.coll(&format!("/private/sessions/{}/read", req.session_id));
        let body = serde_json::to_vec(req).expect("encode");
        let first = self
            .send_raw(reqwest::Method::POST, url.clone(), Some(body.clone()))
            .await?;
        if self.check_read_retries {
            let again = self
                .send_raw(reqwest::Method::POST, url, Some(body))
                .await?;
            assert_eq!(
                first, again,
                "a read retry must return the identical response"
            );
            self.hooks().read_retries_checked += 1;
        }
        serde_json::from_slice(&first).map_err(|_| SecError::internal())
    }

    async fn stage_buckets(
        &self,
        req: &StageBucketsRequest,
    ) -> Result<StageBucketsResponse, SecError> {
        self.post(
            self.coll(&format!("/private/sessions/{}/stage", req.session_id)),
            req,
        )
        .await
    }

    async fn commit(&self, req: &PrivateCommitRequest) -> Result<SignedReceipt, SecError> {
        let (tamper, expire) = {
            let mut h = self.hooks();
            h.last_commit = Some(req.clone());
            let t = if h.tamper.is_empty() {
                None
            } else {
                Some(h.tamper.remove(0))
            };
            if std::mem::take(&mut h.hold_next_commit) {
                return Err(SecError::new(ErrorCode::Unavailable, "held by the test"));
            }
            (t, h.expire_before_commit.take())
        };
        if let Some(t) = tamper {
            let bad = self.tampered(t, req);
            match self.send_commit(&bad).await {
                Ok(_) => panic!("tampered commit {t:?} was accepted"),
                Err(e) => self.hooks().tamper_results.push((t, e.code)),
            }
        }
        if let Some((clock, ms)) = expire {
            clock.advance(ms);
        }
        self.send_commit(req).await
    }

    async fn abort_session(
        &self,
        session_id: &SessionId,
        req: &AbortSessionRequest,
    ) -> Result<(), SecError> {
        let _: Value = self
            .post(
                self.coll(&format!("/private/sessions/{session_id}/abort")),
                req,
            )
            .await?;
        Ok(())
    }

    async fn abandon(
        &self,
        req: &AbandonSessionRequest,
    ) -> Result<AbandonSessionResponse, SecError> {
        self.post(self.coll("/private/abandon"), req).await
    }

    async fn get_operation(&self, request_id: &RequestId) -> Result<OperationView, SecError> {
        let bytes = self
            .send_raw(
                reqwest::Method::GET,
                format!(
                    "{}/sec/v1/operations/{request_id}?collection_id={}",
                    self.base, self.collection
                ),
                None,
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| SecError::internal())
    }

    async fn ack(&self, request_id: &RequestId, req: &AckRequest) -> Result<(), SecError> {
        assert_eq!(req.tenant_id, self.tenant);
        let _: Value = self
            .post(
                format!("{}/sec/v1/operations/{request_id}/ack", self.base),
                req,
            )
            .await?;
        Ok(())
    }
}
