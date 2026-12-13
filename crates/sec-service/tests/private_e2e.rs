//! Private ANN end to end over real HTTP: the sec-private-index client engine drives the
//! service's private session routes (open / read / stage / commit / abort, operations and ack).
//!
//! - genesis bulk load (staged in chunks), many searches, recall sanity check, receipts, acks
//! - read retries return byte-identical responses
//! - server-side rejection of tampered commits (root, writeback set, bucket bytes, forged
//!   signatures, transcript and writeback digests, fence)
//! - lease expiry -> `recovery_required` -> a recovery session completes the original
//!   operation; the original commit is fenced afterwards
//! - private export (freeze, pinned roots and checkpoint commitment, buckets)
//! - ids_visible variant
//! - PostgreSQL + Qdrant: no Qdrant collection for the private collection, and `pg_dump` holds
//!   neither logical ids nor query vectors (sentinels).

mod common;
mod private_support;

use std::sync::Arc;

use common::*;
use private_support::{CommitTamper, HttpTransport};
use sec_crypto::SecretKey32;
use sec_crypto::sign::{SigningKey, sign_manifest};
use sec_private_index::client::{BulkRecord, ClientConfig, PrivateIndexClient, RecoveryOutcome};
use sec_private_index::{OwnerSecrets, PrivateTransport};
use sec_protocol::ErrorCode;
use sec_protocol::ids::{KeyId, LogicalId, RequestId};
use sec_protocol::manifest::{
    AuthorityRef, HnswParams, Limits, OramParams, PrivateIndexParams, SearchBudget,
    SecurityManifest,
};
use sec_protocol::profile::{Operation, PayloadProtection, Profile, ResultPrivacy};
use sec_protocol::request::OperationStatus;
use sec_protocol::wire::{
    AbortSessionRequest, CollectionStatus, CollectionView, ExportItem, ExportResponse,
    OpenSessionRequest, SessionKind,
};
use serde_json::json;

type Client = PrivateIndexClient<Arc<HttpTransport>>;

const N: usize = 64;
const DIM: usize = 8;

fn owner_key() -> (SigningKey, KeyId) {
    let mut seed = [0u8; 32];
    sec_crypto::random_bytes(&mut seed).expect("rand");
    (
        SigningKey::from_seed(&seed).expect("seed"),
        KeyId::new("owner/sign-1").expect("kid"),
    )
}

fn private_manifest(ids_hidden: bool, owner: &SigningKey, kid: &KeyId) -> SecurityManifest {
    let profile = if ids_hidden {
        Profile::PrivateAnnIdsHidden
    } else {
        Profile::PrivateAnnIdsVisible
    };
    let mut m = base_manifest(TENANT_A, profile, DIM as u32);
    m.display_name = sec_protocol::ids::DisplayName::new("private-docs").expect("name");
    m.key_id = KeyId::new("owner/private-index").expect("kid");
    m.owner_signing_keys = vec![owner.key_ref(kid.clone())];
    m.authority = AuthorityRef::Owner;
    m.public_fields = Vec::new();
    m.payload_protection = PayloadProtection::ClientAead;
    m.result_privacy = if ids_hidden {
        ResultPrivacy::IdsHidden
    } else {
        ResultPrivacy::IdsVisible
    };
    m.limits = Limits {
        max_stash_blocks: 48,
        private_window_paths: 64,
        private_rounds: 4096,
        max_top_k: 100,
        ..Limits::default()
    };
    m.private_index = Some(PrivateIndexParams {
        hnsw: HnswParams {
            m: 4,
            ef_construction: 16,
            ef_search: 16,
            max_layers: 3,
            fixed_neighbor_slots: 8,
        },
        hnsw_oram: OramParams {
            tree_height: 5,
            bucket_size: 4,
            block_size_bytes: 128,
        },
        result_oram: OramParams {
            tree_height: 5,
            bucket_size: 4,
            block_size_bytes: 96,
        },
        capacity: N as u32,
        budget: SearchBudget {
            upper_rounds: 2,
            base_rounds: 10,
            paths_per_round: 4,
            result_rounds: 2,
            result_paths_per_round: 3,
            fixed_result_k: 5,
        },
    });
    m.validate().expect("valid private manifest");
    m
}

/// Deterministic Gaussian-mixture corpus (splitmix64 + Box–Muller).
fn clustered(n: usize, d: usize, clusters: usize, sigma: f64, seed: u64) -> Vec<Vec<f32>> {
    let mut state = seed;
    let mut next = move || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        ((z >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    };
    let centres: Vec<Vec<f64>> = (0..clusters)
        .map(|_| (0..d).map(|_| next() * 2.0 - 1.0).collect())
        .collect();
    (0..n)
        .map(|i| {
            centres[i % clusters]
                .iter()
                .map(|c| {
                    let (u1, u2) = (next(), next());
                    let g = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
                    (c + sigma * g) as f32
                })
                .collect()
        })
        .collect()
}

fn brute_force(data: &[Vec<f32>], q: &[f32], k: usize) -> Vec<usize> {
    let norm = |v: &[f32]| v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
    let mut s: Vec<(f64, usize)> = data
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let dot: f64 = v
                .iter()
                .zip(q)
                .map(|(a, b)| f64::from(*a) * f64::from(*b))
                .sum();
            (dot / (norm(v) * norm(q)), i)
        })
        .collect();
    s.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    s.into_iter().take(k).map(|(_, i)| i).collect()
}

struct Fixture {
    view: CollectionView,
    transport: Arc<HttpTransport>,
    owner: SigningKey,
    kid: KeyId,
    master: [u8; 32],
    dir: tempfile::TempDir,
    id_prefix: String,
    data: Vec<Vec<f32>>,
    /// The service clock (owner authorizations expire relative to it).
    clock: sec_service::clock::Clock,
}

impl Fixture {
    async fn new(h: &Harness, ids_hidden: bool) -> Fixture {
        let (owner, kid) = owner_key();
        let m = private_manifest(ids_hidden, &owner, &kid);
        let sig = sign_manifest(&owner, &kid, &m);
        let view = h.create(TOK_ADMIN, &m, Some(sig)).await;
        assert_eq!(view.status, CollectionStatus::Active);
        let transport = Arc::new(HttpTransport::new(
            &h.base,
            TOK_ADMIN,
            tenant(TENANT_A),
            m.collection_id,
            owner.clone(),
            kid.clone(),
        ));
        let mut master = [0u8; 32];
        sec_crypto::random_bytes(&mut master).expect("rand");
        Fixture {
            view,
            transport,
            owner,
            kid,
            master,
            dir: tempfile::tempdir().expect("state dir"),
            id_prefix: format!("SENTINELID{}", uuid::Uuid::new_v4().simple()),
            data: clustered(N, DIM, 6, 0.15, 0x5EC),
            clock: h.state.clock.clone(),
        }
    }

    fn client(&self, h: &Harness, stage_chunk_buckets: usize) -> Client {
        let cfg = ClientConfig {
            tenant_id: tenant(TENANT_A),
            manifest: self.view.manifest.clone(),
            service_key: h.authority_ref(),
            state_dir: self.dir.path().to_path_buf(),
            session_ttl_ms: 60_000,
            stage_chunk_buckets,
            stage_chunk_bytes: 16 << 20,
        };
        let secrets = OwnerSecrets::new(
            SecretKey32::from_bytes(self.master),
            self.owner.clone(),
            self.kid.clone(),
        );
        PrivateIndexClient::open(cfg, secrets, self.transport.clone()).expect("client")
    }

    fn records(&self) -> Vec<BulkRecord> {
        self.data
            .iter()
            .enumerate()
            .map(|(i, v)| BulkRecord {
                logical_id: LogicalId::new(format!("{}-{i}", self.id_prefix)).expect("id"),
                vector: v.clone(),
                payload: (i % 3 == 0).then(|| format!("payload-{i}").into_bytes()),
            })
            .collect()
    }

    fn index_of(&self, id: &LogicalId) -> usize {
        id.as_str()
            .strip_prefix(&format!("{}-", self.id_prefix))
            .expect("own id")
            .parse()
            .expect("index")
    }

    /// Owner-signed search open at the current head.
    async fn open_req(
        &self,
        h: &Harness,
        tenant_name: &str,
        request: &str,
        ttl_ms: u64,
    ) -> OpenSessionRequest {
        let baseline_revision = self.view(h).await.head.head.access_revision;
        self.open_req_at(&self.owner, tenant_name, request, ttl_ms, baseline_revision)
    }

    fn open_req_at(
        &self,
        key: &SigningKey,
        tenant_name: &str,
        request: &str,
        ttl_ms: u64,
        baseline_revision: u64,
    ) -> OpenSessionRequest {
        let expires = self.clock.now_ms() + OWNER_AUTH_MS;
        self.open_req_until(
            key,
            tenant_name,
            request,
            ttl_ms,
            baseline_revision,
            expires,
        )
    }

    fn open_req_until(
        &self,
        key: &SigningKey,
        tenant_name: &str,
        request: &str,
        ttl_ms: u64,
        baseline_revision: u64,
        expires_at_unix_ms: u64,
    ) -> OpenSessionRequest {
        let m = &self.view.manifest.manifest;
        let request_id = RequestId::new(request).expect("rid");
        let owner_signature = sec_crypto::sign::sign_private_open(
            key,
            &self.kid,
            &tenant(tenant_name),
            &m.collection_id,
            &m.incarnation_id,
            &request_id,
            &SessionKind::Search,
            ttl_ms,
            baseline_revision,
            expires_at_unix_ms,
        );
        OpenSessionRequest {
            tenant_id: tenant(tenant_name),
            request_id,
            kind: SessionKind::Search,
            ttl_ms,
            owner_key_id: self.kid.clone(),
            baseline_revision,
            expires_at_unix_ms,
            owner_signature,
        }
    }

    async fn view(&self, h: &Harness) -> CollectionView {
        let (s, v) = h.get(&coll_path(&self.view, "/manifest"), TOK_ADMIN).await;
        assert_eq!(s, 200, "{v}");
        serde_json::from_value(v).expect("view")
    }

    async fn operation(&self, h: &Harness, rid: &RequestId) -> serde_json::Value {
        let (s, v) = h
            .get(
                &format!(
                    "/sec/v1/operations/{rid}?collection_id={}",
                    self.view.manifest.manifest.collection_id
                ),
                TOK_ADMIN,
            )
            .await;
        assert_eq!(s, 200, "{v}");
        v
    }

    /// Genesis bulk load with staging (small chunks), checked receipt and ack.
    async fn load(&self, h: &Harness) {
        let mut c = self.client(h, 8);
        let receipt = c
            .bulk_load(self.records(), Some([7; 32]))
            .await
            .expect("bulk load");
        let r = &receipt.receipt;
        assert_eq!(r.operation, Operation::PrivateBulkLoad);
        assert_eq!(r.status, OperationStatus::Committed);
        assert_eq!(r.access_revision, 1);
        assert_eq!(r.data_generation, 1);
        assert_eq!(r.checkpoint_commitment, c.checkpoint_commitment());
        let op = self.operation(h, &r.request_id).await;
        assert_eq!(op["acked"], true, "{op}");
        assert_eq!(op["operation"], "private_bulk_load");
        let v = self.view(h).await;
        assert_eq!(v.head.head.access_revision, 1);
        assert_eq!(v.head.head.root_set, c.state().expect("state").roots);
        assert_eq!(v.head.head.last_request_digest, Some(r.request_digest));
    }

    /// `n` searches with a recall sanity check; returns (self matches, mean recall@5).
    /// A search that reads, loses its lease and then its journal: RECOVERY_REQUIRED.
    async fn lose_one_search(&self, h: &Harness) {
        let mut c = self.client(h, 4096);
        self.transport
            .expire_before_next_commit(h.state.clock.clone(), 120_000);
        c.search(&self.data[3], 3).await.expect_err("lease lost");
        drop(c);
        std::fs::remove_file(
            self.dir
                .path()
                .join(sec_private_index::client::JOURNAL_FILE),
        )
        .expect("journal");
        assert_eq!(
            self.view(h).await.status,
            CollectionStatus::RecoveryRequired
        );
    }

    async fn searches(&self, c: &mut Client, n: usize, start: usize) -> (usize, f64) {
        let mut self_hits = 0;
        let mut recall = 0.0;
        for i in 0..n {
            let qi = ((start + i) * 7) % N;
            let q = &self.data[qi];
            let hits = c.search(q, 5).await.expect("search");
            assert_eq!(hits.len(), 5);
            assert!(hits.windows(2).all(|w| w[0].score >= w[1].score));
            for hit in &hits {
                let idx = self.index_of(&hit.logical_id);
                assert_eq!(
                    hit.payload,
                    idx.is_multiple_of(3)
                        .then(|| format!("payload-{idx}").into_bytes())
                );
            }
            if self.index_of(&hits[0].logical_id) == qi {
                self_hits += 1;
            }
            let truth = brute_force(&self.data, q, 5);
            let got: Vec<usize> = hits.iter().map(|h| self.index_of(&h.logical_id)).collect();
            recall += truth.iter().filter(|t| got.contains(t)).count() as f64 / 5.0;
        }
        (self_hits, recall / n as f64)
    }
}

async fn mem_harness() -> Harness {
    Harness::start(Options::default())
        .await
        .expect("mem harness")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ids_hidden_genesis_many_searches_receipts_and_acks() {
    let h = mem_harness().await;
    let fx = Fixture::new(&h, true).await;
    fx.load(&h).await;
    // A second process with inline writebacks continues from the promoted checkpoint.
    let mut c = fx.client(&h, 4096);
    let (self_hits, recall) = fx.searches(&mut c, 30, 0).await;
    assert!(self_hits >= 27, "self-match rate too low: {self_hits}/30");
    assert!(recall >= 0.7, "mean recall@5 too low: {recall}");
    let v = fx.view(&h).await;
    assert_eq!(v.head.head.access_revision, 31);
    assert_eq!(v.head.head.data_generation, 1);
    assert_eq!(v.status, CollectionStatus::Active);
    assert_eq!(
        v.head.head.client_checkpoint_commitment,
        c.checkpoint_commitment()
    );
    assert_eq!(c.stats().searches_completed, 30);
    // Every search's receipt is stored and acknowledged with the checkpoint commitment.
    let rid = RequestId::new("pi-missing").expect("rid");
    let e = fx.transport.get_operation(&rid).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    let last = fx.transport.last_commit().expect("commit");
    let op = fx.operation(&h, &last.binding.request_id).await;
    assert_eq!(op["status"], "committed");
    assert_eq!(op["operation"], "private_commit");
    assert_eq!(op["acked"], true);
    // Ack requires the checkpoint commitment the receipt names.
    let digest = sec_protocol::wire::private_commit_request_digest(&last.binding);
    let ack = |cc: Option<sec_protocol::Digest32>| {
        json!({
            "tenant_id": TENANT_A,
            "collection_id": fx.view.manifest.manifest.collection_id,
            "request_digest": digest,
            "checkpoint_commitment": cc,
        })
    };
    let ack_path = format!("/sec/v1/operations/{}/ack", last.binding.request_id);
    let (s, v) = h.post(&ack_path, TOK_ADMIN, &ack(None)).await;
    assert_eq!((s, code(&v)), (400, "INVALID_ARGUMENT"), "{v}");
    let mut wrong = last.binding.checkpoint_commitment;
    wrong.0[0] ^= 1;
    let (s, _) = h.post(&ack_path, TOK_ADMIN, &ack(Some(wrong))).await;
    assert_ne!(s, 200);
    let (s, v) = h
        .post(
            &ack_path,
            TOK_ADMIN,
            &ack(Some(last.binding.checkpoint_commitment)),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    // An exact retry of a committed commit returns the original receipt.
    let again = fx.transport.send_commit(&last).await.expect("idempotent");
    assert_eq!(
        again.receipt.request_digest,
        sec_protocol::wire::private_commit_request_digest(&last.binding)
    );
    // Another tenant cannot see or use the collection.
    let (s, v) = h
        .post(
            &coll_path(&fx.view, "/private/sessions"),
            TOK_B,
            &fx.open_req(&h, TENANT_B, "x-tenant", 1000).await,
        )
        .await;
    assert_eq!((s, code(&v)), (404, "NOT_FOUND"));
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_retries_are_identical_and_tampered_commits_are_refused() {
    let h = mem_harness().await;
    let fx = Fixture::new(&h, true).await;
    fx.load(&h).await;
    let mut c = fx.client(&h, 4096);
    let tampers = [
        CommitTamper::WrongRoot,
        CommitTamper::DropBucket,
        CommitTamper::BucketByte,
        CommitTamper::ForgedSignature,
        CommitTamper::ForeignHeadKey,
        CommitTamper::TranscriptDigest,
        CommitTamper::WritebackDigest,
        CommitTamper::WrongFence,
    ];
    fx.transport.tamper_next_commit(&tampers);
    for (i, _) in tampers.iter().enumerate() {
        let before = fx.view(&h).await.head.head.access_revision;
        let hits = c.search(&fx.data[i * 5], 5).await.expect("genuine commit");
        assert_eq!(hits.len(), 5);
        assert_eq!(fx.view(&h).await.head.head.access_revision, before + 1);
    }
    let results = fx.transport.tamper_results();
    assert_eq!(results.len(), tampers.len());
    for (t, code) in &results {
        let expected = match t {
            CommitTamper::ForgedSignature | CommitTamper::ForeignHeadKey => {
                ErrorCode::SignatureInvalid
            }
            CommitTamper::WrongFence => ErrorCode::LeaseFenced,
            _ => ErrorCode::IntegrityViolation,
        };
        assert_eq!(*code, expected, "{t:?}");
    }
    // A client with the retry check sends every read twice and compares the bytes.
    let checking = Arc::new({
        let mut t = HttpTransport::new(
            &h.base,
            TOK_ADMIN,
            tenant(TENANT_A),
            fx.view.manifest.manifest.collection_id,
            fx.owner.clone(),
            fx.kid.clone(),
        );
        t.check_read_retries = true;
        t
    });
    let mut c2 = PrivateIndexClient::open(
        ClientConfig {
            tenant_id: tenant(TENANT_A),
            manifest: fx.view.manifest.clone(),
            service_key: h.authority_ref(),
            state_dir: fx.dir.path().to_path_buf(),
            session_ttl_ms: 60_000,
            stage_chunk_buckets: 4096,
            stage_chunk_bytes: 16 << 20,
        },
        OwnerSecrets::new(
            SecretKey32::from_bytes(fx.master),
            fx.owner.clone(),
            fx.kid.clone(),
        ),
        checking.clone(),
    )
    .expect("client");
    drop(c);
    for i in 0..3 {
        c2.search(&fx.data[i], 3).await.expect("search");
    }
    assert_eq!(checking.read_retries_checked(), 3 * 14);
    // A different window for an already used seq is a replay conflict; the client is not
    // involved (direct HTTP on a fresh session).
    let grant: serde_json::Value = h
        .ok(
            &coll_path(&fx.view, "/private/sessions"),
            TOK_ADMIN,
            &fx.open_req(&h, TENANT_A, "manual-1", 10_000).await,
        )
        .await;
    let sid = grant["grant"]["session_id"]
        .as_str()
        .expect("sid")
        .to_owned();
    let fence = grant["grant"]["fence"].clone();
    // Abort before any read is allowed (and only once).
    let abort = AbortSessionRequest {
        tenant_id: tenant(TENANT_A),
        fence: serde_json::from_value(fence).expect("fence"),
    };
    let p = coll_path(&fx.view, &format!("/private/sessions/{sid}/abort"));
    let v = h.ok(&p, TOK_ADMIN, &abort).await;
    assert_eq!(v["aborted"], true);
    let (s, v) = h.post(&p, TOK_ADMIN, &abort).await;
    assert_ne!(s, 200, "{v}");
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lease_expiry_requires_recovery_which_completes_the_operation() {
    let h = mem_harness().await;
    let fx = Fixture::new(&h, true).await;
    fx.load(&h).await;
    let mut c = fx.client(&h, 4096);
    fx.searches(&mut c, 2, 0).await;
    let rev = fx.view(&h).await.head.head.access_revision;
    // The lease runs out between the last read and the commit.
    fx.transport
        .expire_before_next_commit(h.state.clock.clone(), 120_000);
    let e = c.search(&fx.data[10], 5).await.unwrap_err();
    assert!(
        matches!(e.code, ErrorCode::LeaseFenced | ErrorCode::RecoveryRequired),
        "{e:?}"
    );
    assert!(c.needs_recovery());
    let original = fx.transport.last_commit().expect("captured");
    // Nothing committed; a new search session is refused until recovery.
    let (s, v) = h
        .post(
            &coll_path(&fx.view, "/private/sessions"),
            TOK_ADMIN,
            &fx.open_req(&h, TENANT_A, "blocked", 10_000).await,
        )
        .await;
    assert_eq!((s, code(&v)), (423, "RECOVERY_REQUIRED"), "{v}");
    let v = fx.view(&h).await;
    assert_eq!(v.status, CollectionStatus::RecoveryRequired);
    assert_eq!(v.head.head.access_revision, rev);
    // A new search from the client is refused locally until it recovers.
    assert!(c.search(&fx.data[1], 3).await.is_err());
    match c.recover().await.expect("recover") {
        RecoveryOutcome::Completed { request_id, hits } => {
            assert_eq!(request_id, original.binding.request_id);
            assert_eq!(hits.len(), 5);
            assert_eq!(fx.index_of(&hits[0].logical_id), 10);
            let op = fx.operation(&h, &request_id).await;
            assert_eq!(op["operation"], "private_recover", "{op}");
            assert_eq!(op["acked"], true);
        }
        other => panic!("unexpected recovery outcome {other:?}"),
    }
    let v = fx.view(&h).await;
    assert_eq!(v.status, CollectionStatus::Active);
    assert_eq!(v.head.head.access_revision, rev + 1);
    // The original session's commit is fenced for good.
    let e = fx.transport.send_commit(&original).await.unwrap_err();
    assert!(
        matches!(
            e.code,
            ErrorCode::LeaseFenced | ErrorCode::StaleRevision | ErrorCode::ReplayConflict
        ),
        "{e:?}"
    );
    // Normal service resumes.
    fx.searches(&mut c, 2, 5).await;
    assert_eq!(fx.view(&h).await.head.head.access_revision, rev + 3);
    // The background sweeper also expires abandoned sessions (no reads: no recovery needed).
    let grant: serde_json::Value = h
        .ok(
            &coll_path(&fx.view, "/private/sessions"),
            TOK_ADMIN,
            &fx.open_req(&h, TENANT_A, "abandoned", 1_000).await,
        )
        .await;
    assert!(grant["grant"]["session_id"].is_string());
    h.state.clock.advance(5_000);
    let n = h
        .state
        .store
        .expire_sessions(h.state.clock.now_ms())
        .await
        .expect("expire");
    assert!(n >= 1, "{n}");
    assert_eq!(fx.view(&h).await.status, CollectionStatus::Active);
    fx.searches(&mut c, 1, 9).await;
    h.finish().await;
}

/// Lifetime of the owner open/abandon authorizations these tests sign.
const OWNER_AUTH_MS: u64 = 5 * 60_000;

fn abandon_req(fx: &Fixture, key: &SigningKey, request: &str, baseline: u64) -> serde_json::Value {
    let m = &fx.view.manifest.manifest;
    let request_id = RequestId::new(request).expect("rid");
    let expires_at_unix_ms = fx.clock.now_ms() + OWNER_AUTH_MS;
    let owner_signature = sec_crypto::sign::sign_private_abandon(
        key,
        &fx.kid,
        &tenant(TENANT_A),
        &m.collection_id,
        &m.incarnation_id,
        &request_id,
        baseline,
        expires_at_unix_ms,
    );
    serde_json::to_value(sec_protocol::wire::AbandonSessionRequest {
        tenant_id: tenant(TENANT_A),
        request_id,
        baseline_revision: baseline,
        expires_at_unix_ms,
        owner_signature,
    })
    .expect("json")
}

/// Only the checkpoint owner opens sessions (a token holder without the owner key cannot
/// force the collection into RECOVERY_REQUIRED), at the current head; an open is idempotent
/// per request id; the owner can abandon an unresolved operation whose journal is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opens_are_owner_signed_idempotent_and_abandonable() {
    let h = mem_harness().await;
    let fx = Fixture::new(&h, true).await;
    fx.load(&h).await;
    let sessions = coll_path(&fx.view, "/private/sessions");
    let head = fx.view(&h).await.head.head.access_revision;
    let (stranger, _) = owner_key();
    let forged = fx.open_req_at(&stranger, TENANT_A, "forged", 10_000, head);
    let (s, v) = h.post(&sessions, TOK_ADMIN, &forged).await;
    assert_eq!(code(&v), "SIGNATURE_INVALID", "{s} {v}");
    let stale = fx.open_req_at(&fx.owner, TENANT_A, "stale", 10_000, head - 1);
    let (s, v) = h.post(&sessions, TOK_ADMIN, &stale).await;
    assert_eq!(code(&v), "STALE_REVISION", "{s} {v}");
    // Idempotent per request id: the same grant again.
    let req = fx.open_req(&h, TENANT_A, "idem", 10_000).await;
    let g1: serde_json::Value = h.ok(&sessions, TOK_ADMIN, &req).await;
    let g2: serde_json::Value = h.ok(&sessions, TOK_ADMIN, &req).await;
    assert_eq!(g1, g2);
    let other = fx.open_req(&h, TENANT_A, "other", 10_000).await;
    let (s, v) = h.post(&sessions, TOK_ADMIN, &other).await;
    assert_eq!(code(&v), "LEASE_FENCED", "{s} {v}");
    let sid = g1["grant"]["session_id"].as_str().expect("sid");
    h.ok(
        &coll_path(&fx.view, &format!("/private/sessions/{sid}/abort")),
        TOK_ADMIN,
        &json!({"tenant_id": TENANT_A, "fence": g1["grant"]["fence"]}),
    )
    .await;

    // A search that read and then lost its lease, and whose journal is lost.
    let mut c = fx.client(&h, 4096);
    fx.transport
        .expire_before_next_commit(h.state.clock.clone(), 120_000);
    c.search(&fx.data[3], 3).await.expect_err("lease lost");
    drop(c);
    std::fs::remove_file(fx.dir.path().join(sec_private_index::client::JOURNAL_FILE))
        .expect("journal");
    assert_eq!(fx.view(&h).await.status, CollectionStatus::RecoveryRequired);
    let abandon = coll_path(&fx.view, "/private/abandon");
    let (s, v) = h
        .post(
            &abandon,
            TOK_ADMIN,
            &abandon_req(&fx, &stranger, "ab-1", head),
        )
        .await;
    assert_eq!(code(&v), "SIGNATURE_INVALID", "{s} {v}");
    let (s, v) = h
        .post(
            &abandon,
            TOK_ADMIN,
            &abandon_req(&fx, &fx.owner, "ab-1", head + 1),
        )
        .await;
    assert_eq!(code(&v), "STALE_REVISION", "{s} {v}");
    let good = abandon_req(&fx, &fx.owner, "ab-1", head);
    let r = h.ok(&abandon, TOK_ADMIN, &good).await;
    assert_eq!(r["abandoned"], 1, "{r}");
    assert_eq!(r["status"], "active", "{r}");
    let again = h.ok(&abandon, TOK_ADMIN, &good).await;
    assert_eq!(again["abandoned"], 0, "{again}");
    assert_eq!(fx.view(&h).await.head.head.access_revision, head);
    let mut c = fx.client(&h, 4096);
    fx.searches(&mut c, 1, 4).await;
    assert_eq!(fx.view(&h).await.head.head.access_revision, head + 1);
    h.finish().await;
}

/// N2: a captured owner open or abandon signature cannot be replayed. A signed open opens the
/// one session it was made for (an exact retry while it is open is idempotent); after that
/// session ends it is REPLAY_CONFLICT, and past its signed expiry it is refused outright. A
/// signed abandon executes once: a replay does not abandon a later unresolved operation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_owner_signatures_cannot_be_replayed() {
    let h = mem_harness().await;
    let fx = Fixture::new(&h, true).await;
    fx.load(&h).await;
    let sessions = coll_path(&fx.view, "/private/sessions");
    let head = fx.view(&h).await.head.head.access_revision;
    let captured = fx.open_req(&h, TENANT_A, "cap-open", 10_000).await;
    let g: serde_json::Value = h.ok(&sessions, TOK_ADMIN, &captured).await;
    let sid = g["grant"]["session_id"].as_str().expect("sid").to_owned();
    h.ok(
        &coll_path(&fx.view, &format!("/private/sessions/{sid}/abort")),
        TOK_ADMIN,
        &json!({"tenant_id": TENANT_A, "fence": g["grant"]["fence"]}),
    )
    .await;
    // Same head, session gone: the captured open is spent.
    let (s, v) = h.post(&sessions, TOK_ADMIN, &captured).await;
    assert_eq!(code(&v), "REPLAY_CONFLICT", "{s} {v}");
    // An expired authorization is refused even if it was never used.
    let stale = fx.open_req_until(
        &fx.owner,
        TENANT_A,
        "cap-expired",
        10_000,
        head,
        fx.clock.now_ms() - 60_000,
    );
    let (s, v) = h.post(&sessions, TOK_ADMIN, &stale).await;
    assert_eq!(code(&v), "INVALID_ARGUMENT", "{s} {v}");
    // An expiry beyond the request lifetime is refused (it would outlive the replay record).
    let far = fx.open_req_until(
        &fx.owner,
        TENANT_A,
        "cap-far",
        10_000,
        head,
        fx.clock.now_ms() + 24 * 3_600_000,
    );
    let (s, v) = h.post(&sessions, TOK_ADMIN, &far).await;
    assert_eq!(code(&v), "INVALID_ARGUMENT", "{s} {v}");

    // Two searches that read and lost their lease (journal lost), abandoned one after another.
    let abandon = coll_path(&fx.view, "/private/abandon");
    fx.lose_one_search(&h).await;
    let signed = abandon_req(&fx, &fx.owner, "cap-ab", head);
    let r = h.ok(&abandon, TOK_ADMIN, &signed).await;
    assert_eq!(r["abandoned"], 1, "{r}");
    fx.lose_one_search(&h).await;
    // Replaying the captured abandon (still inside its window, same head) abandons nothing.
    let r = h.ok(&abandon, TOK_ADMIN, &signed).await;
    assert_eq!(r["abandoned"], 0, "{r}");
    assert_eq!(r["status"], "recovery_required", "{r}");
    // Its expiry is covered by the signature.
    let mut other = signed.clone();
    other["expires_at_unix_ms"] = json!(fx.clock.now_ms() + 60_000);
    let (s, v) = h.post(&abandon, TOK_ADMIN, &other).await;
    assert_eq!(code(&v), "SIGNATURE_INVALID", "{s} {v}");
    // The same request id with another signed message is a conflict.
    let reused = abandon_req(&fx, &fx.owner, "cap-ab", head);
    assert_ne!(reused, signed);
    let (s, v) = h.post(&abandon, TOK_ADMIN, &reused).await;
    assert_eq!(code(&v), "REPLAY_CONFLICT", "{s} {v}");
    // A fresh owner abandon resolves it.
    let r = h
        .ok(
            &abandon,
            TOK_ADMIN,
            &abandon_req(&fx, &fx.owner, "cap-ab-2", head),
        )
        .await;
    assert_eq!(r["abandoned"], 1, "{r}");
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_export_pins_roots_and_checkpoint() {
    let h = mem_harness().await;
    let fx = Fixture::new(&h, true).await;
    fx.load(&h).await;
    let mut c = fx.client(&h, 4096);
    fx.searches(&mut c, 3, 0).await;
    let export_path = coll_path(&fx.view, "/exports");
    // Refused while a session is open.
    let grant: serde_json::Value = h
        .ok(
            &coll_path(&fx.view, "/private/sessions"),
            TOK_ADMIN,
            &fx.open_req(&h, TENANT_A, "open-during-export", 60_000)
                .await,
        )
        .await;
    let (s, v) = h
        .post(
            &export_path,
            TOK_ADMIN,
            &json!({"tenant_id": TENANT_A, "request_id": "exp-1"}),
        )
        .await;
    assert_ne!(s, 200, "{v}");
    let sid = grant["grant"]["session_id"].as_str().expect("sid");
    h.ok(
        &coll_path(&fx.view, &format!("/private/sessions/{sid}/abort")),
        TOK_ADMIN,
        &json!({"tenant_id": TENANT_A, "fence": grant["grant"]["fence"]}),
    )
    .await;
    let v = h
        .ok(
            &export_path,
            TOK_ADMIN,
            &json!({"tenant_id": TENANT_A, "request_id": "exp-2"}),
        )
        .await;
    let exp: ExportResponse = serde_json::from_value(v).expect("export");
    let m = &exp.manifest.manifest;
    let st = c.state().expect("state");
    assert_eq!(m.root_set, st.roots);
    assert_eq!(m.access_revision, st.access_revision);
    assert_eq!(m.checkpoint_commitment, c.checkpoint_commitment());
    assert_eq!(m.profile, Profile::PrivateAnnIdsHidden);
    // Every bucket of both trees (height 5: 63 buckets each), ciphertext only.
    assert_eq!(m.item_count, 126);
    assert!(exp.items.iter().all(|i| matches!(i, ExportItem::Bucket(_))));
    sec_crypto::sign::verify_export_manifest(&h.authority_ref(), &exp.manifest)
        .expect("export signature");
    let text = serde_json::to_string(&exp).expect("json");
    assert!(!text.contains(&fx.id_prefix));
    // The freeze is lifted after the export.
    fx.searches(&mut c, 1, 3).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ids_visible_variant_works() {
    let h = mem_harness().await;
    let fx = Fixture::new(&h, false).await;
    fx.load(&h).await;
    let mut c = fx.client(&h, 4096);
    let (self_hits, recall) = fx.searches(&mut c, 10, 0).await;
    assert!(self_hits >= 9, "{self_hits}/10");
    assert!(recall >= 0.6, "{recall}");
    let v = fx.view(&h).await;
    assert_eq!(v.manifest.manifest.profile, Profile::PrivateAnnIdsVisible);
    assert_eq!(v.head.head.access_revision, 11);
    h.finish().await;
}

// ---------------------------------------------------------------------------------------------
// PostgreSQL + Qdrant
// ---------------------------------------------------------------------------------------------

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn pg_dump(db: &str) -> Vec<u8> {
    let out = std::process::Command::new("/usr/lib/postgresql/18/bin/pg_dump")
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            "55432",
            "-U",
            "postgres",
            "--data-only",
            db,
        ])
        .output()
        .expect("pg_dump 18 must be installed for the PostgreSQL tests");
    assert!(out.status.success(), "pg_dump failed");
    out.stdout
}

async fn qdrant_collections(q: &QdrantEnv) -> Vec<String> {
    let http = reqwest::Client::builder().no_proxy().build().expect("http");
    let mut req = http.get(format!("{}/collections", q.url));
    if let Some(k) = &q.api_key {
        req = req.header("api-key", k);
    }
    let v: serde_json::Value = req
        .send()
        .await
        .expect("qdrant")
        .json()
        .await
        .expect("json");
    v["result"]["collections"]
        .as_array()
        .expect("collections")
        .iter()
        .map(|c| c["name"].as_str().expect("name").to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_ids_hidden_leaves_no_ids_vectors_or_qdrant_collections() {
    let Some(q) = qdrant_env() else { return };
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        qdrant: Some(q.clone()),
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let before = qdrant_collections(&q).await;
    let fx = Fixture::new(&h, true).await;
    fx.load(&h).await;
    let mut c = fx.client(&h, 4096);
    let (self_hits, _) = fx.searches(&mut c, 6, 0).await;
    assert!(self_hits >= 5);
    // Recovery over PostgreSQL as well.
    fx.transport
        .expire_before_next_commit(h.state.clock.clone(), 120_000);
    assert!(c.search(&fx.data[12], 5).await.is_err());
    assert!(matches!(
        c.recover().await.expect("recover"),
        RecoveryOutcome::Completed { .. }
    ));
    fx.searches(&mut c, 2, 20).await;
    // Give the projector a few polls: it must never project a private collection.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let after = qdrant_collections(&q).await;
    let cid = fx.view.manifest.manifest.collection_id;
    let simple = cid.as_uuid().simple().to_string();
    assert!(
        after
            .iter()
            .all(|n| !n.contains(&simple) && !n.contains(&cid.to_string())),
        "a Qdrant collection was created for an ids_hidden collection"
    );
    assert_eq!(
        after.iter().filter(|n| !before.contains(n)).count(),
        0,
        "new Qdrant collections appeared"
    );
    // pg_dump: no logical id and no query/data vector of the ids_hidden collection.
    let pg = h.pg.clone().expect("pg");
    let dump = pg_dump(pg.database_name());
    assert!(
        find(&dump, cid.to_string().as_bytes()),
        "the dump covers the collection rows"
    );
    assert!(
        find(&dump, b"COPY public.bucket_versions") && find(&dump, b"COPY public.read_windows"),
        "the dump covers the private tables"
    );
    assert!(
        !find(&dump, fx.id_prefix.as_bytes()),
        "logical id in pg_dump"
    );
    assert!(
        !find(&dump, hex::encode(fx.id_prefix.as_bytes()).as_bytes()),
        "hex logical id in pg_dump"
    );
    for qi in [0usize, 7, 12, 14] {
        let v = &fx.data[qi];
        for x in v.iter().take(3) {
            let t = format!("{x}");
            assert!(
                !find(&dump, t.as_bytes()),
                "vector component text in pg_dump"
            );
        }
        let mut le = Vec::new();
        le.extend_from_slice(&v[0].to_le_bytes());
        le.extend_from_slice(&v[1].to_le_bytes());
        assert!(
            !find(&dump, hex::encode(&le).as_bytes()),
            "vector bytes in pg_dump"
        );
    }
    let (s, _) = h.delete(&coll_path(&fx.view, ""), TOK_ADMIN).await;
    assert_eq!(s, 200);
    h.finish().await;
}
