//! Shared fixtures of the sec-migrate tests.
//!
//! - Synthetic legacy collections: scroll-response JSON files whose envelopes are produced
//!   with the `sec_crypto::legacy` encoders (managed AAD/KDF, client payload and client CKKS
//!   signature messages, private ORAM manifest messages).
//! - An in-process sec-service on 127.0.0.1:0 over MemStore (fake CKKS backend; Qdrant when
//!   `SEC_TEST_QDRANT_URL` is set, required with `SEC_REQUIRE_QDRANT=1`).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sec_ckks::CkksBackend;
use sec_ckks::fake::FakeBackend;
use sec_client::{OwnerKeys, SecClient};
use sec_crypto::SecretKey32;
use sec_crypto::aead::{self, AeadKey, Nonce};
use sec_crypto::legacy::ckks::{LegacyClientCkksVector, LegacySignatureRef};
use sec_crypto::legacy::encoding::{b64_encode, sha256_b64};
use sec_crypto::legacy::managed::{self, LegacyAadContext, LegacyEncryptedEnvelope, LegacyPurpose};
use sec_crypto::legacy::payload::{LegacyClientPayloadAad, LegacyClientPayloadEnvelope};
use sec_crypto::sign::SigningKey;
use sec_migrate::classify::LegacyVerifiedCkksVector;
use sec_migrate::descriptor::{
    LegacyCollectionDescriptor, LegacyFixedBudgetDoc, LegacyHnswDoc, LegacyHnswManifestDoc,
    LegacyOramDoc, LegacyResultManifestDoc,
};
use sec_migrate::keys::{
    ClientCkksPolicy, ClientPayloadPolicy, LegacyKeyring, LegacyTrust, ResourceKeyRef,
    TRUSTED_WORKER_ACK, TrustedMigrationWorker, WorkerAuthorization,
};
use sec_migrate::owner::CkksEncrypt;
use sec_protocol::ids::{KeyEpoch, KeyId};
use sec_protocol::manifest::{SecurityManifest, SigningKeyRef};
use sec_protocol::profile::{Distance, Permission};
use sec_protocol::wire::CkksCiphertextWire;
use sec_service::{AppState, Config, ServiceBuilder};
use sec_state::{MemStore, StateStore, StoreConfig};
use serde_json::{Value, json};

pub const COLL: &str = "5d7f8e2a-1111-4222-8333-944455556666";
pub const TENANT: &str = "tenant-a";
pub const TOKEN: &str = "migrate-admin-token";
pub const MANAGED_KEY: &str = "managed-1";

// ---------------------------------------------------------------------------------------------
// Legacy material
// ---------------------------------------------------------------------------------------------

pub const RK: [u8; 32] = [0x4d; 32];
pub const RK_KEY_ID: &str = "tenant-a:docs";
pub const RK_FP: &str = "tenant-a/payload@v1";
pub const RK_ID: &str = "tenant-a/payload-rk";
pub const RK_EPOCH: u64 = 3;

pub const CLIENT_SIGN_KID: &str = "tenant-a/client-signing-v1";
pub const CLIENT_RK_ID: &str = "tenant-a/client-rk-2026-04";
pub const CKKS_SIGN_KID: &str = "tenant-a:vector-signing-v1";
pub const CKKS_KEY_ID: &str = "tenant-a:vector";
pub const CKKS_RK_ID: &str = "tenant-a/client-vector-rk";
pub const LEGACY_CKKS_CONTEXT: &str = "xLRqjIr_QNRwTXfHZnMY285NOezTbGGARvFNwr32vv0";
pub const HNSW_SIGN_KID: &str = "tenant-a/private-hnsw-signing-v1";
pub const RESULT_SIGN_KID: &str = "tenant-a/private-result-signing-v1";

pub fn client_signer() -> SigningKey {
    SigningKey::from_seed(&[2; 32]).expect("seed")
}
pub fn hnsw_signer() -> SigningKey {
    SigningKey::from_seed(&[7; 32]).expect("seed")
}
pub fn result_signer() -> SigningKey {
    SigningKey::from_seed(&[11; 32]).expect("seed")
}
pub fn pk_b64(k: &SigningKey) -> String {
    b64_encode(k.verifying_key().as_bytes())
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    sec_crypto::random_bytes(&mut b).expect("rand");
    b
}

/// Legacy `$qdrant_sec` payload marker, sealed exactly as the legacy server did (AAD v2 with
/// rk metadata, payload suffix, HKDF subkey).
pub fn managed_marker(coll: &str, point: &str, field: &str, plaintext: &str, epoch: u64) -> Value {
    let rk = SecretKey32::from_bytes(RK);
    let dk = managed::derive_subkey(&rk, managed::PAYLOAD_TEXT_DOMAIN).expect("kdf");
    let nonce: [u8; 12] = random();
    let mut env = LegacyEncryptedEnvelope {
        version: 1,
        algorithm: managed::ALGORITHM.into(),
        key_id: RK_KEY_ID.into(),
        material_fingerprint: RK_FP.into(),
        rk_id: RK_ID.into(),
        rk_epoch: Some(RK_EPOCH),
        nonce: b64_encode(&nonce),
        ciphertext: String::new(),
    };
    let ctx = LegacyAadContext {
        purpose: LegacyPurpose::PayloadText,
        collection: coll,
        point_id: point,
        field_path: field,
        vector_name: "",
    };
    let aad = managed::envelope_aad(
        &ctx,
        &env,
        &managed::payload_suffix("payload_text", 1, epoch),
    );
    let ct = aead::seal(
        &AeadKey::from_bytes(*dk.expose()),
        &Nonce(nonce),
        &aad,
        plaintext.as_bytes(),
    )
    .expect("seal");
    env.ciphertext = b64_encode(&ct);
    json!({"$qdrant_sec": {"kind": "payload_text", "schema_version": 1, "encryption_epoch": epoch, "envelope": env}})
}

/// Trusted-bridge CKKS sidecar (`$qdrant_sec_ckks_vector`) wrapping an opaque legacy
/// ciphertext of `slots` values.
pub fn trusted_ckks_marker(coll: &str, point: &str, vector_name: &str, slots: u64) -> Value {
    let inner = LegacyVerifiedCkksVector {
        crypto_schema_version: 1,
        encryption_epoch: 1,
        key_id: RK_KEY_ID.into(),
        vector_name: vector_name.into(),
        slots,
        context_digest: LEGACY_CKKS_CONTEXT.into(),
        ciphertext: b64_encode(&random::<48>()),
    };
    let pt = serde_json::to_vec(&inner).expect("json");
    let rk = SecretKey32::from_bytes(RK);
    let dk = managed::derive_subkey(&rk, managed::VECTOR_ENVELOPE_DOMAIN).expect("kdf");
    let nonce: [u8; 12] = random();
    let mut env = LegacyEncryptedEnvelope {
        version: 1,
        algorithm: managed::ALGORITHM.into(),
        key_id: RK_KEY_ID.into(),
        material_fingerprint: RK_FP.into(),
        rk_id: RK_ID.into(),
        rk_epoch: Some(RK_EPOCH),
        nonce: b64_encode(&nonce),
        ciphertext: String::new(),
    };
    let ctx = LegacyAadContext {
        purpose: LegacyPurpose::CkksVector,
        collection: coll,
        point_id: point,
        field_path: "",
        vector_name,
    };
    let aad = managed::envelope_aad(&ctx, &env, &managed::ckks_vector_suffix());
    let ct =
        aead::seal(&AeadKey::from_bytes(*dk.expose()), &Nonce(nonce), &aad, &pt).expect("seal");
    env.ciphertext = b64_encode(&ct);
    json!({"$qdrant_sec_ckks_vector": {"version": 1, "scheme": "openfhe-ckks", "envelope": env}})
}

/// Signed legacy client payload envelope (`$qdrant_client_aead`). The ciphertext is opaque
/// here: legacy never specified the client key derivation, so the owner's plaintext export
/// stands in for the legacy client SDK.
pub fn client_payload_marker(coll: &str, point: &str, field: &str, signer: &SigningKey) -> Value {
    let mut env = LegacyClientPayloadEnvelope {
        version: 1,
        kind: "payload_text".into(),
        algorithm: "AES-256-GCM".into(),
        key_id: Some(CLIENT_RK_ID.into()),
        rk_id: Some(CLIENT_RK_ID.into()),
        rk_epoch: Some(3),
        kdf_domain: Some("qdrant-sec/client-payload-text/v1".into()),
        aad: LegacyClientPayloadAad {
            collection_id: coll.into(),
            point_id: point.into(),
            field_path: field.into(),
            schema_version: 1,
        },
        nonce: b64_encode(&random::<12>()),
        ciphertext: b64_encode(&random::<40>()),
        blind_indexes: Vec::new(),
        signature: Some(LegacySignatureRef {
            alg: "ed25519".into(),
            key_id: CLIENT_SIGN_KID.into(),
            sig: String::new(),
        }),
    };
    let sig = signer.sign(&env.signature_message());
    env.signature.as_mut().expect("sig").sig = b64_encode(&sig);
    json!({ "$qdrant_client_aead": env })
}

/// Signed legacy client CKKS sidecar (`$qdrant_sec_client_ckks_vector`).
pub fn client_ckks_marker(
    coll: &str,
    point: &str,
    vector_name: &str,
    slots: u64,
    signer: &SigningKey,
) -> Value {
    let ct = random::<64>();
    let mut v = LegacyClientCkksVector {
        version: 1,
        scheme: "openfhe-ckks".into(),
        security_profile: "ckks-128-n16384-d4-scale50".into(),
        collection_id: coll.into(),
        point_id: point.into(),
        vector_name: vector_name.into(),
        key_id: CKKS_KEY_ID.into(),
        rk_id: CKKS_RK_ID.into(),
        rk_epoch: 3,
        context_digest: LEGACY_CKKS_CONTEXT.into(),
        slots,
        ciphertext_sha256: sha256_b64(&ct),
        ciphertext: b64_encode(&ct),
        signature: Some(LegacySignatureRef {
            alg: "ed25519".into(),
            key_id: CKKS_SIGN_KID.into(),
            sig: String::new(),
        }),
    };
    let sig = signer.sign(&v.signature_message());
    v.signature.as_mut().expect("sig").sig = b64_encode(&sig);
    json!({ "$qdrant_sec_client_ckks_vector": v })
}

/// Scroll response pages (`POST /collections/{name}/points/scroll` shape) in files, chained
/// by `next_page_offset`.
pub fn write_scroll(dir: &Path, points: &[Value], page: usize) -> Vec<PathBuf> {
    let chunks: Vec<&[Value]> = points.chunks(page.max(1)).collect();
    let mut files = Vec::new();
    for (i, c) in chunks.iter().enumerate() {
        let next = chunks
            .get(i + 1)
            .map(|n| n[0]["id"].clone())
            .unwrap_or(Value::Null);
        let body = json!({
            "result": {"points": c, "next_page_offset": next},
            "status": "ok",
            "time": 0.002
        });
        let p = dir.join(format!("page-{i}.json"));
        std::fs::write(&p, serde_json::to_vec(&body).expect("json")).expect("write page");
        files.push(p);
    }
    if files.is_empty() {
        let p = dir.join("page-0.json");
        let body = json!({"result": {"points": [], "next_page_offset": null}, "status": "ok", "time": 0.0});
        std::fs::write(&p, serde_json::to_vec(&body).expect("json")).expect("write page");
        files.push(p);
    }
    files
}

pub fn descriptor(v: Value) -> LegacyCollectionDescriptor {
    let mut base = json!({
        "format": "qdrant-sec-migrate/legacy-collection/v1",
        "name": "docs",
        "crypto_collection_id": COLL,
        "distance": "cosine",
        "used_apis": ["upsert", "retrieve", "nearest"],
        "source_frozen": true
    });
    if let (Some(b), Some(o)) = (base.as_object_mut(), v.as_object()) {
        for (k, x) in o {
            b.insert(k.clone(), x.clone());
        }
    }
    LegacyCollectionDescriptor::from_json(&serde_json::to_vec(&base).expect("json"))
        .expect("descriptor")
}

pub fn trust() -> LegacyTrust {
    let mut t = LegacyTrust::empty();
    t.client_payload = Some(ClientPayloadPolicy {
        expected_rk_id: CLIENT_RK_ID.into(),
        min_rk_epoch: 1,
        max_rk_epoch: 5,
        signature_public_keys: BTreeMap::from([(CLIENT_SIGN_KID.into(), pk_b64(&client_signer()))]),
    });
    t.client_ckks = Some(ClientCkksPolicy {
        key_id: CKKS_KEY_ID.into(),
        expected_rk_id: CKKS_RK_ID.into(),
        min_rk_epoch: 1,
        max_rk_epoch: 5,
        context_digest: LEGACY_CKKS_CONTEXT.into(),
        security_profile: "ckks-128-n16384-d4-scale50".into(),
        max_slots: 8192,
        signature_public_keys: BTreeMap::from([(CKKS_SIGN_KID.into(), pk_b64(&client_signer()))]),
    });
    t.private_signing_keys = BTreeMap::from([
        (HNSW_SIGN_KID.into(), pk_b64(&hnsw_signer())),
        (RESULT_SIGN_KID.into(), pk_b64(&result_signer())),
    ]);
    t.trusted_ckks_context_digest = Some(LEGACY_CKKS_CONTEXT.into());
    t
}

pub fn keyring() -> LegacyKeyring {
    let mut k = LegacyKeyring::new();
    k.insert(
        ResourceKeyRef {
            key_id: RK_KEY_ID.into(),
            material_fingerprint: RK_FP.into(),
            rk_id: RK_ID.into(),
            rk_epoch: Some(RK_EPOCH),
        },
        SecretKey32::from_bytes(RK),
    )
    .expect("insert");
    k
}

pub fn worker_for(coll: &str) -> TrustedMigrationWorker {
    TrustedMigrationWorker::authorize(
        keyring(),
        WorkerAuthorization {
            crypto_collection_id: coll.into(),
            operator: "migration-operator".into(),
            ack: TRUSTED_WORKER_ACK.into(),
        },
    )
    .expect("authorize")
}

/// Signed legacy HNSW + result ORAM v1 manifests of a private collection.
pub fn private_manifests(
    coll: &str,
    dim: u32,
    nodes: u64,
    result_privacy: &str,
) -> (LegacyHnswManifestDoc, LegacyResultManifestDoc) {
    let oram = LegacyOramDoc {
        kind: "path_oram".into(),
        bucket_size: 4,
        block_size_bytes: 4096,
        tree_height: 8,
        path_batch_size: 4,
    };
    let mut h = LegacyHnswManifestDoc {
        version: 1,
        provider: "vector/private-hnsw-oram@v1".into(),
        binding: "private-hnsw-oram/v1".into(),
        collection_id: coll.into(),
        vector_name: "text".into(),
        key_id: "tenant-a/vector-private-rk".into(),
        rk_id: "tenant-a/vector-private-rk".into(),
        rk_epoch: 7,
        dim,
        distance: "cosine".into(),
        hnsw: LegacyHnswDoc {
            m: 8,
            ef_construction: 64,
            max_layers: 4,
            fixed_neighbor_slots: 16,
        },
        oram: oram.clone(),
        fixed_budget: LegacyFixedBudgetDoc {
            enabled: true,
            upper_layer_steps: 8,
            base_layer_steps: 32,
            paths_per_round: 4,
            fixed_result_k: 5,
        },
        index_epoch: 42,
        root_hash: b64_encode(&[42; 32]),
        bucket_count: 511,
        logical_node_count: nodes,
        dummy_node_count: 3,
        result_privacy: result_privacy.into(),
        owner_signing_key_id: HNSW_SIGN_KID.into(),
        created_at_unix: 1_700_000_000,
        signature: LegacySignatureRef {
            alg: "ed25519".into(),
            key_id: HNSW_SIGN_KID.into(),
            sig: String::new(),
        },
    };
    h.signature.sig = b64_encode(&hnsw_signer().sign(&h.signed_fields().signature_message()));
    let mut r = LegacyResultManifestDoc {
        version: 1,
        provider: "payload/private-result-oram@v1".into(),
        binding: "private-result-oram/v1".into(),
        collection_id: coll.into(),
        key_id: "tenant-a/payload-private-rk".into(),
        rk_id: "tenant-a/payload-private-rk".into(),
        rk_epoch: 7,
        oram,
        index_epoch: 17,
        root_hash: b64_encode(&[17; 32]),
        bucket_count: 511,
        logical_result_count: nodes,
        dummy_result_count: 1,
        owner_signing_key_id: RESULT_SIGN_KID.into(),
        created_at_unix: 1_700_000_000,
        signature: LegacySignatureRef {
            alg: "ed25519".into(),
            key_id: RESULT_SIGN_KID.into(),
            sig: String::new(),
        },
    };
    r.signature.sig = b64_encode(&result_signer().sign(&r.signed_fields().signature_message()));
    (h, r)
}

pub fn vectors(n: usize, dim: usize, seed: u64) -> Vec<Vec<f32>> {
    let mut s = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (0..n)
        .map(|_| {
            (0..dim)
                .map(|_| {
                    s = s
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    ((s >> 33) as f64 / (1u64 << 31) as f64 * 2.0 - 1.0) as f32
                })
                .collect()
        })
        .collect()
}

/// Write a secret file with mode 0600.
pub fn write_secret(path: &Path, content: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("create secret");
    f.write_all(content).expect("write secret");
}

/// New owner keys, saved `0600` and loaded back (the nonce budget lives next to them).
pub fn owner_keys(dir: &Path) -> Arc<OwnerKeys> {
    let mut k = OwnerKeys::generate(
        KeyId::new("owner-1").expect("kid"),
        KeyId::new("client-data-1").expect("kid"),
        KeyEpoch(1),
    )
    .expect("keys");
    k.save(dir.join("owner.keys")).expect("save");
    Arc::new(OwnerKeys::load(dir.join("owner.keys")).expect("load"))
}

// ---------------------------------------------------------------------------------------------
// Destination CKKS encryption with the fake backend
// ---------------------------------------------------------------------------------------------

pub struct FakeEncryptor(pub Arc<FakeBackend>);

#[async_trait]
impl CkksEncrypt for FakeEncryptor {
    async fn encrypt_for(
        &self,
        manifest: &SecurityManifest,
        vectors: &[Vec<f32>],
    ) -> Result<Vec<CkksCiphertextWire>, sec_protocol::SecError> {
        let digest = self.0.info().context_digest;
        let prepared: Vec<Vec<f64>> = vectors
            .iter()
            .map(|v| {
                let x: Vec<f64> = v.iter().map(|f| f64::from(*f)).collect();
                if manifest.distance == Distance::Cosine {
                    let n = x.iter().map(|f| f * f).sum::<f64>().sqrt();
                    x.iter().map(|f| f / n).collect()
                } else {
                    x
                }
            })
            .collect();
        Ok(self
            .0
            .encrypt(&prepared)
            .await?
            .into_iter()
            .map(|ciphertext| CkksCiphertextWire {
                context_digest: digest,
                ciphertext,
            })
            .collect())
    }
}

// ---------------------------------------------------------------------------------------------
// Service harness
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct QdrantEnv {
    pub url: String,
    pub api_key: Option<String>,
}

/// `SEC_TEST_QDRANT_URL` (+ `SEC_TEST_QDRANT_API_KEY`); `None` prints `skipped` unless
/// `SEC_REQUIRE_QDRANT=1`.
pub fn qdrant_env() -> Option<QdrantEnv> {
    let url = std::env::var("SEC_TEST_QDRANT_URL")
        .ok()
        .filter(|u| !u.is_empty());
    match url {
        Some(url) => Some(QdrantEnv {
            url,
            api_key: std::env::var("SEC_TEST_QDRANT_API_KEY").ok(),
        }),
        None => {
            assert!(
                std::env::var("SEC_REQUIRE_QDRANT").map_or(true, |v| v != "1"),
                "SEC_REQUIRE_QDRANT=1 but SEC_TEST_QDRANT_URL is not set"
            );
            println!("skipped: managed search check (SEC_TEST_QDRANT_URL is not set)");
            None
        }
    }
}

impl QdrantEnv {
    /// Qdrant collections whose name mentions the destination collection id.
    pub async fn projections_of(&self, id: &str) -> Vec<String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let mut req = http.get(format!("{}/collections", self.url.trim_end_matches('/')));
        if let Some(k) = &self.api_key {
            req = req.header("api-key", k);
        }
        let v: Value = req.send().await.expect("list").json().await.expect("json");
        let needle = id.replace('-', "");
        v["result"]["collections"]
            .as_array()
            .expect("collections")
            .iter()
            .filter_map(|c| c["name"].as_str().map(str::to_owned))
            .filter(|n| n.contains(id) || n.replace('-', "").contains(&needle))
            .collect()
    }

    pub async fn wait_dropped(&self, id: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let left = self.projections_of(id).await;
            if left.is_empty() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "projections were not dropped: {left:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

pub struct Harness {
    pub state: Arc<AppState>,
    pub base: String,
    pub dir: tempfile::TempDir,
    authority_seed: [u8; 32],
    server: tokio::task::JoinHandle<()>,
}

fn toml_str(p: &Path) -> String {
    format!("{:?}", p.display().to_string())
}

impl Harness {
    pub async fn start(fake: Option<Arc<FakeBackend>>, qdrant: Option<&QdrantEnv>) -> Harness {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed: [u8; 32] = random();
        write_secret(
            &dir.path().join("authority.key"),
            hex::encode(seed).as_bytes(),
        );
        write_secret(
            &dir.path().join("managed-1.key"),
            hex::encode(random::<32>()).as_bytes(),
        );
        let all = Permission::ALL
            .iter()
            .map(|p| format!("{:?}", p.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let mut t = format!(
            r#"dev_mode = true
nonce_floor_path = {floor}

[listen]
rest = "127.0.0.1:0"

[database]
backend = "mem"

[authority]
key_id = "authority-1"
signing_key_file = {auth}

[audit]
path = {audit}

[limits]
max_request_bytes = 16777216
small_request_bytes = 65536
global_concurrency = 64

[projector]
poll_interval_ms = 50

[[auth.tokens]]
token_sha256 = "{a}"
tenant_id = "{TENANT}"
subject = "migration-owner"
permissions = [{all}]

[[managed_keys]]
key_id = "{MANAGED_KEY}"
key_epoch = 1
file = {mk}
"#,
            floor = toml_str(&dir.path().join("nonce.floor")),
            auth = toml_str(&dir.path().join("authority.key")),
            audit = toml_str(&dir.path().join("audit.log")),
            a = sec_service::auth::token_hash_hex(TOKEN),
            mk = toml_str(&dir.path().join("managed-1.key")),
        );
        if let Some(q) = qdrant {
            t.push_str(&format!("\n[qdrant]\nurl = {:?}\n", q.url));
            if let Some(k) = &q.api_key {
                let p = dir.path().join("qdrant.key");
                write_secret(&p, k.as_bytes());
                t.push_str(&format!("api_key_file = {}\n", toml_str(&p)));
            }
        }
        t.push_str(&format!(
            "\n[ckks]\nallow_fake = {}\nworkers = 2\n",
            fake.is_some()
        ));
        let config = Config::from_toml_str(&t).expect("test config");
        let mut b = ServiceBuilder::new(config)
            .with_store(Arc::new(MemStore::new(StoreConfig::default())) as Arc<dyn StateStore>);
        if let Some(f) = fake {
            b = b.with_ckks_backend(f as Arc<dyn CkksBackend>);
        }
        let state = b.build().await.expect("build service");
        let (addr, server) =
            sec_service::rest::spawn(state.clone(), "127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("bind");
        Harness {
            state,
            base: format!("http://{addr}"),
            dir,
            authority_seed: seed,
            server,
        }
    }

    pub fn authority(&self) -> SigningKeyRef {
        SigningKey::from_seed(&self.authority_seed)
            .expect("seed")
            .key_ref(KeyId::new("authority-1").expect("kid"))
    }

    pub fn client(&self) -> SecClient {
        SecClient::builder(&self.base)
            .bearer_token(TOKEN)
            .authority_key(self.authority())
            .no_proxy()
            .timeout(Duration::from_secs(60))
            .build()
            .expect("client")
    }

    pub fn stop(self) {
        self.server.abort();
        self.state.shutdown();
    }
}
