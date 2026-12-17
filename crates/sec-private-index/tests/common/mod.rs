//! Shared fixtures for the integration tests.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use sec_crypto::SecretKey32;
use sec_crypto::sign::{SigningKey, sign_manifest};
use sec_private_index::client::{BulkRecord, ClientConfig, PrivateIndexClient};
use sec_private_index::testing::FakeServer;
use sec_private_index::{OwnerSecrets, hnsw_index, result_index};
use sec_protocol::ids::{
    CollectionId, DisplayName, IncarnationId, KeyEpoch, KeyId, LogicalId, TenantId,
};
use sec_protocol::manifest::{
    AuthorityRef, HnswParams, Limits, OramParams, PrivateIndexParams, SearchBudget,
    SecurityManifest, SignedManifest,
};
use sec_protocol::profile::{Distance, PayloadProtection, Profile, ResultPrivacy};
use uuid::Uuid;

pub type Client = PrivateIndexClient<Arc<FakeServer>>;

/// Everything a test can vary.
#[derive(Debug, Clone)]
pub struct Params {
    pub n: usize,
    pub dim: u32,
    pub hnsw: HnswParams,
    pub hnsw_oram: OramParams,
    pub result_oram: OramParams,
    pub budget: SearchBudget,
    pub max_stash: u32,
    pub distance: Distance,
    pub ids_hidden: bool,
    /// Manifest `private_writeback_bytes` (default: `Limits::default()`).
    pub writeback_bytes: Option<u32>,
}

impl Params {
    /// Tiny collection for protocol tests (fast in debug builds).
    pub fn small() -> Self {
        Params {
            n: 64,
            dim: 8,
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
            budget: SearchBudget {
                upper_rounds: 2,
                base_rounds: 10,
                paths_per_round: 4,
                result_rounds: 2,
                result_paths_per_round: 3,
                fixed_result_k: 5,
            },
            max_stash: 48,
            distance: Distance::Cosine,
            ids_hidden: true,
            writeback_bytes: None,
        }
    }

    pub fn total_windows(&self) -> u32 {
        self.budget.upper_rounds + self.budget.base_rounds + self.budget.result_rounds
    }
}

pub const TENANT: &str = "tenant-a";
pub const OWNER_SEED: [u8; 32] = [0x11; 32];
pub const SERVICE_SEED: [u8; 32] = [0x22; 32];
pub const MASTER: [u8; 32] = [0x33; 32];

pub fn owner_key_id() -> KeyId {
    KeyId::new("owner/sign-1").unwrap()
}

pub fn service_key_id() -> KeyId {
    KeyId::new("service/authority").unwrap()
}

pub fn secrets() -> OwnerSecrets {
    OwnerSecrets::new(
        SecretKey32::from_bytes(MASTER),
        SigningKey::from_seed(&OWNER_SEED).unwrap(),
        owner_key_id(),
    )
}

pub fn manifest(p: &Params) -> SignedManifest {
    let owner = SigningKey::from_seed(&OWNER_SEED).unwrap();
    let limits = Limits {
        max_stash_blocks: p.max_stash,
        private_window_paths: 64,
        private_rounds: 4096,
        max_top_k: 100,
        private_writeback_bytes: p
            .writeback_bytes
            .unwrap_or(Limits::default().private_writeback_bytes),
        ..Limits::default()
    };
    let m = SecurityManifest {
        schema_version: 2,
        tenant_id: TenantId::new(TENANT).unwrap(),
        collection_id: CollectionId(Uuid::from_u128(0xC0)),
        incarnation_id: IncarnationId(Uuid::from_u128(0x1C)),
        display_name: DisplayName::new("private-docs").unwrap(),
        profile: if p.ids_hidden {
            Profile::PrivateAnnIdsHidden
        } else {
            Profile::PrivateAnnIdsVisible
        },
        dimension: p.dim,
        distance: p.distance,
        context_digest: None,
        key_id: KeyId::new("owner/private-index").unwrap(),
        key_epoch: KeyEpoch(1),
        owner_signing_keys: vec![owner.key_ref(owner_key_id())],
        authority: AuthorityRef::Owner,
        limits,
        result_privacy: if p.ids_hidden {
            ResultPrivacy::IdsHidden
        } else {
            ResultPrivacy::IdsVisible
        },
        payload_protection: PayloadProtection::ClientAead,
        public_fields: vec![],
        ckks: None,
        private_index: Some(PrivateIndexParams {
            hnsw: p.hnsw.clone(),
            hnsw_oram: p.hnsw_oram.clone(),
            result_oram: p.result_oram.clone(),
            capacity: p.n as u32,
            budget: p.budget.clone(),
        }),
    };
    m.validate().expect("test manifest must be valid");
    let signature = sign_manifest(&owner, &owner_key_id(), &m);
    SignedManifest {
        manifest: m,
        signature,
    }
}

pub fn server(p: &Params) -> Arc<FakeServer> {
    Arc::new(
        FakeServer::new(
            TenantId::new(TENANT).unwrap(),
            manifest(p),
            SigningKey::from_seed(&SERVICE_SEED).unwrap(),
            service_key_id(),
        )
        .unwrap(),
    )
}

pub fn config(p: &Params, dir: &Path) -> ClientConfig {
    let service = SigningKey::from_seed(&SERVICE_SEED).unwrap();
    ClientConfig {
        tenant_id: TenantId::new(TENANT).unwrap(),
        manifest: manifest(p),
        service_key: service.key_ref(service_key_id()),
        state_dir: dir.to_path_buf(),
        session_ttl_ms: 60_000,
        stage_chunk_buckets: 256,
        stage_chunk_bytes: 16 << 20,
    }
}

pub fn client(p: &Params, dir: &Path, server: &Arc<FakeServer>) -> Client {
    PrivateIndexClient::open(config(p, dir), secrets(), server.clone()).unwrap()
}

/// Gaussian-mixture corpus: `clusters` centres uniform in `[-1,1]^d`, points = centre +
/// N(0, sigma²) per component (Box–Muller).
pub fn clustered(n: usize, d: usize, clusters: usize, sigma: f64, seed: u64) -> Vec<Vec<f32>> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut unif = move || ((rng.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
    let centres: Vec<Vec<f64>> = (0..clusters)
        .map(|_| (0..d).map(|_| unif() * 2.0 - 1.0).collect())
        .collect();
    let mut gauss = move || {
        let (u1, u2) = (unif(), unif());
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    };
    (0..n)
        .map(|i| {
            let c = &centres[i % clusters];
            c.iter().map(|x| (x + sigma * gauss()) as f32).collect()
        })
        .collect()
}

pub fn records(data: &[Vec<f32>]) -> Vec<BulkRecord> {
    data.iter()
        .enumerate()
        .map(|(i, v)| BulkRecord {
            logical_id: LogicalId::new(format!("doc-{i}")).unwrap(),
            vector: v.clone(),
            payload: (i % 3 == 0).then(|| format!("payload-{i}").into_bytes()),
        })
        .collect()
}

/// Independent plaintext brute-force oracle (cosine or dot), ties by index.
pub fn brute_force(data: &[Vec<f32>], q: &[f32], k: usize, cosine: bool) -> Vec<usize> {
    let norm = |v: &[f32]| v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
    let qn = if cosine { norm(q) } else { 1.0 };
    let mut scored: Vec<(f64, usize)> = data
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let dotp: f64 = v
                .iter()
                .zip(q)
                .map(|(a, b)| f64::from(*a) * f64::from(*b))
                .sum();
            let s = if cosine { dotp / (norm(v) * qn) } else { dotp };
            (s, i)
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().take(k).map(|(_, i)| i).collect()
}

pub fn doc_index(id: &LogicalId) -> usize {
    id.as_str().trim_start_matches("doc-").parse().unwrap()
}

/// Full audit of the server tree against the client's promoted state, plus head agreement.
pub fn audit(p: &Params, c: &Client, s: &FakeServer) {
    let head = s.head();
    let st = c.state().expect("loaded");
    assert_eq!(head.access_revision, st.access_revision);
    assert_eq!(head.data_generation, st.data_generation);
    assert_eq!(head.root_set, st.roots);
    assert_eq!(head.client_checkpoint_commitment, c.checkpoint_commitment());
    c.audit(
        &s.bucket_versions(&hnsw_index()),
        &s.bucket_versions(&result_index()),
    )
    .expect("audit");
    assert!(st.hnsw.stash.len() as u32 <= p.max_stash);
    assert!(st.result.stash.len() as u32 <= p.max_stash);
    assert!(!c.needs_recovery());
    assert!(!s.has_active_session());
}

pub fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Bulk-load a fresh collection.
pub fn loaded(p: &Params, data: &[Vec<f32>], dir: &Path) -> (Arc<FakeServer>, Client) {
    let s = server(p);
    let mut c = client(p, dir, &s);
    rt().block_on(c.bulk_load(records(data), Some([7; 32])))
        .unwrap();
    (s, c)
}

/// Copy the client state directory (simulates a second machine with the same disk image).
pub fn copy_dir(from: &Path, to: &Path) {
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

impl Params {
    /// Recall-sized collection: `n` points of dimension 32.
    pub fn recall(n: usize, hnsw: HnswParams, budget: SearchBudget) -> Self {
        let height = usize::BITS - (n.max(2) - 1).leading_zeros();
        Params {
            n,
            dim: 32,
            hnsw,
            hnsw_oram: OramParams {
                tree_height: height,
                bucket_size: 4,
                block_size_bytes: 512,
            },
            result_oram: OramParams {
                tree_height: height,
                bucket_size: 4,
                block_size_bytes: 64,
            },
            budget,
            max_stash: 96,
            distance: Distance::Cosine,
            ids_hidden: true,
            writeback_bytes: None,
        }
    }

    /// The always-on 1000-point configuration.
    pub fn recall_1000() -> Self {
        Params::recall(
            1000,
            HnswParams {
                m: 8,
                ef_construction: 64,
                ef_search: 48,
                max_layers: 4,
                fixed_neighbor_slots: 16,
            },
            SearchBudget {
                upper_rounds: 4,
                base_rounds: 30,
                paths_per_round: 8,
                result_rounds: 2,
                result_paths_per_round: 5,
                fixed_result_k: 10,
            },
        )
    }
}
