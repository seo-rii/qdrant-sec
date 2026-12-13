//! Private ANN collection fixtures.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sec_client::private::{PrivateCollection, PrivateCollectionConfig, PrivateRecord};
use sec_client::{
    ManifestBuilder, OwnerKeys, PrivateParamsBuilder, RetryPolicy, SecClient, fit_private_limits,
};
use sec_protocol::ids::{CollectionId, DisplayName, KeyEpoch, KeyId};
use sec_protocol::manifest::{Limits, SignedManifest};
use sec_protocol::profile::Distance;

use super::{Harness, lid, tenant, vectors};

pub const DIM: u32 = 8;
pub const N: usize = 24;

pub struct PrivateFixture {
    pub keys: Arc<OwnerKeys>,
    pub manifest: SignedManifest,
    pub collection_id: CollectionId,
    pub data: Vec<(String, Vec<f32>)>,
    pub key_dir: tempfile::TempDir,
    pub state_root: tempfile::TempDir,
}

impl PrivateFixture {
    /// Owner keys (saved `0600`) and an owner-signed private manifest with client payloads.
    pub fn new(ids_hidden: bool) -> PrivateFixture {
        Self::build(ids_hidden, None)
    }

    /// Like [`Self::new`], with `private_writeback_bytes` set to `(hnsw, result)` buckets,
    /// below a search's writeback (searches fail with `LIMIT_EXCEEDED` after their reads).
    pub fn with_writeback_buckets(hnsw: usize, result: usize) -> PrivateFixture {
        Self::build(false, Some((hnsw, result)))
    }

    fn build(ids_hidden: bool, writeback: Option<(usize, usize)>) -> PrivateFixture {
        let key_dir = tempfile::tempdir().expect("key dir");
        let mut k = OwnerKeys::generate(
            KeyId::new("owner-1").expect("kid"),
            KeyId::new("private-data-1").expect("kid"),
            KeyEpoch(1),
        )
        .expect("keys");
        k.save(key_dir.path().join("owner.keys")).expect("save");
        let keys = Arc::new(OwnerKeys::load(key_dir.path().join("owner.keys")).expect("load"));
        let params = PrivateParamsBuilder::new(64, DIM)
            .max_logical_id_bytes(16)
            .max_payload_bytes(32)
            .key_id_bytes("private-data-1".len())
            .budget(2, 12, 4)
            .fixed_result_k(5)
            .build()
            .expect("params");
        let mut builder = ManifestBuilder::new(
            tenant(),
            DisplayName::new("sdk-private").expect("name"),
            DIM,
            Distance::Cosine,
        );
        if let Some((h, r)) = writeback {
            let len = |o: &sec_protocol::manifest::OramParams| {
                sec_crypto::envelope::bucket_ciphertext_len(o.bucket_size, o.block_size_bytes)
                    .expect("bucket length")
            };
            let mut limits = fit_private_limits(Limits::default(), &params).expect("limits");
            limits.private_writeback_bytes =
                u32::try_from(h * len(&params.hnsw_oram) + r * len(&params.result_oram))
                    .expect("limit");
            builder = builder.limits(limits);
        }
        let manifest = builder
            .private_ann(&keys, ids_hidden, params, true)
            .expect("manifest");
        let data = vectors(N, DIM as usize, 99)
            .into_iter()
            .enumerate()
            .map(|(i, v)| (format!("p{i}"), v))
            .collect();
        PrivateFixture {
            collection_id: manifest.manifest.collection_id,
            keys,
            manifest,
            data,
            key_dir,
            state_root: tempfile::tempdir().expect("state root"),
        }
    }

    pub fn records(&self) -> Vec<PrivateRecord> {
        self.data
            .iter()
            .map(|(id, v)| PrivateRecord {
                logical_id: lid(id),
                vector: v.clone(),
                payload: Some(payload_of(id)),
            })
            .collect()
    }

    pub fn state_dir(&self, name: &str) -> PathBuf {
        self.state_root.path().join(name)
    }

    pub fn config(&self, dir: &Path, ttl_ms: u64) -> PrivateCollectionConfig {
        let mut c = PrivateCollectionConfig::new(dir);
        c.session_ttl_ms = ttl_ms;
        c
    }

    /// Create the collection and bulk-build it (state in `state_dir("main")`).
    pub async fn create_and_build(&self, client: SecClient, ttl_ms: u64) -> PrivateCollection {
        let mut pc = PrivateCollection::create(
            client,
            self.keys.clone(),
            self.manifest.clone(),
            self.config(&self.state_dir("main"), ttl_ms),
        )
        .await
        .expect("create private collection");
        let receipt = pc.bulk_build(self.records()).await.expect("bulk build");
        assert_eq!(receipt.receipt.access_revision, 1);
        assert_eq!(receipt.receipt.data_generation, 1);
        pc
    }

    pub async fn open(
        &self,
        h: &Harness,
        base: &str,
        retry: RetryPolicy,
        dir: &Path,
        ttl_ms: u64,
    ) -> sec_client::Result<PrivateCollection> {
        PrivateCollection::open(
            h.client_at(base, retry),
            self.keys.clone(),
            self.collection_id,
            self.config(dir, ttl_ms),
        )
        .await
    }

    pub fn vector(&self, i: usize) -> Vec<f32> {
        self.data[i].1.clone()
    }
}

pub fn payload_of(id: &str) -> Vec<u8> {
    format!("payload:{id}").into_bytes()
}

/// The service's current access revision of the collection.
pub async fn server_revision(client: &SecClient, id: &CollectionId) -> u64 {
    client
        .get_collection(id)
        .await
        .expect("collection")
        .head
        .head
        .access_revision
}

/// Recursive copy of a state directory (simulates restoring an old backup).
pub fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("read dir") {
        let e = e.expect("entry");
        let t = to.join(e.file_name());
        if e.file_type().expect("type").is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), &t).expect("copy");
        }
    }
}
