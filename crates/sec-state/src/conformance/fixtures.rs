//! Deterministic fixtures for the conformance suite: signers, manifests, record writes and a
//! minimal private-index "client" that plans bulk loads and search commits from its own model
//! of the committed trees (independent of the store's root recomputation).

use std::collections::BTreeMap;

use sec_crypto::merkle;
use sec_crypto::sign::{self, SigningKey};
use sec_protocol::head::{RootEntry, SignedStateHead, StateHead};
use sec_protocol::ids::{
    CollectionId, DisplayName, FenceToken, FieldPath, IncarnationId, IndexName, KeyEpoch, KeyId,
    LogicalId, RequestId, SessionId, TenantId,
};
use sec_protocol::manifest::{
    AuthorityRef, HnswParams, Limits, OramParams, PrivateIndexParams, PublicField, SearchBudget,
    SecurityManifest, Signature, SignedManifest, SigningKeyRef,
};
use sec_protocol::profile::{
    Distance, Operation, PayloadProtection, Profile, PublicFieldKind, ResultPrivacy,
};
use sec_protocol::request::{Receipt, SignedReceipt};
use sec_protocol::wire::{
    BucketWire, IndexedBucket, PrivateCommitBinding, PublicValue, RecordedWindow,
    SealedEnvelopeWire, SessionGrant, SessionKind, SignedSessionGrant, read_transcript_digest,
    window_digest, writeback_digest,
};
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};

use crate::StateStore;
use crate::layout::{IndexLayout, index_layouts};
use crate::types::*;

/// Base of the injected clock.
pub const T0: u64 = 1_700_000_000_000;
/// One minute.
pub const MIN: u64 = 60_000;
/// Request expiry used by record writes.
pub const FAR: u64 = T0 + 365 * 24 * 3600 * 1000;

/// Assert that `r` failed with `code`.
#[track_caller]
pub fn expect_code<T: std::fmt::Debug>(r: Result<T, SecError>, code: ErrorCode, what: &str) {
    match r {
        Ok(v) => panic!("{what}: expected {code:?}, got Ok({v:?})"),
        Err(e) => assert_eq!(e.code, code, "{what}: unexpected error {e:?}"),
    }
}

/// Unwrap a store result with context.
#[track_caller]
pub fn ok<T>(r: Result<T, SecError>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: unexpected error {e:?}"),
    }
}

pub fn tenant() -> TenantId {
    TenantId::new("tenant-a").expect("tenant id")
}

pub fn rid(s: &str) -> RequestId {
    RequestId::new(s).expect("request id")
}

pub fn lid(s: &str) -> LogicalId {
    LogicalId::new(s).expect("logical id")
}

pub fn idx(s: &str) -> IndexName {
    IndexName::new(s).expect("index name")
}

pub fn kid(s: &str) -> KeyId {
    KeyId::new(s).expect("key id")
}

/// Deterministic test digest.
pub fn dg(tag: &str) -> Digest32 {
    sha256(tag.as_bytes())
}

// ---------------------------------------------------------------------------------------------
// Signers
// ---------------------------------------------------------------------------------------------

/// Service authority signer (deterministic Ed25519 test key).
pub struct TestSigner {
    key: SigningKey,
    key_id: KeyId,
}

impl TestSigner {
    pub fn service() -> TestSigner {
        TestSigner {
            key: SigningKey::from_seed(&[0x51; 32]).expect("seed"),
            key_id: kid("service/test-v1"),
        }
    }

    pub fn key_ref(&self) -> SigningKeyRef {
        self.key.key_ref(self.key_id.clone())
    }

    /// Service signature over a manifest (managed key rotation).
    pub fn sign_manifest(&self, manifest: SecurityManifest) -> SignedManifest {
        let signature = sign::sign_manifest(&self.key, &self.key_id, &manifest);
        SignedManifest {
            manifest,
            signature,
        }
    }

    /// Service signature over a session grant (recovery bindings reference its digest).
    pub fn sign_grant(&self, grant: SessionGrant) -> SignedSessionGrant {
        sign::sign_session_grant(&self.key, &self.key_id, grant)
    }
}

impl ReceiptSigner for TestSigner {
    fn sign_receipt(&self, receipt: Receipt) -> StoreResult<SignedReceipt> {
        Ok(sign::sign_receipt(&self.key, &self.key_id, receipt))
    }

    fn sign_head(&self, head: &StateHead) -> StoreResult<Signature> {
        Ok(sign::sign_head(&self.key, &self.key_id, head))
    }
}

/// Owner key of private collections.
pub struct OwnerKey {
    pub key: SigningKey,
    pub key_id: KeyId,
}

impl OwnerKey {
    pub fn new() -> OwnerKey {
        OwnerKey {
            key: SigningKey::from_seed(&[0x0A; 32]).expect("seed"),
            key_id: kid("tenant-a/owner-v1"),
        }
    }

    /// A second, unregistered owner key (forgeries).
    pub fn other() -> OwnerKey {
        OwnerKey {
            key: SigningKey::from_seed(&[0x0B; 32]).expect("seed"),
            key_id: kid("tenant-a/owner-v1"),
        }
    }

    pub fn key_ref(&self) -> SigningKeyRef {
        self.key.key_ref(self.key_id.clone())
    }
}

impl Default for OwnerKey {
    fn default() -> Self {
        OwnerKey::new()
    }
}

// ---------------------------------------------------------------------------------------------
// Managed-payload collections
// ---------------------------------------------------------------------------------------------

pub fn managed_manifest(signer: &TestSigner, collection: CollectionId) -> SignedManifest {
    let manifest = SecurityManifest {
        schema_version: 2,
        tenant_id: tenant(),
        collection_id: collection,
        incarnation_id: IncarnationId::new_random(),
        display_name: DisplayName::new("managed").expect("name"),
        profile: Profile::ManagedPayload,
        dimension: 2,
        distance: Distance::Cosine,
        context_digest: None,
        key_id: kid("tenant-a/managed-dek"),
        key_epoch: KeyEpoch(1),
        owner_signing_keys: Vec::new(),
        authority: AuthorityRef::Service {
            key: signer.key_ref(),
        },
        limits: Limits {
            max_batch_records: 8,
            ..Limits::default()
        },
        result_privacy: ResultPrivacy::IdsVisible,
        payload_protection: PayloadProtection::ManagedAead,
        public_fields: vec![PublicField {
            path: FieldPath::new("lang").expect("path"),
            kind: PublicFieldKind::Keyword,
        }],
        ckks: None,
        private_index: None,
    };
    manifest
        .validate()
        .expect("managed fixture manifest is valid");
    let signature = sign::sign_manifest(&signer.key, &signer.key_id, &manifest);
    SignedManifest {
        manifest,
        signature,
    }
}

/// A managed-payload collection and helpers to build record writes.
pub struct ManagedFixture {
    pub tenant: TenantId,
    pub collection: CollectionId,
    pub manifest: SignedManifest,
    pub signer: TestSigner,
}

impl ManagedFixture {
    pub fn new() -> ManagedFixture {
        let signer = TestSigner::service();
        let collection = CollectionId::new_random();
        ManagedFixture {
            tenant: tenant(),
            collection,
            manifest: managed_manifest(&signer, collection),
            signer,
        }
    }

    pub fn create_input(&self) -> CreateCollectionInput {
        let m = &self.manifest.manifest;
        let head = StateHead::genesis(m.collection_id, m.incarnation_id, m.manifest_digest());
        let signature = sign::sign_head(&self.signer.key, &self.signer.key_id, &head);
        CreateCollectionInput {
            manifest: self.manifest.clone(),
            genesis_head: SignedStateHead { head, signature },
            now_ms: T0,
            origin_request_id: None,
        }
    }

    pub async fn create(store: &dyn StateStore) -> ManagedFixture {
        let fx = ManagedFixture::new();
        ok(
            store.create_collection(fx.create_input()).await,
            "create managed",
        );
        fx
    }

    /// Record content whose public field and sealed body are derived from `value`.
    pub fn content(&self, value: &str) -> RecordContent {
        let m = &self.manifest.manifest;
        let mut public = BTreeMap::new();
        public.insert(
            FieldPath::new("lang").expect("path"),
            PublicValue::Keyword(value.to_owned()),
        );
        let mut sealed = BTreeMap::new();
        sealed.insert(
            FieldPath::new("body").expect("path"),
            SealedEnvelopeWire {
                version: 1,
                key_id: m.key_id.clone(),
                key_epoch: m.key_epoch,
                writer_epoch: 1,
                nonce: sha256(value.as_bytes()).0[..12].to_vec(),
                ciphertext: [value.as_bytes(), &[0xEE; 16]].concat(),
            },
        );
        RecordContent {
            public,
            vector: Some(vec![1.0, value.len() as f32]),
            sealed,
            ..RecordContent::default()
        }
    }

    /// Write `(id, value)` pairs.
    pub fn put(
        &self,
        request: &str,
        expected_revision: Option<u64>,
        recs: &[(&str, &str)],
        now_ms: u64,
    ) -> WriteOp {
        let mutations: Vec<RecordMutation> = recs
            .iter()
            .map(|(id, v)| RecordMutation::Put {
                logical_id: lid(id),
                content: self.content(v),
            })
            .collect();
        WriteOp {
            nonce: None,
            tenant_id: self.tenant.clone(),
            collection_id: self.collection,
            request_id: rid(request),
            request_digest: dg(&format!("put|{request}|{expected_revision:?}|{recs:?}")),
            operation: Operation::WriteRecords,
            expected_revision,
            manifest_digest: None,
            expires_at_ms: FAR,
            mutations,
            now_ms,
        }
    }

    pub fn delete(
        &self,
        request: &str,
        expected_revision: Option<u64>,
        ids: &[&str],
        now_ms: u64,
    ) -> WriteOp {
        crate::delete_op(
            self.tenant.clone(),
            self.collection,
            rid(request),
            dg(&format!("delete|{request}|{expected_revision:?}|{ids:?}")),
            expected_revision,
            FAR,
            ids.iter().map(|i| lid(i)).collect(),
            now_ms,
        )
    }

    /// `(id, lang value)` of a scan page.
    pub fn summary(records: &[StoredRecord]) -> Vec<(String, String)> {
        records
            .iter()
            .map(|r| {
                let v = match r.content.public.values().next() {
                    Some(PublicValue::Keyword(s)) => s.clone(),
                    other => format!("{other:?}"),
                };
                (r.logical_id.as_str().to_owned(), v)
            })
            .collect()
    }
}

impl Default for ManagedFixture {
    fn default() -> Self {
        ManagedFixture::new()
    }
}

// ---------------------------------------------------------------------------------------------
// Private collections
// ---------------------------------------------------------------------------------------------

/// Small private manifest: two height-2 trees (4 leaves, 7 buckets), transcript of three
/// windows (`hnsw`, `hnsw`, `result`) with two leaves each.
pub fn private_manifest(owner: &OwnerKey, collection: CollectionId) -> SignedManifest {
    let oram = OramParams {
        tree_height: 2,
        bucket_size: 2,
        block_size_bytes: 16,
    };
    let manifest = SecurityManifest {
        schema_version: 2,
        tenant_id: tenant(),
        collection_id: collection,
        incarnation_id: IncarnationId::new_random(),
        display_name: DisplayName::new("private").expect("name"),
        profile: Profile::PrivateAnnIdsHidden,
        dimension: 4,
        distance: Distance::Cosine,
        context_digest: None,
        key_id: kid("tenant-a/private-rk"),
        key_epoch: KeyEpoch(1),
        owner_signing_keys: vec![owner.key_ref()],
        authority: AuthorityRef::Owner,
        limits: Limits::default(),
        result_privacy: ResultPrivacy::IdsHidden,
        payload_protection: PayloadProtection::ClientAead,
        public_fields: Vec::new(),
        ckks: None,
        private_index: Some(PrivateIndexParams {
            hnsw: HnswParams {
                m: 2,
                ef_construction: 4,
                ef_search: 4,
                max_layers: 2,
                fixed_neighbor_slots: 2,
            },
            hnsw_oram: oram.clone(),
            result_oram: oram,
            capacity: 4,
            budget: SearchBudget {
                upper_rounds: 0,
                base_rounds: 2,
                paths_per_round: 2,
                result_rounds: 1,
                result_paths_per_round: 2,
                fixed_result_k: 2,
            },
        }),
    };
    manifest
        .validate()
        .expect("private fixture manifest is valid");
    let signature = sign::sign_manifest(&owner.key, &owner.key_id, &manifest);
    SignedManifest {
        manifest,
        signature,
    }
}

/// Committed bucket contents per index (the client's model of the trees).
pub type Model = BTreeMap<IndexName, BTreeMap<u64, BucketWire>>;

/// A commit the client intends to submit. Fields can be tampered before
/// [`PrivateFixture::commit_input`] signs them.
#[derive(Debug, Clone)]
pub struct PlannedCommit {
    pub binding: PrivateCommitBinding,
    pub buckets: Vec<IndexedBucket>,
    pub new_model: Model,
    pub new_head: StateHead,
}

/// A private collection plus a client model of its committed head.
pub struct PrivateFixture {
    pub tenant: TenantId,
    pub collection: CollectionId,
    pub manifest: SignedManifest,
    pub owner: OwnerKey,
    pub signer: TestSigner,
    pub layouts: Vec<IndexLayout>,
    pub model: Model,
    pub head: StateHead,
}

/// Fixed window schedule: `(index, leaves)` of window `seq`.
pub fn window_plan(seq: u32) -> (IndexName, Vec<u64>) {
    match seq {
        0 => (idx("hnsw"), vec![0, 1]),
        1 => (idx("hnsw"), vec![3, 2]),
        _ => (idx("result"), vec![1, 2]),
    }
}

/// Number of windows of the fixture budget.
pub const WINDOWS: u32 = 3;

impl PrivateFixture {
    pub fn new() -> PrivateFixture {
        let owner = OwnerKey::new();
        let collection = CollectionId::new_random();
        let manifest = private_manifest(&owner, collection);
        let m = &manifest.manifest;
        let head = StateHead::genesis(m.collection_id, m.incarnation_id, m.manifest_digest());
        PrivateFixture {
            tenant: tenant(),
            collection,
            layouts: index_layouts(m).expect("layouts"),
            manifest,
            owner,
            signer: TestSigner::service(),
            model: Model::new(),
            head,
        }
    }

    pub fn create_input(&self) -> CreateCollectionInput {
        let signature = sign::sign_head(&self.owner.key, &self.owner.key_id, &self.head);
        CreateCollectionInput {
            manifest: self.manifest.clone(),
            genesis_head: SignedStateHead {
                head: self.head.clone(),
                signature,
            },
            now_ms: T0,
            origin_request_id: None,
        }
    }

    pub async fn create(store: &dyn StateStore) -> PrivateFixture {
        let fx = PrivateFixture::new();
        ok(
            store.create_collection(fx.create_input()).await,
            "create private",
        );
        fx
    }

    /// Create and bulk-load (genesis via inline buckets, acknowledged).
    pub async fn loaded(store: &dyn StateStore) -> PrivateFixture {
        let mut fx = PrivateFixture::create(store).await;
        let grant = fx.open(store, SessionKind::Genesis, T0).await;
        let pc = fx.plan_genesis(&grant, "genesis", 1);
        let input = fx.commit_input(&pc, true, T0 + 1);
        let digest = input.request_digest;
        ok(
            store.commit_private(input, &fx.signer).await,
            "genesis commit",
        );
        fx.apply(&pc);
        ok(
            store
                .ack_operation(
                    &fx.tenant,
                    &fx.collection,
                    &digest,
                    Some(pc.binding.checkpoint_commitment),
                    T0 + 2,
                )
                .await,
            "ack genesis",
        );
        fx
    }

    pub fn layout(&self, index: &IndexName) -> &IndexLayout {
        self.layouts
            .iter()
            .find(|l| &l.index == index)
            .expect("layout")
    }

    pub async fn open(
        &self,
        store: &dyn StateStore,
        kind: SessionKind,
        now_ms: u64,
    ) -> SessionGrant {
        let g = ok(
            store.open_session(self.open_input(kind, now_ms)).await,
            "open session",
        );
        // Like the service: a recovery grant is recorded before it is handed out.
        if matches!(g.kind, SessionKind::Recovery { .. }) {
            ok(
                store
                    .set_session_grant_digest(
                        &self.tenant,
                        &self.collection,
                        &g.session_id,
                        self.grant_digest(&g),
                    )
                    .await,
                "record grant digest",
            );
        }
        g
    }

    /// Digest of the grant as the service signs it.
    pub fn grant_digest(&self, g: &SessionGrant) -> Digest32 {
        sec_crypto::sign::signed_session_grant_digest(&self.signer.sign_grant(g.clone()))
    }

    pub fn open_input(&self, kind: SessionKind, now_ms: u64) -> OpenSessionInput {
        OpenSessionInput {
            tenant_id: self.tenant.clone(),
            collection_id: self.collection,
            kind,
            owner_key_id: self.owner.key_id.clone(),
            ttl_ms: 10 * MIN,
            now_ms,
            request_id: None,
            expected_baseline: None,
            owner_request: None,
        }
    }

    pub fn window_input(
        &self,
        session: SessionId,
        fence: FenceToken,
        seq: u32,
        now_ms: u64,
    ) -> RecordWindowInput {
        let (index, leaves) = window_plan(seq);
        RecordWindowInput {
            tenant_id: self.tenant.clone(),
            collection_id: self.collection,
            session_id: session,
            fence,
            seq,
            index,
            leaves,
            now_ms,
        }
    }

    /// Record windows `seqs` of the fixed schedule under `grant`.
    pub async fn record(
        &self,
        store: &dyn StateStore,
        grant: &SessionGrant,
        seqs: std::ops::Range<u32>,
        now_ms: u64,
    ) -> Vec<RecordedWindow> {
        let mut out = Vec::new();
        for seq in seqs {
            let r = ok(
                store
                    .record_read_window(self.window_input(
                        grant.session_id,
                        grant.fence,
                        seq,
                        now_ms,
                    ))
                    .await,
                "record window",
            );
            out.push(r.window);
        }
        out
    }

    /// The expected recorded window of `seq` for `session`.
    pub fn expected_window(&self, session: SessionId, seq: u32) -> RecordedWindow {
        let (index, leaves) = window_plan(seq);
        RecordedWindow {
            seq,
            window_digest: window_digest(&self.collection, &session, seq, &index, &leaves),
            index,
            leaves,
        }
    }

    fn ciphertext(&self, index: &IndexName, id: u64, rev: u64, salt: u8) -> Vec<u8> {
        let len = self.layout(index).bucket_ciphertext_len;
        let seed = sha256(format!("{}|{id}|{rev}|{salt}", index.as_str()).as_bytes());
        seed.0.iter().copied().cycle().take(len).collect()
    }

    fn bucket(&self, index: &IndexName, id: u64, rev: u64, salt: u8) -> BucketWire {
        BucketWire {
            bucket_id: id,
            write_revision: rev,
            ciphertext: self.ciphertext(index, id, rev, salt),
        }
    }

    fn roots(&self, model: &Model) -> Vec<RootEntry> {
        self.layouts
            .iter()
            .map(|l| {
                let buckets: Vec<BucketWire> = model
                    .get(&l.index)
                    .map(|m| m.values().cloned().collect())
                    .unwrap_or_default();
                RootEntry {
                    index: l.index.clone(),
                    root: merkle::full_tree(&l.index, l.params.tree_height, &buckets)
                        .expect("full tree")
                        .root,
                }
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_plan(
        &self,
        grant: &SessionGrant,
        request: &str,
        written: Vec<IndexedBucket>,
        new_model: Model,
        transcript: &[Digest32],
        new_data_generation: u64,
        recovery_grant_digest: Option<Digest32>,
        salt: u8,
    ) -> PlannedCommit {
        let new_roots = self.roots(&new_model);
        let entries: Vec<(IndexName, u64, Digest32)> = written
            .iter()
            .map(|b| {
                (
                    b.index.clone(),
                    b.bucket.bucket_id,
                    sha256(&b.bucket.ciphertext),
                )
            })
            .collect();
        let checkpoint = dg(&format!("checkpoint|{request}|{salt}"));
        let binding = PrivateCommitBinding {
            tenant_id: self.tenant.clone(),
            collection_id: self.collection,
            incarnation_id: self.head.incarnation_id,
            request_id: rid(request),
            session_id: grant.session_id,
            kind: grant.kind.clone(),
            lease_generation: grant.lease_generation,
            fence: grant.fence,
            old_access_revision: self.head.access_revision,
            old_root_set: self.head.root_set.clone(),
            new_access_revision: self.head.access_revision + 1,
            new_data_generation,
            new_root_set: new_roots.clone(),
            read_transcript_digest: read_transcript_digest(transcript),
            writeback_digest: writeback_digest(&entries),
            checkpoint_commitment: checkpoint,
            recovery_grant_digest,
        };
        let new_head = StateHead {
            collection_id: self.head.collection_id,
            incarnation_id: self.head.incarnation_id,
            manifest_digest: self.head.manifest_digest,
            data_generation: new_data_generation,
            access_revision: self.head.access_revision + 1,
            root_set: new_roots,
            client_checkpoint_commitment: Some(checkpoint),
            last_request_digest: None,
        };
        PlannedCommit {
            binding,
            buckets: written,
            new_model,
            new_head,
        }
    }

    /// Bulk load: every bucket of every index at write revision 1.
    pub fn plan_genesis(&self, grant: &SessionGrant, request: &str, salt: u8) -> PlannedCommit {
        let mut model = Model::new();
        let mut written = Vec::new();
        for l in &self.layouts {
            let m = model.entry(l.index.clone()).or_default();
            for id in 0..l.params.bucket_count() {
                let b = self.bucket(&l.index, id, 1, salt);
                m.insert(id, b.clone());
                written.push(IndexedBucket {
                    index: l.index.clone(),
                    bucket: b,
                });
            }
        }
        self.finish_plan(grant, request, written, model, &[], 1, None, salt)
    }

    /// Search/recovery commit over `transcript` (windows in seq order): rewrite the union of
    /// the read paths of each index at the next access revision.
    pub fn plan_search(
        &self,
        grant: &SessionGrant,
        request: &str,
        transcript: &[RecordedWindow],
        recovery_grant_digest: Option<Digest32>,
        salt: u8,
    ) -> PlannedCommit {
        let rev = self.head.access_revision + 1;
        let mut model = self.model.clone();
        let mut written = Vec::new();
        for l in &self.layouts {
            let leaves: Vec<u64> = transcript
                .iter()
                .filter(|w| w.index == l.index)
                .flat_map(|w| w.leaves.iter().copied())
                .collect();
            let union = merkle::union_of_paths(&leaves, l.params.tree_height).expect("union");
            let m = model.entry(l.index.clone()).or_default();
            for id in union {
                let b = self.bucket(&l.index, id, rev, salt);
                m.insert(id, b.clone());
                written.push(IndexedBucket {
                    index: l.index.clone(),
                    bucket: b,
                });
            }
        }
        let digests: Vec<Digest32> = transcript.iter().map(|w| w.window_digest).collect();
        self.finish_plan(
            grant,
            request,
            written,
            model,
            &digests,
            self.head.data_generation,
            recovery_grant_digest,
            salt,
        )
    }

    /// Request digest of a planned commit (what the service would compute).
    pub fn request_digest(binding: &PrivateCommitBinding) -> Digest32 {
        sha256(&sign::private_commit_message(binding))
    }

    /// Sign `pc` with the owner key. `inline`: send every bucket inline (otherwise none, they
    /// were staged).
    pub fn commit_input(&self, pc: &PlannedCommit, inline: bool, now_ms: u64) -> CommitInput {
        self.commit_input_signed_by(pc, inline, now_ms, &self.owner)
    }

    pub fn commit_input_signed_by(
        &self,
        pc: &PlannedCommit,
        inline: bool,
        now_ms: u64,
        owner: &OwnerKey,
    ) -> CommitInput {
        let request_digest = Self::request_digest(&pc.binding);
        let mut head = pc.new_head.clone();
        head.last_request_digest = Some(request_digest);
        let head_sig = sign::sign_head(&owner.key, &owner.key_id, &head);
        CommitInput {
            tenant_id: self.tenant.clone(),
            collection_id: self.collection,
            binding_signature: sign::sign_private_commit(&owner.key, &owner.key_id, &pc.binding),
            binding: pc.binding.clone(),
            request_digest,
            new_head: SignedStateHead {
                head,
                signature: head_sig,
            },
            inline_buckets: if inline {
                pc.buckets.clone()
            } else {
                Vec::new()
            },
            now_ms,
        }
    }

    pub fn prepare_input(&self, pc: &PlannedCommit, now_ms: u64) -> PrepareCommitInput {
        PrepareCommitInput {
            tenant_id: self.tenant.clone(),
            collection_id: self.collection,
            session_id: pc.binding.session_id,
            fence: pc.binding.fence,
            request_digest: Self::request_digest(&pc.binding),
            binding: pc.binding.clone(),
            now_ms,
        }
    }

    /// Stage the buckets of `index` from `pc` as one chunk.
    pub fn stage_input(
        &self,
        pc: &PlannedCommit,
        index: &IndexName,
        chunk_seq: u32,
        now_ms: u64,
    ) -> StageInput {
        StageInput {
            tenant_id: self.tenant.clone(),
            collection_id: self.collection,
            session_id: pc.binding.session_id,
            fence: pc.binding.fence,
            index: index.clone(),
            chunk_seq,
            buckets: pc
                .buckets
                .iter()
                .filter(|b| &b.index == index)
                .map(|b| b.bucket.clone())
                .collect(),
            now_ms,
        }
    }

    /// Adopt a committed plan as the client's model.
    pub fn apply(&mut self, pc: &PlannedCommit) {
        self.model = pc.new_model.clone();
        let mut head = pc.new_head.clone();
        head.last_request_digest = Some(Self::request_digest(&pc.binding));
        self.head = head;
    }

    /// Run a complete search session (open, record all windows, commit inline).
    pub async fn search(
        &mut self,
        store: &dyn StateStore,
        request: &str,
        now_ms: u64,
    ) -> SignedReceipt {
        let grant = self.open(store, SessionKind::Search, now_ms).await;
        let windows = self.record(store, &grant, 0..WINDOWS, now_ms).await;
        let pc = self.plan_search(&grant, request, &windows, None, 2);
        let input = self.commit_input(&pc, true, now_ms + 1);
        let receipt = ok(
            store.commit_private(input, &self.signer).await,
            "search commit",
        );
        self.apply(&pc);
        receipt
    }
}

impl Default for PrivateFixture {
    fn default() -> Self {
        PrivateFixture::new()
    }
}
