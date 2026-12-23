//! Shared fixtures: one well-formed command per (profile, operation).
// Each test binary uses a different subset of the helpers.
#![allow(dead_code)]

use std::collections::BTreeMap;

use sec_crypto::envelope::bucket_ciphertext_len;
use sec_crypto::sign::{
    CkksQueryAuthorization, RecordScope, SigningKey, sign_ckks_query, sign_head, sign_manifest,
    sign_private_abandon, sign_private_commit, sign_private_open, sign_record,
};
use sec_policy::{CollectionContext, Command, ExecutionPlan, PolicyConfig, Principal};
use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::head::{RootEntry, SignedStateHead, StateHead};
use sec_protocol::ids::{
    CollectionId, DisplayName, FenceToken, FieldPath, IncarnationId, IndexName, KeyEpoch, KeyId,
    LogicalId, RequestId, RequestNonce, SessionId, TenantId,
};
use sec_protocol::manifest::{
    AuthorityRef, CkksPacking, CkksProfileRef, HnswParams, Limits, OramParams, PrivateIndexParams,
    PublicField, SearchBudget, SecurityManifest, SignedManifest,
};
use sec_protocol::profile::{
    Distance, Operation, PayloadProtection, Permission, Profile, PublicFieldKind, ResultPrivacy,
};
use sec_protocol::request::RequestMeta;
use sec_protocol::wire::{
    AbortSessionRequest, AckRequest, BucketWire, CkksCiphertextWire, CkksProfileInfo,
    CollectionStatus, CreateCollectionRequest, CreateExportRequest, DeleteRecordsRequest,
    GetRecordsRequest, ImportRequest, IndexedBucket, OpenSessionRequest, PrivateCommitBinding,
    PrivateCommitRequest, PublicValue, ReadWindowRequest, RecordWrite, SealedEnvelopeWire,
    SearchBatchRequest, SearchQuery, SearchRequest, SessionKind, StageBucketsRequest,
    WriteRecordsRequest,
};
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};
use uuid::Uuid;

pub const NOW: u64 = 1_700_000_000_000;
/// Expiry of the owner open/abandon authorizations the fixtures sign.
pub const OWNER_EXPIRY: u64 = NOW + 60_000;
pub const CKKS_NAME: &str = "ckks-v2-n8192-d2-s50";
pub const CTX: Digest32 = Digest32([0x42; 32]);
/// The owner's own context of client_ckks_storage fixtures (no configured worker has it).
pub const CLIENT_CTX: Digest32 = Digest32([0x45; 32]);
pub const COLLECTION: u128 = 0x1000;
pub const NEW_COLLECTION: u128 = 0x2000;
pub const SESSION: u128 = 0x5000;

pub fn kid(s: &str) -> KeyId {
    KeyId::new(s).unwrap()
}
pub fn fp(s: &str) -> FieldPath {
    FieldPath::new(s).unwrap()
}
pub fn lid(s: &str) -> LogicalId {
    LogicalId::new(s).unwrap()
}
pub fn rid(s: &str) -> RequestId {
    RequestId::new(s).unwrap()
}
pub fn idx(s: &str) -> IndexName {
    IndexName::new(s).unwrap()
}
pub fn d(n: u8) -> Digest32 {
    Digest32([n; 32])
}
pub fn tenant() -> TenantId {
    TenantId::new("tenant-a").unwrap()
}
pub fn other_tenant() -> TenantId {
    TenantId::new("tenant-b").unwrap()
}
pub fn owner_key() -> SigningKey {
    SigningKey::from_seed(&[7; 32]).unwrap()
}
pub fn other_key() -> SigningKey {
    SigningKey::from_seed(&[8; 32]).unwrap()
}
pub fn service_key() -> SigningKey {
    SigningKey::from_seed(&[9; 32]).unwrap()
}
pub fn owner_id() -> KeyId {
    kid("owner-1")
}
pub fn service_id() -> KeyId {
    kid("service-1")
}
pub fn collection_id(n: u128) -> CollectionId {
    CollectionId(Uuid::from_u128(n))
}
pub fn session_id() -> SessionId {
    SessionId(Uuid::from_u128(SESSION))
}

pub fn cfg() -> PolicyConfig {
    let mut cfg = PolicyConfig::new(NOW, service_key().key_ref(service_id()));
    cfg.ckks_profiles = vec![CkksProfileInfo {
        profile_name: CKKS_NAME.into(),
        context_digest: CTX,
        ring_dimension: 8192,
        slots: 4096,
        max_dimension: 4096,
        security_level_bits: 128,
        distances: vec![Distance::Dot, Distance::Cosine],
        real_backend: true,
    }];
    cfg
}

pub fn principal() -> Principal {
    Principal::new("test-token", tenant(), Permission::ALL.iter().copied())
}

pub fn principal_with(perms: &[Permission]) -> Principal {
    Principal::new("test-token", tenant(), perms.iter().copied())
}

pub fn private_params() -> PrivateIndexParams {
    PrivateIndexParams {
        hnsw: HnswParams {
            m: 4,
            ef_construction: 16,
            ef_search: 8,
            max_layers: 2,
            fixed_neighbor_slots: 8,
        },
        hnsw_oram: OramParams {
            tree_height: 3,
            bucket_size: 4,
            block_size_bytes: 64,
        },
        result_oram: OramParams {
            tree_height: 2,
            bucket_size: 4,
            block_size_bytes: 32,
        },
        capacity: 8,
        budget: SearchBudget {
            upper_rounds: 1,
            base_rounds: 2,
            paths_per_round: 2,
            result_rounds: 1,
            result_paths_per_round: 3,
            fixed_result_k: 2,
        },
    }
}

pub fn public_fields() -> Vec<PublicField> {
    vec![
        PublicField {
            path: fp("category"),
            kind: PublicFieldKind::Keyword,
        },
        PublicField {
            path: fp("year"),
            kind: PublicFieldKind::Integer,
        },
        PublicField {
            path: fp("score"),
            kind: PublicFieldKind::Float,
        },
        PublicField {
            path: fp("flag"),
            kind: PublicFieldKind::Bool,
        },
        PublicField {
            path: fp("meta.lang"),
            kind: PublicFieldKind::Keyword,
        },
    ]
}

pub fn manifest_for(profile: Profile, collection: u128) -> SecurityManifest {
    let ckks = |trusted: bool, digest: Digest32| CkksProfileRef {
        profile_name: CKKS_NAME.into(),
        context_digest: digest,
        packing: CkksPacking::OneVectorPerCiphertext,
        result_mask: true,
        trusted_plaintext_ingest: trusted,
    };
    let service = AuthorityRef::Service {
        key: service_key().key_ref(service_id()),
    };
    let owners = vec![owner_key().key_ref(owner_id())];
    let mut m = SecurityManifest {
        schema_version: 2,
        tenant_id: tenant(),
        collection_id: collection_id(collection),
        incarnation_id: IncarnationId(Uuid::from_u128(collection + 1)),
        display_name: DisplayName::new("coll").unwrap(),
        profile,
        dimension: 4,
        distance: Distance::Cosine,
        context_digest: None,
        key_id: kid("data-key"),
        key_epoch: KeyEpoch(3),
        owner_signing_keys: owners,
        authority: AuthorityRef::Owner,
        limits: Limits::default(),
        result_privacy: ResultPrivacy::IdsVisible,
        payload_protection: PayloadProtection::ClientAead,
        public_fields: Vec::new(),
        ckks: None,
        private_index: None,
    };
    match profile {
        Profile::ManagedPayload => {
            m.authority = service;
            m.payload_protection = PayloadProtection::ManagedAead;
            m.public_fields = public_fields();
        }
        Profile::TrustedCkks => {
            m.authority = service;
            m.payload_protection = PayloadProtection::None;
            m.public_fields = public_fields();
            m.ckks = Some(ckks(true, CTX));
            m.context_digest = Some(CTX);
        }
        Profile::ClientCkksStorage => {
            m.public_fields = public_fields();
            m.ckks = Some(ckks(false, CLIENT_CTX));
            m.context_digest = Some(CLIENT_CTX);
        }
        Profile::PrivateAnnIdsVisible => {
            m.private_index = Some(private_params());
        }
        Profile::PrivateAnnIdsHidden => {
            m.private_index = Some(private_params());
            m.result_privacy = ResultPrivacy::IdsHidden;
        }
    }
    m.validate().expect("fixture manifest is valid");
    m
}

/// Owner signature for client-keyed manifests.
pub fn owner_signature(m: &SecurityManifest) -> Option<sec_protocol::manifest::Signature> {
    m.profile
        .is_client_keyed()
        .then(|| sign_manifest(&owner_key(), &owner_id(), m))
}

pub fn signed(m: SecurityManifest) -> SignedManifest {
    let signature = if m.profile.is_client_keyed() {
        sign_manifest(&owner_key(), &owner_id(), &m)
    } else {
        sign_manifest(&service_key(), &service_id(), &m)
    };
    SignedManifest {
        manifest: m,
        signature,
    }
}

pub fn loaded_roots() -> Vec<RootEntry> {
    vec![
        RootEntry {
            index: idx("hnsw"),
            root: d(1),
        },
        RootEntry {
            index: idx("result"),
            root: d(2),
        },
    ]
}

pub fn head_for(m: &SecurityManifest, genesis: bool) -> SignedStateHead {
    let mut h = StateHead::genesis(m.collection_id, m.incarnation_id, m.manifest_digest());
    if !genesis {
        h.data_generation = if m.profile.is_private() { 1 } else { 3 };
        h.access_revision = if m.profile.is_private() { 5 } else { 3 };
        if m.profile.is_private() {
            h.root_set = loaded_roots();
        }
    }
    let signature = sign_head(&service_key(), &service_id(), &h);
    SignedStateHead { head: h, signature }
}

pub struct Fx {
    pub profile: Profile,
    pub manifest: SecurityManifest,
    pub ctx: CollectionContext,
    pub cfg: PolicyConfig,
    pub principal: Principal,
}

pub fn fx(profile: Profile) -> Fx {
    fx_with(profile, CollectionStatus::Active, false, Vec::new())
}

pub fn fx_with(
    profile: Profile,
    status: CollectionStatus,
    genesis: bool,
    protected: Vec<FieldPath>,
) -> Fx {
    let manifest = manifest_for(profile, COLLECTION);
    let cfg = cfg();
    let ctx = CollectionContext::verify(
        signed(manifest.clone()),
        head_for(&manifest, genesis),
        status,
        protected,
        &cfg,
    )
    .expect("fixture context verifies");
    Fx {
        profile,
        manifest,
        ctx,
        cfg,
        principal: principal(),
    }
}

/// Fixture around a custom (valid) manifest.
pub fn fx_from(manifest: SecurityManifest, status: CollectionStatus) -> Fx {
    let cfg = cfg();
    let ctx = CollectionContext::verify(
        signed(manifest.clone()),
        head_for(&manifest, false),
        status,
        Vec::new(),
        &cfg,
    )
    .expect("fixture context verifies");
    Fx {
        profile: manifest.profile,
        manifest,
        ctx,
        cfg,
        principal: principal(),
    }
}

pub fn code(r: Result<ExecutionPlan, SecError>) -> ErrorCode {
    match r {
        Ok(p) => panic!("expected an error, got {:?}", p.operation()),
        Err(e) => e.code,
    }
}

pub fn ckks_ct(len: usize) -> CkksCiphertextWire {
    CkksCiphertextWire {
        context_digest: CTX,
        ciphertext: vec![0xC7; len],
    }
}

pub fn scope(m: &SecurityManifest) -> RecordScope<'_> {
    RecordScope {
        tenant: &m.tenant_id,
        collection: &m.collection_id,
        incarnation: &m.incarnation_id,
    }
}

pub fn sign_rec(m: &SecurityManifest, mut r: RecordWrite) -> RecordWrite {
    r.signature = None;
    r.signature = Some(sign_record(&owner_key(), &owner_id(), scope(m), &r));
    r
}

pub fn client_envelope(m: &SecurityManifest) -> SealedEnvelopeWire {
    SealedEnvelopeWire {
        version: 2,
        key_id: m.key_id.clone(),
        key_epoch: m.key_epoch,
        writer_epoch: 0,
        nonce: vec![1; 12],
        ciphertext: vec![2; 48],
    }
}

pub fn empty_record(id: &str) -> RecordWrite {
    RecordWrite {
        logical_id: lid(id),
        vector: None,
        protected: None,
        public: BTreeMap::new(),
        ckks: None,
        client_payload: None,
        signature: None,
        owner_version: None,
    }
}

/// A valid record for `m`'s profile (panics for private profiles).
pub fn record_for(m: &SecurityManifest, id: &str) -> RecordWrite {
    let mut r = empty_record(id);
    r.public
        .insert(fp("category"), PublicValue::Keyword("news".into()));
    match m.profile {
        Profile::ManagedPayload => {
            r.vector = Some(vec![1.0, 2.0, 2.0, 4.0]);
            r.protected = Some(BTreeMap::from([(fp("body"), "secret text".to_string())]));
            r
        }
        Profile::TrustedCkks => {
            r.vector = Some(vec![3.0, 0.0, 4.0, 0.0]);
            r
        }
        Profile::ClientCkksStorage => {
            r.ckks = Some(CkksCiphertextWire {
                context_digest: CLIENT_CTX,
                ciphertext: vec![0xC7; 64],
            });
            r.client_payload = Some(client_envelope(m));
            r.owner_version = Some(1);
            sign_rec(m, r)
        }
        _ => panic!("no records in private profiles"),
    }
}

/// Signed client-ciphertext record for trusted_ckks.
pub fn trusted_cipher_record(m: &SecurityManifest, id: &str) -> RecordWrite {
    let mut r = empty_record(id);
    r.ckks = Some(ckks_ct(64));
    sign_rec(m, r)
}

impl Fx {
    pub fn cid(&self) -> CollectionId {
        self.manifest.collection_id
    }

    pub fn meta(&self) -> RequestMeta {
        RequestMeta {
            tenant_id: tenant(),
            collection_id: self.cid(),
            request_id: rid("req-1"),
            request_nonce: RequestNonce([5; 16]),
            expected_revision: Some(3),
            policy_digest: self.manifest.policy_digest(),
            expires_at_unix_ms: NOW + 60_000,
        }
    }

    pub fn write(&self, records: Vec<RecordWrite>) -> Command {
        Command::WriteRecords {
            collection_id: self.cid(),
            request: WriteRecordsRequest {
                meta: self.meta(),
                records,
            },
        }
    }

    pub fn write_meta(&self, meta: RequestMeta, records: Vec<RecordWrite>) -> Command {
        Command::WriteRecords {
            collection_id: self.cid(),
            request: WriteRecordsRequest { meta, records },
        }
    }

    pub fn search(&self, query: SearchQuery) -> SearchRequest {
        SearchRequest {
            tenant_id: tenant(),
            request_id: rid("search-1"),
            query,
            filter: None,
            limit: 10,
            with_public: true,
            revision: None,
        }
    }

    pub fn search_cmd(&self, request: SearchRequest) -> Command {
        Command::Search {
            collection_id: self.cid(),
            request,
        }
    }

    /// Owner-signed CKKS query over `ct`.
    pub fn cipher_query(
        &self,
        ct: CkksCiphertextWire,
        limit: u32,
        revision: Option<u64>,
    ) -> SearchRequest {
        let m = &self.manifest;
        let digest = sha256(&ct.ciphertext);
        let request_id = rid("search-1");
        let base = self.search(SearchQuery::Vector(Vec::new()));
        let filter_digest = sec_protocol::wire::public_filter_digest(base.filter.as_ref());
        let expires_at_unix_ms = NOW + 60_000;
        let auth = CkksQueryAuthorization {
            tenant: &m.tenant_id,
            collection: &m.collection_id,
            incarnation: &m.incarnation_id,
            request_id: &request_id,
            context_digest: &ct.context_digest,
            ciphertext_digest: &digest,
            revision,
            limit,
            filter_digest: &filter_digest,
            with_public: base.with_public,
            expires_at_unix_ms,
        };
        let signature = sign_ckks_query(&owner_key(), &owner_id(), &auth);
        let mut req = self.search(SearchQuery::Ckks {
            ciphertext: ct,
            signature,
            expires_at_unix_ms,
        });
        req.limit = limit;
        req.revision = revision;
        req
    }

    pub fn open(&self, kind: SessionKind) -> Command {
        self.open_with(kind, 60_000)
    }

    /// Owner-signed open at the context head.
    pub fn open_with(&self, kind: SessionKind, ttl_ms: u64) -> Command {
        let m = &self.manifest;
        let request_id = rid("open-1");
        let baseline_revision = self.ctx.head().head.access_revision;
        let owner_signature = sign_private_open(
            &owner_key(),
            &owner_id(),
            &tenant(),
            &m.collection_id,
            &m.incarnation_id,
            &request_id,
            &kind,
            ttl_ms,
            baseline_revision,
            OWNER_EXPIRY,
        );
        Command::PrivateOpenSession {
            collection_id: self.cid(),
            request: OpenSessionRequest {
                tenant_id: tenant(),
                request_id,
                kind,
                ttl_ms,
                owner_key_id: owner_id(),
                baseline_revision,
                expires_at_unix_ms: OWNER_EXPIRY,
                owner_signature,
            },
        }
    }

    /// Owner-signed abandon at `baseline_revision`.
    pub fn abandon(&self, baseline_revision: u64) -> Command {
        let m = &self.manifest;
        let request_id = rid("abandon-1");
        let owner_signature = sign_private_abandon(
            &owner_key(),
            &owner_id(),
            &tenant(),
            &m.collection_id,
            &m.incarnation_id,
            &request_id,
            baseline_revision,
            OWNER_EXPIRY,
        );
        Command::PrivateAbandon {
            collection_id: self.cid(),
            request: sec_protocol::wire::AbandonSessionRequest {
                tenant_id: tenant(),
                request_id,
                baseline_revision,
                expires_at_unix_ms: OWNER_EXPIRY,
                owner_signature,
            },
        }
    }

    pub fn read(&self, seq: u32, index: &str, leaves: Vec<u64>) -> Command {
        Command::PrivateRead {
            collection_id: self.cid(),
            session_id: session_id(),
            request: ReadWindowRequest {
                tenant_id: tenant(),
                session_id: session_id(),
                fence: FenceToken(3),
                seq,
                index: idx(index),
                leaves,
            },
        }
    }

    pub fn bucket(&self, index: &str, bucket_id: u64, write_revision: u64) -> BucketWire {
        let pi = self.manifest.private_index.as_ref().unwrap();
        let oram = if index == "hnsw" {
            &pi.hnsw_oram
        } else {
            &pi.result_oram
        };
        BucketWire {
            bucket_id,
            write_revision,
            ciphertext: vec![
                0xB0;
                bucket_ciphertext_len(oram.bucket_size, oram.block_size_bytes).unwrap()
            ],
        }
    }

    pub fn stage(&self, buckets: Vec<BucketWire>) -> Command {
        Command::PrivateStage {
            collection_id: self.cid(),
            session_id: session_id(),
            request: StageBucketsRequest {
                tenant_id: tenant(),
                session_id: session_id(),
                fence: FenceToken(3),
                index: idx("hnsw"),
                chunk_seq: 0,
                buckets,
            },
        }
    }

    pub fn binding(&self, kind: SessionKind) -> PrivateCommitBinding {
        let m = &self.manifest;
        let genesis = kind == SessionKind::Genesis;
        let recovery = matches!(kind, SessionKind::Recovery { .. });
        PrivateCommitBinding {
            tenant_id: tenant(),
            collection_id: m.collection_id,
            incarnation_id: m.incarnation_id,
            request_id: rid("commit-1"),
            session_id: session_id(),
            kind,
            lease_generation: 1,
            fence: FenceToken(3),
            old_access_revision: if genesis { 0 } else { 5 },
            old_root_set: if genesis { Vec::new() } else { loaded_roots() },
            new_access_revision: if genesis { 1 } else { 6 },
            new_data_generation: 1,
            new_root_set: vec![
                RootEntry {
                    index: idx("hnsw"),
                    root: d(3),
                },
                RootEntry {
                    index: idx("result"),
                    root: d(4),
                },
            ],
            read_transcript_digest: d(5),
            writeback_digest: d(6),
            checkpoint_commitment: d(7),
            recovery_grant_digest: recovery.then(|| d(8)),
        }
    }

    /// Commit request whose new head and signatures match `binding`.
    pub fn commit_request(&self, binding: PrivateCommitBinding) -> PrivateCommitRequest {
        let m = &self.manifest;
        let head = StateHead {
            collection_id: m.collection_id,
            incarnation_id: m.incarnation_id,
            manifest_digest: m.manifest_digest(),
            data_generation: binding.new_data_generation,
            access_revision: binding.new_access_revision,
            root_set: binding.new_root_set.clone(),
            client_checkpoint_commitment: Some(binding.checkpoint_commitment),
            last_request_digest: Some(binding.canonical_digest()),
        };
        let new_head = SignedStateHead {
            signature: sign_head(&owner_key(), &owner_id(), &head),
            head,
        };
        let rev = binding.new_access_revision;
        PrivateCommitRequest {
            signature: sign_private_commit(&owner_key(), &owner_id(), &binding),
            binding,
            new_head,
            buckets: vec![IndexedBucket {
                index: idx("hnsw"),
                bucket: self.bucket("hnsw", 0, rev),
            }],
        }
    }

    pub fn commit_cmd(&self, request: PrivateCommitRequest) -> Command {
        Command::PrivateCommit {
            collection_id: self.cid(),
            session_id: session_id(),
            request,
        }
    }

    pub fn import_request(&self) -> ImportRequest {
        let m = manifest_for(self.profile, NEW_COLLECTION);
        let records = if self.profile.is_private() {
            Vec::new()
        } else {
            vec![record_for(&m, "imported-1")]
        };
        ImportRequest {
            request_id: rid("import-1"),
            owner_signature: owner_signature(&m),
            manifest: m,
            records,
            source: None,
        }
    }

    /// A well-formed command for `op` against this fixture.
    pub fn command(&self, op: Operation) -> Command {
        let cid = self.cid();
        match op {
            Operation::CreateCollection => {
                let m = manifest_for(self.profile, NEW_COLLECTION);
                Command::CreateCollection(CreateCollectionRequest {
                    request_id: rid("create-1"),
                    owner_signature: owner_signature(&m),
                    manifest: m,
                })
            }
            Operation::GetManifest => Command::GetManifest { collection_id: cid },
            Operation::DeleteCollection => Command::DeleteCollection {
                collection_id: cid,
                request_id: rid("delete-1"),
            },
            Operation::WriteRecords => {
                let records = if self.profile.is_private() {
                    // Unsupported anyway; any record shape will do.
                    vec![empty_record("r1")]
                } else {
                    vec![record_for(&self.manifest, "r1")]
                };
                self.write(records)
            }
            Operation::DeleteRecords => Command::DeleteRecords {
                collection_id: cid,
                request: DeleteRecordsRequest {
                    meta: self.meta(),
                    ids: vec![lid("r1"), lid("r2")],
                },
            },
            Operation::GetRecords | Operation::ManagedDecrypt => Command::GetRecords {
                collection_id: cid,
                request: GetRecordsRequest {
                    tenant_id: tenant(),
                    ids: vec![lid("r1")],
                    revision: None,
                    decrypt: op == Operation::ManagedDecrypt,
                },
            },
            Operation::Search => {
                let req = match self.profile {
                    Profile::ClientCkksStorage => self.cipher_query(ckks_ct(64), 10, None),
                    _ => self.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 1.0])),
                };
                self.search_cmd(req)
            }
            Operation::SearchBatch => {
                let mut one = match self.profile {
                    Profile::ClientCkksStorage => self.cipher_query(ckks_ct(64), 10, None),
                    _ => self.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 1.0])),
                };
                one.request_id = rid("batch-1");
                let mut two = one.clone();
                two.request_id = rid("batch-2");
                Command::SearchBatch {
                    collection_id: cid,
                    request: SearchBatchRequest {
                        tenant_id: tenant(),
                        searches: vec![one, two],
                    },
                }
            }
            Operation::SearchByStoredPoint
            | Operation::Recommend
            | Operation::Discover
            | Operation::Group
            | Operation::Mmr
            | Operation::Fusion
            | Operation::Matrix
            | Operation::Facet
            | Operation::OrderBy => Command::Advanced {
                collection_id: cid,
                operation: op,
            },
            Operation::PrivateBulkLoad => self.open(SessionKind::Genesis),
            Operation::PrivateOpenSession => self.open(SessionKind::Search),
            Operation::PrivateRecover => self.open(SessionKind::Recovery {
                original_session_id: SessionId(Uuid::from_u128(SESSION - 1)),
            }),
            Operation::PrivateRead => self.read(0, "hnsw", vec![0, 7]),
            Operation::PrivateCommit => {
                if self.profile.is_private() {
                    self.commit_cmd(self.commit_request(self.binding(SessionKind::Search)))
                } else {
                    // Non-private manifests have no private index; build the request from a
                    // private twin (unsupported anyway).
                    let twin = fx(Profile::PrivateAnnIdsVisible);
                    let mut req = twin.commit_request(twin.binding(SessionKind::Search));
                    req.binding.collection_id = cid;
                    self.commit_cmd(req)
                }
            }
            Operation::PrivateAbort => Command::PrivateAbort {
                collection_id: cid,
                session_id: session_id(),
                request: AbortSessionRequest {
                    tenant_id: tenant(),
                    fence: FenceToken(3),
                },
            },
            Operation::GetOperation => Command::GetOperation {
                collection_id: Some(cid),
                request_id: rid("req-1"),
            },
            Operation::AckOperation => Command::AckOperation {
                request_id: rid("req-1"),
                request: AckRequest {
                    tenant_id: tenant(),
                    collection_id: cid,
                    request_digest: d(9),
                    checkpoint_commitment: self.profile.is_private().then(|| d(7)),
                },
            },
            Operation::CreateExport => Command::CreateExport {
                collection_id: cid,
                request: CreateExportRequest {
                    paged: false,
                    tenant_id: tenant(),
                    request_id: rid("export-1"),
                    revision: None,
                },
            },
            Operation::Import => Command::Import(self.import_request()),
            Operation::RotateKey => Command::RotateKey {
                collection_id: cid,
                request_id: rid("rotate-1"),
            },
        }
    }

    /// Context to use with `command(op)`: create/import name a new collection.
    pub fn ctx_for(&self, op: Operation) -> Option<&CollectionContext> {
        match op {
            Operation::CreateCollection | Operation::Import => None,
            _ => Some(&self.ctx),
        }
    }

    pub fn run(&self, cmd: Command) -> Result<ExecutionPlan, SecError> {
        self.run_as(&self.principal, cmd)
    }

    pub fn run_as(&self, principal: &Principal, cmd: Command) -> Result<ExecutionPlan, SecError> {
        let ctx = match cmd {
            Command::CreateCollection(_) | Command::Import(_) => None,
            _ => Some(&self.ctx),
        };
        sec_policy::validate(principal, cmd, ctx, &self.cfg)
    }
}
