//! Sign/verify round trips over real protocol messages (manifest, record, private commit,
//! export manifest) and the public error mapping (design doc §2.4–§2.6, §3).

use std::str::FromStr;

use sec_crypto::sign::{self, RecordScope, SigningKey};
use sec_protocol::canonical::CanonicalEncode;
use sec_protocol::head::RootEntry;
use sec_protocol::ids::*;
use sec_protocol::manifest::*;
use sec_protocol::profile::*;
use sec_protocol::wire::*;
use sec_protocol::{Digest32, ErrorCode, SecError, sha256};

fn kid(s: &str) -> KeyId {
    KeyId::new(s).unwrap()
}

fn manifest(owner: &SigningKey) -> SecurityManifest {
    SecurityManifest {
        schema_version: 2,
        tenant_id: TenantId::new("tenant-a").unwrap(),
        collection_id: CollectionId::from_str("32345678-90ab-cdef-1234-567890abcdef").unwrap(),
        incarnation_id: IncarnationId::from_str("00000000-0000-4000-8000-000000000001").unwrap(),
        display_name: DisplayName::new("docs").unwrap(),
        profile: Profile::PrivateAnnIdsHidden,
        dimension: 4,
        distance: Distance::Cosine,
        context_digest: None,
        key_id: kid("tenant-a/private-rk"),
        key_epoch: KeyEpoch(7),
        owner_signing_keys: vec![owner.key_ref(kid("tenant-a/owner-v1"))],
        authority: AuthorityRef::Owner,
        limits: Limits::default(),
        result_privacy: ResultPrivacy::IdsHidden,
        payload_protection: PayloadProtection::ClientAead,
        public_fields: vec![],
        ckks: None,
        private_index: Some(PrivateIndexParams {
            hnsw: HnswParams {
                m: 4,
                ef_construction: 16,
                ef_search: 16,
                max_layers: 4,
                fixed_neighbor_slots: 8,
            },
            hnsw_oram: OramParams {
                tree_height: 4,
                bucket_size: 4,
                block_size_bytes: 128,
            },
            result_oram: OramParams {
                tree_height: 4,
                bucket_size: 4,
                block_size_bytes: 256,
            },
            capacity: 32,
            budget: SearchBudget {
                upper_rounds: 2,
                base_rounds: 6,
                paths_per_round: 4,
                result_rounds: 2,
                result_paths_per_round: 2,
                fixed_result_k: 4,
            },
        }),
    }
}

#[test]
fn owner_manifest_signature() {
    let owner = SigningKey::from_seed(&[5; 32]).unwrap();
    let m = manifest(&owner);
    let signed = SignedManifest {
        signature: sign::sign_manifest(&owner, &kid("tenant-a/owner-v1"), &m),
        manifest: m.clone(),
    };
    sign::verify_signed_manifest(&signed).unwrap();

    // Any manifest change invalidates the signature.
    let mut t = signed.clone();
    t.manifest.key_epoch = KeyEpoch(8);
    assert!(sign::verify_signed_manifest(&t).is_err());
    // A key not listed in the manifest cannot sign it.
    let stranger = SigningKey::from_seed(&[6; 32]).unwrap();
    let t = SignedManifest {
        signature: sign::sign_manifest(&stranger, &kid("tenant-a/owner-v2"), &m),
        manifest: m.clone(),
    };
    let err = SecError::from(sign::verify_signed_manifest(&t).unwrap_err());
    assert_eq!(err.code, ErrorCode::SignatureInvalid);
    // Listed key id but wrong key material.
    let t = SignedManifest {
        signature: sign::sign_manifest(&stranger, &kid("tenant-a/owner-v1"), &m),
        manifest: m.clone(),
    };
    assert!(sign::verify_signed_manifest(&t).is_err());
}

#[test]
fn service_manifest_signature() {
    let owner = SigningKey::from_seed(&[5; 32]).unwrap();
    let service = SigningKey::from_seed(&[8; 32]).unwrap();
    let mut m = manifest(&owner);
    m.authority = AuthorityRef::Service {
        key: service.key_ref(kid("svc/authority")),
    };
    let signed = SignedManifest {
        signature: sign::sign_manifest(&service, &kid("svc/authority"), &m),
        manifest: m.clone(),
    };
    sign::verify_signed_manifest(&signed).unwrap();
    // The owner key cannot stand in for the service authority.
    let t = SignedManifest {
        signature: sign::sign_manifest(&owner, &kid("tenant-a/owner-v1"), &m),
        manifest: m,
    };
    assert!(sign::verify_signed_manifest(&t).is_err());
}

#[test]
fn record_signature_binds_identity_and_contents() {
    let owner = SigningKey::from_seed(&[5; 32]).unwrap();
    let keys = vec![owner.key_ref(kid("tenant-a/owner-v1"))];
    let m = manifest(&owner);
    let scope = RecordScope {
        tenant: &m.tenant_id,
        collection: &m.collection_id,
        incarnation: &m.incarnation_id,
    };
    let mut record = RecordWrite {
        logical_id: LogicalId::new("doc-1").unwrap(),
        vector: None,
        protected: None,
        public: Default::default(),
        ckks: Some(CkksCiphertextWire {
            context_digest: Digest32([1; 32]),
            ciphertext: vec![1, 2, 3],
        }),
        client_payload: None,
        signature: None,
        owner_version: None,
    };
    assert!(sign::verify_record(&keys, scope, &record).is_err());
    record.signature = Some(sign::sign_record(
        &owner,
        &kid("tenant-a/owner-v1"),
        scope,
        &record,
    ));
    sign::verify_record(&keys, scope, &record).unwrap();

    let mut t = record.clone();
    t.ckks.as_mut().unwrap().ciphertext.push(4);
    assert!(sign::verify_record(&keys, scope, &t).is_err());
    let other_inc = IncarnationId::from_str("00000000-0000-4000-8000-000000000002").unwrap();
    let other_scope = RecordScope {
        incarnation: &other_inc,
        ..scope
    };
    assert!(sign::verify_record(&keys, other_scope, &record).is_err());
}

#[test]
fn private_commit_and_export_signatures() {
    let owner = SigningKey::from_seed(&[5; 32]).unwrap();
    let kr = owner.key_ref(kid("tenant-a/owner-v1"));
    let m = manifest(&owner);
    let roots = |b: u8| {
        vec![
            RootEntry {
                index: IndexName::new("hnsw").unwrap(),
                root: Digest32([b; 32]),
            },
            RootEntry {
                index: IndexName::new("result").unwrap(),
                root: Digest32([b + 1; 32]),
            },
        ]
    };
    let binding = PrivateCommitBinding {
        tenant_id: m.tenant_id.clone(),
        collection_id: m.collection_id,
        incarnation_id: m.incarnation_id,
        request_id: RequestId::new("req-1").unwrap(),
        session_id: SessionId(uuid::Uuid::from_u128(5)),
        kind: SessionKind::Search,
        lease_generation: 1,
        fence: FenceToken(3),
        old_access_revision: 4,
        old_root_set: roots(1),
        new_access_revision: 5,
        new_data_generation: 1,
        new_root_set: roots(3),
        read_transcript_digest: Digest32([7; 32]),
        writeback_digest: Digest32([8; 32]),
        checkpoint_commitment: Digest32([9; 32]),
        recovery_grant_digest: None,
    };
    let sig = sign::sign_private_commit(&owner, &kid("tenant-a/owner-v1"), &binding);
    sign::verify_private_commit(&kr, &binding, &sig).unwrap();
    let mut t = binding.clone();
    t.fence = FenceToken(4);
    assert!(sign::verify_private_commit(&kr, &t, &sig).is_err());
    // The commit signature is not a valid head/manifest signature (domain separation).
    assert_ne!(
        sign::private_commit_message(&binding),
        binding.canonical_bytes()
    );

    let export = ExportManifest {
        export_id: ExportId(uuid::Uuid::from_u128(1)),
        tenant_id: m.tenant_id.clone(),
        collection_id: m.collection_id,
        incarnation_id: m.incarnation_id,
        profile: m.profile,
        manifest_digest: m.manifest_digest(),
        policy_digest: m.policy_digest(),
        data_generation: 1,
        access_revision: 5,
        root_set: roots(3),
        key_id: m.key_id.clone(),
        key_epoch: m.key_epoch,
        context_digest: None,
        checkpoint_commitment: Some(Digest32([9; 32])),
        item_count: 2,
        content_digest: sha256(b"items"),
        created_at_unix_ms: 1,
    };
    let service = SigningKey::from_seed(&[8; 32]).unwrap();
    let skr = service.key_ref(kid("svc/authority"));
    let signed = sign::sign_export_manifest(&service, &kid("svc/authority"), export);
    sign::verify_export_manifest(&skr, &signed).unwrap();
    let mut t = signed.clone();
    t.manifest.item_count = 3;
    assert!(sign::verify_export_manifest(&skr, &t).is_err());
    assert!(sign::verify_export_manifest(&kr, &signed).is_err());
}
