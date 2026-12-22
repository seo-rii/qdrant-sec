//! One test (or a few) per policy rule.

mod common;

use std::collections::BTreeMap;

use common::*;
use sec_crypto::sign::{
    sign_export_manifest, sign_head, sign_manifest, sign_private_commit, sign_private_open,
};
use sec_policy::{
    CkksIngest, CkksQueryPlan, CollectionContext, Command, ExecutionPlan, ExportContent,
    ImportRecords, ManifestToStore, PolicyConfig, validate,
};
use sec_protocol::head::{RootEntry, SignedStateHead};
use sec_protocol::ids::{ExportId, IncarnationId, SessionId};
use sec_protocol::manifest::{AuthorityRef, SecurityManifest};
use sec_protocol::profile::{Distance, Operation, PayloadProtection, Permission, Profile};
use sec_protocol::wire::{
    CollectionStatus, CreateCollectionRequest, ExportManifest, GetRecordsRequest, IndexedBucket,
    MAX_SEARCH_BATCH, PublicFilter, PublicValue, SearchBatchRequest, SearchQuery, SearchRequest,
    SessionKind,
};
use sec_protocol::{ErrorCode, sha256};
use uuid::Uuid;

const ALL_PROFILES: [Profile; 5] = [
    Profile::ManagedPayload,
    Profile::TrustedCkks,
    Profile::ClientCkksStorage,
    Profile::PrivateAnnIdsVisible,
    Profile::PrivateAnnIdsHidden,
];

// ---------------------------------------------------------------------------------------------
// Scope: tenant, collection existence, status
// ---------------------------------------------------------------------------------------------

#[test]
fn cross_tenant_access_is_not_found_for_every_operation() {
    for profile in ALL_PROFILES {
        let f = fx(profile);
        let stranger =
            sec_policy::Principal::new("other", other_tenant(), Permission::ALL.iter().copied());
        for op in Operation::ALL {
            if matches!(op, Operation::CreateCollection | Operation::Import) {
                continue;
            }
            let err = f.run_as(&stranger, f.command(*op)).unwrap_err();
            // Not even UNSUPPORTED_CAPABILITY: nothing about the collection leaks.
            assert_eq!(err.code, ErrorCode::NotFound, "{profile:?} {op:?}");
        }
    }
}

#[test]
fn request_tenant_must_be_the_principal_tenant() {
    let f = fx(Profile::ManagedPayload);
    let mut meta = f.meta();
    meta.tenant_id = other_tenant();
    let cmd = f.write_meta(meta, vec![record_for(&f.manifest, "r1")]);
    assert_eq!(code(f.run(cmd)), ErrorCode::PermissionDenied);

    let mut req = f.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]));
    req.tenant_id = other_tenant();
    assert_eq!(code(f.run(f.search_cmd(req))), ErrorCode::PermissionDenied);

    // Creating a collection in another tenant.
    let mut m = manifest_for(Profile::ManagedPayload, NEW_COLLECTION);
    m.tenant_id = other_tenant();
    let cmd = Command::CreateCollection(CreateCollectionRequest {
        request_id: rid("c"),
        manifest: m,
        owner_signature: None,
    });
    assert_eq!(code(f.run(cmd)), ErrorCode::PermissionDenied);
}

#[test]
fn missing_or_deleted_collection_is_not_found() {
    let f = fx(Profile::ManagedPayload);
    let cmd = f.command(Operation::GetManifest);
    let err = validate(&f.principal, cmd, None, &f.cfg).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);

    let f = fx_with(
        Profile::ManagedPayload,
        CollectionStatus::Deleted,
        false,
        vec![],
    );
    for op in [
        Operation::GetManifest,
        Operation::Search,
        Operation::Recommend,
    ] {
        assert_eq!(code(f.run(f.command(op))), ErrorCode::NotFound, "{op:?}");
    }
}

#[test]
fn context_of_another_collection_is_an_internal_error() {
    let f = fx(Profile::ManagedPayload);
    let cmd = Command::GetManifest {
        collection_id: collection_id(0xDEAD),
    };
    assert_eq!(code(f.run(cmd)), ErrorCode::Internal);
}

#[test]
fn create_and_import_refuse_existing_collections() {
    let f = fx(Profile::ManagedPayload);
    for op in [Operation::CreateCollection, Operation::Import] {
        let err = validate(&f.principal, f.command(op), Some(&f.ctx), &f.cfg).unwrap_err();
        assert_eq!(err.code, ErrorCode::AlreadyExists);
    }
}

#[test]
fn wrong_collection_in_request_binding() {
    let f = fx(Profile::ManagedPayload);
    let mut meta = f.meta();
    meta.collection_id = collection_id(0xBEEF);
    let cmd = f.write_meta(meta, vec![record_for(&f.manifest, "r1")]);
    assert_eq!(code(f.run(cmd)), ErrorCode::InvalidArgument);

    let p = fx(Profile::PrivateAnnIdsVisible);
    let mut b = p.binding(SessionKind::Search);
    b.collection_id = collection_id(0xBEEF);
    assert_eq!(
        code(p.run(p.commit_cmd(p.commit_request(b)))),
        ErrorCode::InvalidArgument
    );
}

#[test]
fn frozen_collection_blocks_new_writes_and_sessions() {
    let f = fx_with(
        Profile::ManagedPayload,
        CollectionStatus::Frozen,
        false,
        vec![],
    );
    for op in [
        Operation::WriteRecords,
        Operation::DeleteRecords,
        Operation::RotateKey,
    ] {
        assert_eq!(code(f.run(f.command(op))), ErrorCode::Unavailable, "{op:?}");
    }
    for op in [
        Operation::GetManifest,
        Operation::GetRecords,
        Operation::Search,
        Operation::CreateExport,
        Operation::GetOperation,
        Operation::AckOperation,
        Operation::DeleteCollection,
    ] {
        f.run(f.command(op))
            .unwrap_or_else(|e| panic!("{op:?}: {e}"));
    }
    let p = fx_with(
        Profile::PrivateAnnIdsHidden,
        CollectionStatus::Frozen,
        false,
        vec![],
    );
    assert_eq!(
        code(p.run(p.command(Operation::PrivateOpenSession))),
        ErrorCode::Unavailable
    );
    // A freeze blocks every session transition that the state store would refuse too,
    // recovery opens and abandons included; existing sessions may finish.
    assert_eq!(
        code(p.run(p.command(Operation::PrivateRecover))),
        ErrorCode::Unavailable
    );
    assert_eq!(
        code(p.run(p.abandon(p.ctx.head().head.access_revision))),
        ErrorCode::Unavailable
    );
    for op in [
        Operation::PrivateRead,
        Operation::PrivateCommit,
        Operation::PrivateAbort,
    ] {
        p.run(p.command(op))
            .unwrap_or_else(|e| panic!("{op:?}: {e}"));
    }
}

#[test]
fn recovery_required_gates_everything_but_recovery() {
    let p = fx_with(
        Profile::PrivateAnnIdsVisible,
        CollectionStatus::RecoveryRequired,
        false,
        vec![],
    );
    for op in [
        Operation::GetManifest,
        Operation::GetOperation,
        Operation::AckOperation,
        Operation::PrivateRecover,
    ] {
        p.run(p.command(op))
            .unwrap_or_else(|e| panic!("{op:?}: {e}"));
    }
    match p.run(p.command(Operation::PrivateRead)).unwrap() {
        ExecutionPlan::PrivateRead(r) => assert!(r.require_recovery_session),
        other => panic!("{:?}", other.operation()),
    }
    match p.run(p.stage(vec![p.bucket("hnsw", 0, 6)])).unwrap() {
        ExecutionPlan::PrivateStage(s) => assert!(s.require_recovery_session),
        other => panic!("{:?}", other.operation()),
    }
    let recovery = SessionKind::Recovery {
        original_session_id: SessionId(Uuid::from_u128(1)),
    };
    match p
        .run(p.commit_cmd(p.commit_request(p.binding(recovery))))
        .unwrap()
    {
        ExecutionPlan::PrivateCommit(c) => assert!(c.recovery),
        other => panic!("{:?}", other.operation()),
    }
    for op in [
        Operation::PrivateOpenSession,
        Operation::PrivateCommit, // Search-kind binding
        Operation::PrivateAbort,
        Operation::CreateExport,
        Operation::DeleteCollection,
    ] {
        assert_eq!(
            code(p.run(p.command(op))),
            ErrorCode::RecoveryRequired,
            "{op:?}"
        );
    }
    // Active collections do not force recovery sessions.
    let a = fx(Profile::PrivateAnnIdsVisible);
    match a.run(a.command(Operation::PrivateRead)).unwrap() {
        ExecutionPlan::PrivateRead(r) => assert!(!r.require_recovery_session),
        other => panic!("{:?}", other.operation()),
    }
}

// ---------------------------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------------------------

#[test]
fn permissions_are_enforced() {
    let f = fx(Profile::ManagedPayload);
    let reader = principal_with(&[Permission::Search, Permission::ReadCiphertext]);
    assert_eq!(
        code(f.run_as(&reader, f.command(Operation::WriteRecords))),
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        code(f.run_as(&reader, f.command(Operation::ManagedDecrypt))),
        ErrorCode::PermissionDenied
    );
    f.run_as(&reader, f.command(Operation::GetRecords)).unwrap();
    f.run_as(&reader, f.command(Operation::Search)).unwrap();
    let decrypter = principal_with(&[Permission::ReadCiphertext, Permission::ManagedDecrypt]);
    match f
        .run_as(&decrypter, f.command(Operation::ManagedDecrypt))
        .unwrap()
    {
        ExecutionPlan::GetRecords { decrypt, .. } => assert!(decrypt),
        other => panic!("{:?}", other.operation()),
    }
    // Import also needs `restore`.
    let creator = principal_with(&[Permission::Create]);
    assert_eq!(
        code(f.run_as(&creator, f.command(Operation::Import))),
        ErrorCode::PermissionDenied
    );
    let restorer = principal_with(&[Permission::Create, Permission::Restore]);
    let mut with_records = f.command(Operation::Import);
    let has_records = matches!(&with_records, Command::Import(r) if !r.records.is_empty());
    if !has_records && let Command::Import(r) = &mut with_records {
        r.records = vec![record_for(&r.manifest, "r1")];
    }
    // Records of an import also need `write_data`.
    assert_eq!(
        code(f.run_as(&restorer, with_records.clone())),
        ErrorCode::PermissionDenied
    );
    let writer = principal_with(&[
        Permission::Create,
        Permission::Restore,
        Permission::WriteData,
    ]);
    f.run_as(&writer, with_records).unwrap();
    let mut empty = f.command(Operation::Import);
    if let Command::Import(r) = &mut empty {
        r.records.clear();
    }
    f.run_as(&restorer, empty).unwrap();
}

#[test]
fn decrypt_is_managed_payload_only() {
    let f = fx(Profile::TrustedCkks);
    assert_eq!(
        code(f.run(f.command(Operation::ManagedDecrypt))),
        ErrorCode::UnsupportedCapability
    );
    f.run(f.command(Operation::GetRecords)).unwrap();
}

#[test]
fn advanced_command_only_names_advanced_operations() {
    let f = fx(Profile::ManagedPayload);
    let cmd = Command::Advanced {
        collection_id: f.cid(),
        operation: Operation::Search,
    };
    assert_eq!(code(f.run(cmd)), ErrorCode::InvalidArgument);
}

// ---------------------------------------------------------------------------------------------
// Request binding: policy digest, expiry, expected revision
// ---------------------------------------------------------------------------------------------

#[test]
fn policy_digest_mismatch() {
    let f = fx(Profile::ManagedPayload);
    let mut meta = f.meta();
    meta.policy_digest = d(0xEE);
    let cmd = f.write_meta(meta, vec![record_for(&f.manifest, "r1")]);
    assert_eq!(code(f.run(cmd)), ErrorCode::PolicyMismatch);

    // A digest of the same manifest at another key epoch ("wrong epoch") also mismatches.
    let mut other = f.manifest.clone();
    other.key_epoch.0 += 1;
    let mut meta = f.meta();
    meta.policy_digest = other.policy_digest();
    let cmd = f.write_meta(meta, vec![record_for(&f.manifest, "r1")]);
    assert_eq!(code(f.run(cmd)), ErrorCode::PolicyMismatch);
}

#[test]
fn request_expiry() {
    let f = fx(Profile::ManagedPayload);
    let rec = || vec![record_for(&f.manifest, "r1")];
    let with_expiry = |at: u64| {
        let mut meta = f.meta();
        meta.expires_at_unix_ms = at;
        f.write_meta(meta, rec())
    };
    assert_eq!(
        code(f.run(with_expiry(NOW - 60_000))),
        ErrorCode::InvalidArgument
    );
    // Within the skew window: still accepted.
    f.run(with_expiry(NOW - 1_000)).unwrap();
    // Too far in the future.
    assert_eq!(
        code(f.run(with_expiry(NOW + 24 * 3_600_000))),
        ErrorCode::InvalidArgument
    );
    // The idempotency key of an expired request is still computable without validation, so
    // the executor can answer an exact retry of a committed request (crate docs).
    let expired = with_expiry(NOW - 60_000);
    let (id, digest) = expired.idempotency_key().unwrap().unwrap();
    assert_eq!(id.as_str(), "req-1");
    let fresh = with_expiry(NOW - 60_000 + 3_600_000);
    assert_ne!(fresh.idempotency_key().unwrap().unwrap().1, digest);
}

#[test]
fn idempotency_key_matches_plan_digest() {
    let f = fx(Profile::ManagedPayload);
    let cmd = f.command(Operation::WriteRecords);
    let (_, key) = cmd.idempotency_key().unwrap().unwrap();
    match f.run(cmd).unwrap() {
        ExecutionPlan::WriteManaged(w) => assert_eq!(w.request_digest, key),
        other => panic!("{:?}", other.operation()),
    }
    let cmd = f.command(Operation::DeleteRecords);
    let (_, key) = cmd.idempotency_key().unwrap().unwrap();
    match f.run(cmd).unwrap() {
        ExecutionPlan::DeleteRecords(p) => assert_eq!(p.request_digest, key),
        other => panic!("{:?}", other.operation()),
    }
    let p = fx(Profile::PrivateAnnIdsVisible);
    let cmd = p.command(Operation::PrivateCommit);
    let (_, key) = cmd.idempotency_key().unwrap().unwrap();
    match p.run(cmd).unwrap() {
        ExecutionPlan::PrivateCommit(c) => {
            assert_eq!(c.request_digest, key);
            assert_eq!(c.new_head.head.last_request_digest, Some(key));
        }
        other => panic!("{:?}", other.operation()),
    }
    assert!(p.command(Operation::Search).idempotency_key().is_none());
}

#[test]
fn expected_revision_presence() {
    let c = fx(Profile::ClientCkksStorage);
    let mut meta = c.meta();
    meta.expected_revision = None;
    let cmd = c.write_meta(meta.clone(), vec![record_for(&c.manifest, "r1")]);
    assert_eq!(code(c.run(cmd)), ErrorCode::InvalidArgument);

    let m = fx(Profile::ManagedPayload);
    let mut meta = m.meta();
    meta.expected_revision = None;
    m.run(m.write_meta(meta, vec![record_for(&m.manifest, "r1")]))
        .unwrap();
    assert_eq!(
        sec_policy::expected_revision_rule(Profile::ClientCkksStorage, Operation::DeleteRecords),
        sec_policy::RevisionRule::Required
    );
}

// ---------------------------------------------------------------------------------------------
// Limits, vectors
// ---------------------------------------------------------------------------------------------

#[test]
fn batch_and_byte_limits() {
    let f = fx(Profile::ManagedPayload);
    let max = f.manifest.limits.max_batch_records as usize;
    let records: Vec<_> = (0..=max)
        .map(|i| record_for(&f.manifest, &format!("r{i}")))
        .collect();
    assert_eq!(code(f.run(f.write(records))), ErrorCode::LimitExceeded);

    let mut big = record_for(&f.manifest, "big");
    big.protected = Some(BTreeMap::from([(
        fp("body"),
        "x".repeat(f.manifest.limits.max_record_bytes as usize),
    )]));
    assert_eq!(code(f.run(f.write(vec![big]))), ErrorCode::LimitExceeded);

    assert_eq!(code(f.run(f.write(vec![]))), ErrorCode::InvalidArgument);
    let dup = vec![record_for(&f.manifest, "a"), record_for(&f.manifest, "a")];
    assert_eq!(code(f.run(f.write(dup))), ErrorCode::InvalidArgument);

    let ids: Vec<_> = (0..=max).map(|i| lid(&format!("r{i}"))).collect();
    let cmd = Command::GetRecords {
        collection_id: f.cid(),
        request: GetRecordsRequest {
            tenant_id: tenant(),
            ids,
            revision: None,
            decrypt: false,
        },
    };
    assert_eq!(code(f.run(cmd)), ErrorCode::LimitExceeded);
}

#[test]
fn search_limits() {
    let f = fx(Profile::ManagedPayload);
    let mut req = f.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]));
    req.limit = f.manifest.limits.max_top_k + 1;
    assert_eq!(
        code(f.run(f.search_cmd(req.clone()))),
        ErrorCode::LimitExceeded
    );
    req.limit = 0;
    assert_eq!(code(f.run(f.search_cmd(req))), ErrorCode::InvalidArgument);

    let t = fx(Profile::TrustedCkks);
    let big = ckks_ct(t.manifest.limits.max_ciphertext_bytes as usize + 1);
    let req = t.cipher_query(big, 10, None);
    assert_eq!(code(t.run(t.search_cmd(req))), ErrorCode::LimitExceeded);
}

#[test]
fn non_finite_and_wrong_dimension_vectors() {
    let f = fx(Profile::ManagedPayload);
    for v in [
        vec![f32::NAN, 0.0, 0.0, 1.0],
        vec![f32::INFINITY, 0.0, 0.0, 1.0],
        vec![1.0, 0.0, 0.0],
        vec![1.0, 0.0, 0.0, 0.0, 0.0],
        vec![0.0, 0.0, 0.0, 0.0], // zero vector under cosine
    ] {
        let mut r = record_for(&f.manifest, "r1");
        r.vector = Some(v.clone());
        assert_eq!(
            code(f.run(f.write(vec![r]))),
            ErrorCode::InvalidArgument,
            "{v:?}"
        );
        let req = f.search(SearchQuery::Vector(v.clone()));
        assert_eq!(
            code(f.run(f.search_cmd(req))),
            ErrorCode::InvalidArgument,
            "{v:?}"
        );
    }
    let t = fx(Profile::TrustedCkks);
    let mut r = record_for(&t.manifest, "r1");
    r.vector = Some(vec![f32::NAN, 1.0, 1.0, 1.0]);
    assert_eq!(code(t.run(t.write(vec![r]))), ErrorCode::InvalidArgument);
    let req = t.search(SearchQuery::Vector(vec![1.0, 2.0]));
    assert_eq!(code(t.run(t.search_cmd(req))), ErrorCode::InvalidArgument);
}

#[test]
fn cosine_vectors_are_normalized() {
    let f = fx(Profile::ManagedPayload);
    match f.run(f.command(Operation::WriteRecords)).unwrap() {
        ExecutionPlan::WriteManaged(w) => {
            let v = &w.records[0].public_vector;
            let n: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            assert!((n - 1.0).abs() < 1e-6);
            assert_eq!(v, &vec![0.2, 0.4, 0.4, 0.8]);
        }
        other => panic!("{:?}", other.operation()),
    }
    let t = fx(Profile::TrustedCkks);
    match t.run(t.command(Operation::WriteRecords)).unwrap() {
        ExecutionPlan::WriteTrustedCkks(w) => match &w.records[0].ingest {
            CkksIngest::Plaintext(v) => assert_eq!(v, &vec![0.6, 0.0, 0.8, 0.0]),
            other => panic!("{other:?}"),
        },
        other => panic!("{:?}", other.operation()),
    }
    let req = t.search(SearchQuery::Vector(vec![0.0, 2.0, 0.0, 0.0]));
    match t.run(t.search_cmd(req)).unwrap() {
        ExecutionPlan::SearchTrustedCkks(s) => match &s.query {
            CkksQueryPlan::Plain(v) => assert_eq!(v, &vec![0.0, 1.0, 0.0, 0.0]),
            other => panic!("{other:?}"),
        },
        other => panic!("{:?}", other.operation()),
    }
    // Dot keeps magnitudes and accepts zero vectors.
    let mut m = manifest_for(Profile::ManagedPayload, COLLECTION);
    m.distance = Distance::Dot;
    let dot = fx_from(m, CollectionStatus::Active);
    let mut r = record_for(&dot.manifest, "r1");
    r.vector = Some(vec![0.0; 4]);
    dot.run(dot.write(vec![r])).unwrap();
}

#[test]
fn plan_debug_never_prints_protected_plaintext() {
    let f = fx(Profile::ManagedPayload);
    let plan = f.run(f.command(Operation::WriteRecords)).unwrap();
    let text = format!("{plan:?}");
    assert!(!text.contains("secret text"), "{text}");
    assert!(text.contains("body"));
    let t = fx(Profile::TrustedCkks);
    let text = format!("{:?}", t.run(t.command(Operation::WriteRecords)).unwrap());
    assert!(text.contains("redacted"), "{text}");
}

// ---------------------------------------------------------------------------------------------
// Contexts, epochs, CKKS workers
// ---------------------------------------------------------------------------------------------

#[test]
fn ckks_context_mismatches() {
    let t = fx(Profile::TrustedCkks);
    let mut r = trusted_cipher_record(&t.manifest, "r1");
    r.ckks.as_mut().unwrap().context_digest = d(0x43);
    let r = sign_rec(&t.manifest, r);
    assert_eq!(code(t.run(t.write(vec![r]))), ErrorCode::ContextMismatch);

    let mut ct = ckks_ct(64);
    ct.context_digest = d(0x43);
    let req = t.cipher_query(ct, 10, None);
    assert_eq!(code(t.run(t.search_cmd(req))), ErrorCode::ContextMismatch);

    // The configured worker does not serve this context.
    let mut cfg = cfg();
    cfg.ckks_profiles[0].context_digest = d(0x44);
    let req = t.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]));
    let err = validate(&t.principal, t.search_cmd(req), Some(&t.ctx), &cfg).unwrap_err();
    assert_eq!(err.code, ErrorCode::ContextMismatch);

    // Creating a trusted_ckks collection for an unknown context or profile name.
    let create = |m: SecurityManifest| {
        Command::CreateCollection(CreateCollectionRequest {
            request_id: rid("c"),
            owner_signature: owner_signature(&m),
            manifest: m,
        })
    };
    let mut m = manifest_for(Profile::TrustedCkks, NEW_COLLECTION);
    m.ckks.as_mut().unwrap().context_digest = d(0x46);
    m.context_digest = Some(d(0x46));
    assert_eq!(code(t.run(create(m))), ErrorCode::ContextMismatch);
    let mut m = manifest_for(Profile::TrustedCkks, NEW_COLLECTION);
    m.ckks.as_mut().unwrap().profile_name = "ckks-v2-n16384-d2-s50".into();
    assert_eq!(code(t.run(create(m))), ErrorCode::ContextMismatch);
}

/// client_ckks_storage uses the owner's own context: the service needs no worker for it and
/// refuses any context whose secret key it holds (a configured worker context), an unknown
/// profile and a dimension above the profile's slots.
#[test]
fn client_ckks_storage_needs_a_client_owned_context() {
    let t = fx(Profile::ClientCkksStorage);
    let create = |m: SecurityManifest| {
        Command::CreateCollection(CreateCollectionRequest {
            request_id: rid("c"),
            owner_signature: owner_signature(&m),
            manifest: m,
        })
    };
    // Any client-owned context of a known profile: no worker is configured for it.
    for (name, digest) in [(CKKS_NAME, CLIENT_CTX), ("ckks-v2-n16384-d2-s50", d(0x47))] {
        let mut m = manifest_for(Profile::ClientCkksStorage, NEW_COLLECTION);
        m.ckks.as_mut().unwrap().profile_name = name.into();
        m.ckks.as_mut().unwrap().context_digest = digest;
        m.context_digest = Some(digest);
        t.run(create(m)).expect("client-owned context");
    }
    // The service's own context (it holds the secret key), under any profile name.
    for name in [CKKS_NAME, "ckks-v2-n16384-d2-s50"] {
        let mut m = manifest_for(Profile::ClientCkksStorage, NEW_COLLECTION);
        m.ckks.as_mut().unwrap().profile_name = name.into();
        m.ckks.as_mut().unwrap().context_digest = CTX;
        m.context_digest = Some(CTX);
        let e = t.run(create(m)).unwrap_err();
        assert_eq!(e.code, ErrorCode::ContextMismatch);
        assert!(e.message.contains("client-owned"), "{}", e.message);
    }
    let mut m = manifest_for(Profile::ClientCkksStorage, NEW_COLLECTION);
    m.ckks.as_mut().unwrap().profile_name = "ckks-unknown".into();
    assert_eq!(code(t.run(create(m))), ErrorCode::ContextMismatch);
    // Records need an owner record version; trusted records may not carry one.
    let mut r = record_for(&t.manifest, "r1");
    r.owner_version = None;
    let r = sign_rec(&t.manifest, r);
    assert_eq!(code(t.run(t.write(vec![r]))), ErrorCode::InvalidArgument);
    let tr = fx(Profile::TrustedCkks);
    let mut r = trusted_cipher_record(&tr.manifest, "r1");
    r.owner_version = Some(7);
    let r = sign_rec(&tr.manifest, r);
    assert_eq!(code(tr.run(tr.write(vec![r]))), ErrorCode::InvalidArgument);
}

/// A CKKS context dedicated to other tenants is unusable for every CKKS operation of this
/// tenant (create, import, ciphertext ingest, plaintext and ciphertext search): one context =
/// one worker key, so sharing it lets a principal decrypt another tenant's ciphertexts by
/// ingesting them into its own collection and searching (SECURITY_MODEL §2.6).
#[test]
fn ckks_context_scoped_to_other_tenants_is_refused() {
    let t = fx(Profile::TrustedCkks);
    let ops = [
        Operation::CreateCollection,
        Operation::Import,
        Operation::WriteRecords,
        Operation::Search,
        Operation::SearchBatch,
    ];
    let mut scoped = cfg();
    scoped
        .ckks_context_tenants
        .insert(CTX, [other_tenant()].into_iter().collect());
    let plain = t.search_cmd(t.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0])));
    let cipher = t.search_cmd(t.cipher_query(ckks_ct(64), 10, None));
    let ingest = t.write(vec![sign_rec(
        &t.manifest,
        trusted_cipher_record(&t.manifest, "stolen"),
    )]);
    let mut cmds: Vec<(String, Command)> = ops
        .iter()
        .map(|op| (format!("{op:?}"), t.command(*op)))
        .collect();
    cmds.extend([
        ("plain search".into(), plain),
        ("cipher search".into(), cipher),
        ("cipher ingest".into(), ingest),
    ]);
    for (name, cmd) in cmds {
        let ctx = match cmd {
            Command::CreateCollection(_) | Command::Import(_) => None,
            _ => Some(&t.ctx),
        };
        // Allowed while the context is shared ...
        validate(&t.principal, cmd.clone(), ctx, &cfg()).unwrap_or_else(|e| panic!("{name}: {e}"));
        // ... refused once it is dedicated to another tenant ...
        let err = validate(&t.principal, cmd.clone(), ctx, &scoped).unwrap_err();
        assert_eq!(err.code, ErrorCode::ContextMismatch, "{name}");
        // ... and allowed again when this tenant is in the scope.
        let mut both = scoped.clone();
        both.ckks_context_tenants
            .get_mut(&CTX)
            .unwrap()
            .insert(tenant());
        validate(&t.principal, cmd, ctx, &both).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    assert!(scoped.ckks_context_allows(&CTX, &other_tenant()));
    assert!(!scoped.ckks_context_allows(&CTX, &tenant()));
    assert!(scoped.ckks_context_allows(&d(0x46), &tenant()));
}

#[test]
fn fake_ckks_backend_needs_explicit_opt_in() {
    let t = fx(Profile::TrustedCkks);
    let mut cfg = cfg();
    cfg.ckks_profiles[0].real_backend = false;
    let create = t.command(Operation::CreateCollection);
    let err = validate(&t.principal, create.clone(), None, &cfg).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
    let search = t.command(Operation::Search);
    let err = validate(&t.principal, search.clone(), Some(&t.ctx), &cfg).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
    cfg.allow_fake_ckks = true;
    validate(&t.principal, create, None, &cfg).unwrap();
    validate(&t.principal, search, Some(&t.ctx), &cfg).unwrap();
}

#[test]
fn client_payload_key_epoch_and_shape() {
    let c = fx(Profile::ClientCkksStorage);
    let with_env = |f: &dyn Fn(&mut sec_protocol::wire::SealedEnvelopeWire)| {
        let mut r = record_for(&c.manifest, "r1");
        f(r.client_payload.as_mut().unwrap());
        sign_rec(&c.manifest, r)
    };
    let r = with_env(&|e| e.key_epoch.0 += 1);
    assert_eq!(code(c.run(c.write(vec![r]))), ErrorCode::ContextMismatch);
    let r = with_env(&|e| e.key_id = kid("other-key"));
    assert_eq!(code(c.run(c.write(vec![r]))), ErrorCode::ContextMismatch);
    for bad in [
        with_env(&|e| e.version = 1),
        with_env(&|e| e.nonce = vec![0; 8]),
        with_env(&|e| e.ciphertext = vec![0; 4]),
        with_env(&|e| e.writer_epoch = 1),
    ] {
        assert_eq!(code(c.run(c.write(vec![bad]))), ErrorCode::InvalidArgument);
    }
    // Client payloads need client_aead protection.
    let mut m = manifest_for(Profile::ClientCkksStorage, COLLECTION);
    m.payload_protection = PayloadProtection::None;
    let none = fx_from(m, CollectionStatus::Active);
    let r = record_for(&none.manifest, "r1");
    assert_eq!(
        code(none.run(none.write(vec![r]))),
        ErrorCode::PolicyMismatch
    );
}

#[test]
fn private_commit_incarnation_mismatch() {
    let p = fx(Profile::PrivateAnnIdsHidden);
    let mut b = p.binding(SessionKind::Search);
    b.incarnation_id = IncarnationId(Uuid::from_u128(77));
    assert_eq!(
        code(p.run(p.commit_cmd(p.commit_request(b)))),
        ErrorCode::ContextMismatch
    );
}

// ---------------------------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------------------------

#[test]
fn record_signatures() {
    for profile in [Profile::ClientCkksStorage, Profile::TrustedCkks] {
        let f = fx(profile);
        let good = if profile == Profile::TrustedCkks {
            trusted_cipher_record(&f.manifest, "r1")
        } else {
            record_for(&f.manifest, "r1")
        };
        f.run(f.write(vec![good.clone()])).unwrap();

        let mut missing = good.clone();
        missing.signature = None;
        let mut forged = good.clone();
        forged.signature.as_mut().unwrap().bytes[0] ^= 1;
        let mut tampered = good.clone();
        tampered
            .public
            .insert(fp("category"), PublicValue::Keyword("sports".into()));
        let mut unknown_key = good.clone();
        unknown_key.signature.as_mut().unwrap().key_id = kid("owner-9");
        let mut wrong_signer = good.clone();
        wrong_signer.signature = None;
        wrong_signer.signature = Some(sec_crypto::sign::sign_record(
            &other_key(),
            &owner_id(),
            scope(&f.manifest),
            &wrong_signer,
        ));
        // Signed for another collection.
        let other = manifest_for(profile, NEW_COLLECTION);
        let rebound = sign_rec(&other, good.clone());
        for (name, r) in [
            ("missing", missing),
            ("forged", forged),
            ("tampered", tampered),
            ("unknown key id", unknown_key),
            ("wrong signer", wrong_signer),
            ("other collection", rebound),
        ] {
            assert_eq!(
                code(f.run(f.write(vec![r]))),
                ErrorCode::SignatureInvalid,
                "{profile:?} {name}"
            );
        }
    }
}

/// Every search of a batch passes the checks of a single search; one failure refuses the batch.
#[test]
fn batch_search_validates_every_search() {
    let t = fx(Profile::TrustedCkks);
    let batch = |searches: Vec<SearchRequest>| Command::SearchBatch {
        collection_id: t.cid(),
        request: SearchBatchRequest {
            tenant_id: tenant(),
            searches,
        },
    };
    let signed = t.cipher_query(ckks_ct(64), 10, Some(3));
    let mut plain = t.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 1.0]));
    plain.request_id = rid("plain-1");
    plain.revision = Some(3);
    match t.run(batch(vec![signed.clone(), plain.clone()])).unwrap() {
        ExecutionPlan::SearchTrustedCkksBatch(plans) => {
            assert_eq!(plans.len(), 2);
            assert_eq!(plans[0].request_id, signed.request_id);
            assert_eq!(plans[1].request_id, plain.request_id);
        }
        other => panic!("{:?}", other.operation()),
    }
    let mut forged = signed.clone();
    forged.limit += 1;
    let mut zero = plain.clone();
    zero.limit = 0;
    let mut bad_filter = plain.clone();
    bad_filter.filter = Some(kw("not_public", "x"));
    let mut other_revision = plain.clone();
    other_revision.revision = Some(4);
    let mut foreign = plain.clone();
    foreign.tenant_id = other_tenant();
    for (name, bad, expect) in [
        ("forged signature", forged, ErrorCode::SignatureInvalid),
        ("limit", zero, ErrorCode::InvalidArgument),
        (
            "another revision",
            other_revision,
            ErrorCode::InvalidArgument,
        ),
        ("another tenant", foreign, ErrorCode::PermissionDenied),
        (
            "the same search twice",
            plain.clone(),
            ErrorCode::InvalidArgument,
        ),
    ] {
        assert_eq!(
            code(t.run(batch(vec![plain.clone(), bad]))),
            expect,
            "{name}"
        );
    }
    let single = t.run(t.search_cmd(bad_filter.clone())).unwrap_err().code;
    assert_eq!(code(t.run(batch(vec![bad_filter]))), single);
    assert_eq!(code(t.run(batch(vec![]))), ErrorCode::InvalidArgument);
    let many = (0..=MAX_SEARCH_BATCH)
        .map(|i| {
            let mut s = plain.clone();
            s.request_id = rid(&format!("p-{i}"));
            s
        })
        .collect();
    assert_eq!(code(t.run(batch(many))), ErrorCode::LimitExceeded);
}

/// The export digest binds everything the request asks for.
#[test]
fn export_request_digest_binds_the_request() {
    let f = fx(Profile::ManagedPayload);
    let Command::CreateExport {
        collection_id: c,
        request,
    } = f.command(Operation::CreateExport)
    else {
        unreachable!()
    };
    let digest = request.request_digest(&c);
    assert_eq!(digest, request.clone().request_digest(&c));
    let mut paged = request.clone();
    paged.paged = !paged.paged;
    let mut pinned = request.clone();
    pinned.revision = Some(7);
    let mut renamed = request.clone();
    renamed.request_id = rid("another");
    for changed in [&paged, &pinned, &renamed] {
        assert_ne!(changed.request_digest(&c), digest);
    }
    assert_ne!(request.request_digest(&collection_id(0xBEEF)), digest);
}

#[test]
fn ckks_query_signature_binds_request() {
    let t = fx(Profile::TrustedCkks);
    let ok = t.cipher_query(ckks_ct(64), 10, Some(3));
    match t.run(t.search_cmd(ok.clone())).unwrap() {
        ExecutionPlan::SearchTrustedCkks(s) => match s.query {
            CkksQueryPlan::Cipher {
                ciphertext_digest,
                signer,
                ..
            } => {
                assert_eq!(ciphertext_digest, sha256(&ckks_ct(64).ciphertext));
                assert_eq!(signer, owner_id());
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{:?}", other.operation()),
    }
    let mut changed_limit = ok.clone();
    changed_limit.limit = 11;
    let mut changed_rev = ok.clone();
    changed_rev.revision = Some(4);
    let mut changed_id = ok.clone();
    changed_id.request_id = rid("search-2");
    let mut changed_ct = ok.clone();
    if let SearchQuery::Ckks { ciphertext, .. } = &mut changed_ct.query {
        ciphertext.ciphertext[0] ^= 1;
    }
    let mut unknown = ok.clone();
    if let SearchQuery::Ckks { signature, .. } = &mut unknown.query {
        signature.key_id = kid("owner-9");
    }
    // The filter, with_public and the expiry are signed too.
    let mut changed_filter = ok.clone();
    changed_filter.filter = Some(kw("category", "x"));
    let mut changed_public = ok.clone();
    changed_public.with_public = !ok.with_public;
    let mut changed_expiry = ok.clone();
    if let SearchQuery::Ckks {
        expires_at_unix_ms, ..
    } = &mut changed_expiry.query
    {
        *expires_at_unix_ms += 1;
    }
    for req in [
        changed_limit,
        changed_rev,
        changed_id,
        changed_ct,
        unknown,
        changed_public,
        changed_expiry,
    ] {
        assert_eq!(code(t.run(t.search_cmd(req))), ErrorCode::SignatureInvalid);
    }
    assert_eq!(
        code(t.run(t.search_cmd(changed_filter))),
        ErrorCode::SignatureInvalid,
        "the filter is signed"
    );
    // An expired authorization is refused (beyond the clock skew).
    let mut late = cfg();
    late.now_ms = NOW + 60_000 + late.max_clock_skew_ms + 1;
    let err = validate(&t.principal, t.search_cmd(ok.clone()), Some(&t.ctx), &late).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[test]
fn manifest_signatures_and_authority_on_create() {
    let f = fx(Profile::ManagedPayload);
    for profile in ALL_PROFILES {
        let m = manifest_for(profile, NEW_COLLECTION);
        let create = |sig| {
            Command::CreateCollection(CreateCollectionRequest {
                request_id: rid("c"),
                manifest: m.clone(),
                owner_signature: sig,
            })
        };
        match f.run(create(owner_signature(&m))).unwrap() {
            ExecutionPlan::CreateCollection(c) => {
                assert_eq!(c.manifest_digest, m.manifest_digest());
                assert_eq!(c.policy_digest, m.policy_digest());
                match c.manifest {
                    ManifestToStore::OwnerSigned(_) => assert!(profile.is_client_keyed()),
                    ManifestToStore::ServiceToSign(_) => assert!(!profile.is_client_keyed()),
                }
            }
            other => panic!("{:?}", other.operation()),
        }
        if profile.is_client_keyed() {
            assert_eq!(code(f.run(create(None))), ErrorCode::SignatureInvalid);
            let mut forged = owner_signature(&m).unwrap();
            forged.bytes[5] ^= 1;
            assert_eq!(
                code(f.run(create(Some(forged)))),
                ErrorCode::SignatureInvalid
            );
            let foreign = sign_manifest(&other_key(), &kid("owner-9"), &m);
            assert_eq!(
                code(f.run(create(Some(foreign)))),
                ErrorCode::SignatureInvalid
            );
        } else {
            let sig = sign_manifest(&owner_key(), &owner_id(), &m);
            assert_eq!(code(f.run(create(Some(sig)))), ErrorCode::InvalidArgument);
        }
    }
    // Managed manifest naming a different service key.
    let mut m = manifest_for(Profile::ManagedPayload, NEW_COLLECTION);
    m.authority = AuthorityRef::Service {
        key: other_key().key_ref(service_id()),
    };
    let cmd = Command::CreateCollection(CreateCollectionRequest {
        request_id: rid("c"),
        manifest: m,
        owner_signature: None,
    });
    assert_eq!(code(f.run(cmd)), ErrorCode::PolicyMismatch);
    // Client-keyed manifest claiming the service authority.
    let mut m = manifest_for(Profile::ClientCkksStorage, NEW_COLLECTION);
    m.authority = AuthorityRef::Service {
        key: service_key().key_ref(service_id()),
    };
    let cmd = Command::CreateCollection(CreateCollectionRequest {
        request_id: rid("c"),
        owner_signature: owner_signature(&m),
        manifest: m,
    });
    assert_eq!(code(f.run(cmd)), ErrorCode::PolicyMismatch);
}

#[test]
fn private_commit_signatures() {
    let p = fx(Profile::PrivateAnnIdsVisible);
    let mut req = p.commit_request(p.binding(SessionKind::Search));
    req.signature.bytes[0] ^= 1;
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::SignatureInvalid);

    let mut req = p.commit_request(p.binding(SessionKind::Search));
    req.new_head.signature = sign_head(&other_key(), &owner_id(), &req.new_head.head);
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::SignatureInvalid);

    let mut req = p.commit_request(p.binding(SessionKind::Search));
    req.signature = sign_private_commit(&other_key(), &kid("owner-9"), &req.binding);
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::SignatureInvalid);

    // Unknown owner key id at session open.
    let mut cmd = p.open(SessionKind::Search);
    if let Command::PrivateOpenSession { request, .. } = &mut cmd {
        request.owner_key_id = kid("owner-9");
    }
    assert_eq!(code(p.run(cmd)), ErrorCode::SignatureInvalid);
}

// ---------------------------------------------------------------------------------------------
// Record field rules per profile, public fields
// ---------------------------------------------------------------------------------------------

#[test]
fn record_fields_per_profile() {
    let m = fx(Profile::ManagedPayload);
    let base = record_for(&m.manifest, "r1");
    let mut with_ckks = base.clone();
    with_ckks.ckks = Some(ckks_ct(8));
    let mut with_payload = base.clone();
    with_payload.client_payload = Some(client_envelope(&m.manifest));
    let mut with_sig = base.clone();
    with_sig.signature =
        Some(owner_signature(&manifest_for(Profile::ClientCkksStorage, 1)).unwrap());
    let mut no_vector = base.clone();
    no_vector.vector = None;
    let mut empty_protected = base.clone();
    empty_protected.protected = Some(BTreeMap::new());
    for r in [
        with_ckks,
        with_payload,
        with_sig,
        no_vector,
        empty_protected,
    ] {
        assert_eq!(code(m.run(m.write(vec![r]))), ErrorCode::InvalidArgument);
    }

    let t = fx(Profile::TrustedCkks);
    let base = record_for(&t.manifest, "r1");
    let mut both = base.clone();
    both.ckks = Some(ckks_ct(8));
    let neither = empty_record("r1");
    let mut protected = base.clone();
    protected.protected = Some(BTreeMap::from([(fp("body"), "x".to_string())]));
    let mut payload = trusted_cipher_record(&t.manifest, "r1");
    payload.client_payload = Some(client_envelope(&t.manifest));
    let payload = sign_rec(&t.manifest, payload);
    let mut signed_plain = base.clone();
    signed_plain.signature = trusted_cipher_record(&t.manifest, "r1").signature;
    for r in [both, neither, protected, payload, signed_plain] {
        assert_eq!(code(t.run(t.write(vec![r]))), ErrorCode::InvalidArgument);
    }
    // Plaintext ingest disabled by the manifest.
    let mut nm = manifest_for(Profile::TrustedCkks, COLLECTION);
    nm.ckks.as_mut().unwrap().trusted_plaintext_ingest = false;
    let strict = fx_from(nm, CollectionStatus::Active);
    let r = record_for(&strict.manifest, "r1");
    assert_eq!(
        code(strict.run(strict.write(vec![r]))),
        ErrorCode::PolicyMismatch
    );
    let req = strict.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]));
    assert_eq!(
        code(strict.run(strict.search_cmd(req))),
        ErrorCode::PolicyMismatch
    );
    let r = trusted_cipher_record(&strict.manifest, "r1");
    strict.run(strict.write(vec![r])).unwrap();

    let c = fx(Profile::ClientCkksStorage);
    let base = record_for(&c.manifest, "r1");
    let mut vector = base.clone();
    vector.vector = Some(vec![1.0; 4]);
    let mut protected = base.clone();
    protected.protected = Some(BTreeMap::from([(fp("body"), "x".to_string())]));
    let mut no_ckks = base.clone();
    no_ckks.ckks = None;
    for r in [vector, protected, no_ckks] {
        let r = sign_rec(&c.manifest, r);
        assert_eq!(code(c.run(c.write(vec![r]))), ErrorCode::InvalidArgument);
    }
}

#[test]
fn public_fields_follow_the_allowlist() {
    let f = fx(Profile::ManagedPayload);
    let with_public = |k: &str, v: PublicValue| {
        let mut r = record_for(&f.manifest, "r1");
        r.public.insert(fp(k), v);
        r
    };
    for (k, v) in [
        ("unlisted", PublicValue::Keyword("x".into())),
        ("year", PublicValue::Keyword("1999".into())),
        ("flag", PublicValue::Integer(1)),
        ("category", PublicValue::Bool(true)),
        ("meta", PublicValue::Keyword("x".into())),
        ("score", PublicValue::Integer(1 << 60)),
    ] {
        assert_eq!(
            code(f.run(f.write(vec![with_public(k, v)]))),
            ErrorCode::PolicyMismatch,
            "{k}"
        );
    }
    assert_eq!(
        code(f.run(f.write(vec![with_public("score", PublicValue::Float(f64::NAN))]))),
        ErrorCode::InvalidArgument
    );
    // Integers widen to float fields.
    match f
        .run(f.write(vec![with_public("score", PublicValue::Integer(7))]))
        .unwrap()
    {
        ExecutionPlan::WriteManaged(w) => {
            assert_eq!(w.records[0].public[&fp("score")], PublicValue::Float(7.0))
        }
        other => panic!("{:?}", other.operation()),
    }
}

#[test]
fn protected_paths_never_overlap_public_paths() {
    let f = fx(Profile::ManagedPayload);
    let with_protected = |paths: &[&str]| {
        let mut r = record_for(&f.manifest, "r1");
        r.protected = Some(
            paths
                .iter()
                .map(|p| (fp(p), "secret".to_string()))
                .collect(),
        );
        r
    };
    // Equal to, parent of, child of the allowlisted `meta.lang`.
    for p in ["meta.lang", "meta", "meta.lang.code", "category"] {
        assert_eq!(
            code(f.run(f.write(vec![with_protected(&[p])]))),
            ErrorCode::PolicyMismatch,
            "{p}"
        );
    }
    // Protected paths overlapping each other.
    assert_eq!(
        code(f.run(f.write(vec![with_protected(&["doc", "doc.body"])]))),
        ErrorCode::InvalidArgument
    );
    f.run(f.write(vec![with_protected(&["doc.body", "doc.title", "metadata"])]))
        .unwrap();

    // A public value on a path the store has seen as protected.
    let g = fx_with(
        Profile::ManagedPayload,
        CollectionStatus::Active,
        false,
        vec![fp("meta")],
    );
    let mut r = record_for(&g.manifest, "r1");
    r.public
        .insert(fp("meta.lang"), PublicValue::Keyword("en".into()));
    assert_eq!(code(g.run(g.write(vec![r]))), ErrorCode::PolicyMismatch);
}

// ---------------------------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------------------------

fn search_with(f: &Fx, filter: PublicFilter) -> Command {
    let mut req = f.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]));
    req.filter = Some(filter);
    f.search_cmd(req)
}

fn kw(path: &str, v: &str) -> PublicFilter {
    PublicFilter::Match {
        path: fp(path),
        value: PublicValue::Keyword(v.into()),
    }
}

#[test]
fn filters_reject_protected_paths_parents_and_children() {
    let f = fx_with(
        Profile::ManagedPayload,
        CollectionStatus::Active,
        false,
        vec![fp("doc.secret"), fp("meta")],
    );
    for path in [
        "doc.secret",
        "doc",
        "doc.secret.inner",
        "meta.lang",
        "meta",
        "unlisted",
    ] {
        assert_eq!(
            code(f.run(search_with(&f, kw(path, "x")))),
            ErrorCode::PolicyMismatch,
            "{path}"
        );
        let range = PublicFilter::Range {
            path: fp(path),
            gte: Some(1.0),
            lte: None,
        };
        assert_eq!(
            code(f.run(search_with(&f, range))),
            ErrorCode::PolicyMismatch,
            "{path}"
        );
    }
    // Nested inside and/or/not as well.
    let nested = PublicFilter::And(vec![
        kw("category", "a"),
        PublicFilter::Not(Box::new(PublicFilter::Or(vec![kw("doc", "x")]))),
    ]);
    assert_eq!(
        code(f.run(search_with(&f, nested))),
        ErrorCode::PolicyMismatch
    );
}

#[test]
fn filter_kinds_float_equality_and_shape() {
    let f = fx(Profile::TrustedCkks);
    let float_match = PublicFilter::Match {
        path: fp("score"),
        value: PublicValue::Float(0.5),
    };
    assert_eq!(
        code(f.run(search_with(&f, float_match))),
        ErrorCode::UnsupportedCapability
    );
    let int_on_float = PublicFilter::Match {
        path: fp("score"),
        value: PublicValue::Integer(1),
    };
    assert_eq!(
        code(f.run(search_with(&f, int_on_float))),
        ErrorCode::UnsupportedCapability
    );
    let float_on_int = PublicFilter::Match {
        path: fp("year"),
        value: PublicValue::Float(1999.0),
    };
    assert_eq!(
        code(f.run(search_with(&f, float_on_int))),
        ErrorCode::UnsupportedCapability
    );
    assert_eq!(
        code(f.run(search_with(&f, kw("year", "1999")))),
        ErrorCode::PolicyMismatch
    );
    let range_on_kw = PublicFilter::Range {
        path: fp("category"),
        gte: Some(0.0),
        lte: None,
    };
    assert_eq!(
        code(f.run(search_with(&f, range_on_kw))),
        ErrorCode::PolicyMismatch
    );
    for (gte, lte) in [(None, None), (Some(2.0), Some(1.0)), (Some(f64::NAN), None)] {
        let r = PublicFilter::Range {
            path: fp("score"),
            gte,
            lte,
        };
        assert_eq!(code(f.run(search_with(&f, r))), ErrorCode::InvalidArgument);
    }
    assert_eq!(
        code(f.run(search_with(&f, PublicFilter::And(vec![])))),
        ErrorCode::InvalidArgument
    );
    let mut deep = kw("category", "a");
    for _ in 0..sec_policy::MAX_FILTER_DEPTH {
        deep = PublicFilter::Not(Box::new(deep));
    }
    assert_eq!(code(f.run(search_with(&f, deep))), ErrorCode::LimitExceeded);
    let wide = PublicFilter::Or(
        (0..sec_policy::MAX_FILTER_NODES)
            .map(|_| kw("category", "a"))
            .collect(),
    );
    assert_eq!(code(f.run(search_with(&f, wide))), ErrorCode::LimitExceeded);

    let ok = PublicFilter::And(vec![
        kw("category", "news"),
        PublicFilter::Match {
            path: fp("flag"),
            value: PublicValue::Bool(true),
        },
        PublicFilter::Not(Box::new(PublicFilter::Match {
            path: fp("year"),
            value: PublicValue::Integer(2001),
        })),
        PublicFilter::Range {
            path: fp("score"),
            gte: Some(0.1),
            lte: Some(0.9),
        },
    ]);
    match f.run(search_with(&f, ok.clone())).unwrap() {
        ExecutionPlan::SearchTrustedCkks(s) => assert_eq!(s.filter, Some(ok)),
        other => panic!("{:?}", other.operation()),
    }
}

#[test]
fn managed_search_rules() {
    let f = fx(Profile::ManagedPayload);
    let mut req = f.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]));
    req.revision = Some(1);
    assert_eq!(
        code(f.run(f.search_cmd(req))),
        ErrorCode::UnsupportedCapability
    );
    let t = fx(Profile::TrustedCkks);
    let req = t.cipher_query(ckks_ct(16), 10, None);
    assert_eq!(
        code(f.run(f.search_cmd(req))),
        ErrorCode::UnsupportedCapability
    );
}

// ---------------------------------------------------------------------------------------------
// ids_hidden and private profiles
// ---------------------------------------------------------------------------------------------

#[test]
fn ids_hidden_refuses_per_record_projection() {
    let p = fx(Profile::PrivateAnnIdsHidden);
    // Import with records (logical ids + public fields) into a private collection.
    let mut req = p.import_request();
    let mut r = empty_record("leak");
    r.public
        .insert(fp("category"), PublicValue::Keyword("x".into()));
    req.records = vec![r];
    assert_eq!(code(p.run(Command::Import(req))), ErrorCode::PolicyMismatch);
    let v = fx(Profile::PrivateAnnIdsVisible);
    let mut req = v.import_request();
    req.records = vec![empty_record("r1")];
    assert_eq!(code(v.run(Command::Import(req))), ErrorCode::PolicyMismatch);
    // Without records the import is accepted and carries no records.
    match p.run(Command::Import(p.import_request())).unwrap() {
        ExecutionPlan::Import(i) => assert!(matches!(i.records, ImportRecords::None)),
        other => panic!("{:?}", other.operation()),
    }
    // A manifest that would project public fields.
    let mut m = manifest_for(Profile::PrivateAnnIdsHidden, NEW_COLLECTION);
    m.public_fields = vec![sec_protocol::manifest::PublicField {
        path: fp("category"),
        kind: sec_protocol::profile::PublicFieldKind::Keyword,
    }];
    let cmd = Command::CreateCollection(CreateCollectionRequest {
        request_id: rid("c"),
        owner_signature: owner_signature(&m),
        manifest: m,
    });
    assert_eq!(code(p.run(cmd)), ErrorCode::PolicyMismatch);
    // Exports of private collections are bucket-level only.
    match p.run(p.command(Operation::CreateExport)).unwrap() {
        ExecutionPlan::CreateExport { content, .. } => {
            assert_eq!(content, ExportContent::OramBuckets)
        }
        other => panic!("{:?}", other.operation()),
    }
    // Server-side search, record reads and writes never reach a private collection.
    for op in [
        Operation::Search,
        Operation::SearchBatch,
        Operation::GetRecords,
        Operation::WriteRecords,
    ] {
        assert_eq!(code(p.run(p.command(op))), ErrorCode::UnsupportedCapability);
    }
}

#[test]
fn private_read_windows_follow_the_budget() {
    let p = fx(Profile::PrivateAnnIdsVisible);
    // Budget: 3 hnsw rounds × 2 leaves (h = 3), then 1 result round × 3 leaves (h = 2).
    for (seq, index, leaves) in [
        (0, "hnsw", vec![0, 7]),
        (2, "hnsw", vec![3, 3]),
        (3, "result", vec![0, 3, 3]),
    ] {
        match p.run(p.read(seq, index, leaves.clone())).unwrap() {
            ExecutionPlan::PrivateRead(r) => {
                assert_eq!(r.leaves, leaves);
                assert_eq!((r.seq, r.index.as_str()), (seq, index));
            }
            other => panic!("{:?}", other.operation()),
        }
    }
    assert_eq!(
        code(p.run(p.read(4, "result", vec![0, 1, 2]))),
        ErrorCode::BudgetExceeded
    );
    assert_eq!(
        code(p.run(p.read(0, "result", vec![0, 1, 2]))),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        code(p.run(p.read(3, "hnsw", vec![0, 1]))),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        code(p.run(p.read(0, "hnsw", vec![0]))),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        code(p.run(p.read(0, "hnsw", vec![0, 8]))),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        code(p.run(p.read(3, "result", vec![0, 1, 4]))),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        code(p.run(p.read(0, "graph", vec![0, 1]))),
        ErrorCode::InvalidArgument
    );
    let mut cmd = p.read(0, "hnsw", vec![0, 1]);
    if let Command::PrivateRead { session_id, .. } = &mut cmd {
        *session_id = SessionId(Uuid::from_u128(1));
    }
    assert_eq!(code(p.run(cmd)), ErrorCode::InvalidArgument);
}

#[test]
fn private_stage_buckets() {
    let p = fx(Profile::PrivateAnnIdsVisible);
    p.run(p.stage(vec![p.bucket("hnsw", 0, 6), p.bucket("hnsw", 14, 6)]))
        .unwrap();
    let mut short = p.bucket("hnsw", 0, 6);
    short.ciphertext.pop();
    for buckets in [
        vec![],
        vec![short],
        vec![p.bucket("hnsw", 15, 6)],
        vec![p.bucket("hnsw", 2, 6), p.bucket("hnsw", 1, 6)],
        vec![p.bucket("hnsw", 2, 6), p.bucket("hnsw", 2, 6)],
    ] {
        assert_eq!(code(p.run(p.stage(buckets))), ErrorCode::InvalidArgument);
    }
    // At or below the head's access revision: certainly stale.
    assert_eq!(
        code(p.run(p.stage(vec![p.bucket("hnsw", 0, 5)]))),
        ErrorCode::StaleRevision
    );
}

#[test]
fn private_commit_structure() {
    let p = fx(Profile::PrivateAnnIdsVisible);
    let ok = p.commit_request(p.binding(SessionKind::Search));
    p.run(p.commit_cmd(ok.clone())).unwrap();

    // Binding rules (re-signed so only the rule fails).
    let resign = |mut b: sec_protocol::wire::PrivateCommitBinding| {
        p.commit_request({
            b.writeback_digest = d(6);
            b
        })
    };
    let mut b = p.binding(SessionKind::Search);
    b.new_access_revision = 7;
    assert_eq!(
        code(p.run(p.commit_cmd(resign(b)))),
        ErrorCode::InvalidArgument
    );
    let mut b = p.binding(SessionKind::Search);
    b.new_root_set.pop();
    assert_eq!(
        code(p.run(p.commit_cmd(resign(b)))),
        ErrorCode::InvalidArgument
    );
    let mut b = p.binding(SessionKind::Search);
    b.new_root_set.reverse();
    assert_eq!(
        code(p.run(p.commit_cmd(resign(b)))),
        ErrorCode::InvalidArgument
    );
    let mut b = p.binding(SessionKind::Search);
    b.recovery_grant_digest = Some(d(8));
    assert_eq!(
        code(p.run(p.commit_cmd(resign(b)))),
        ErrorCode::InvalidArgument
    );
    let mut b = p.binding(SessionKind::Recovery {
        original_session_id: SessionId(Uuid::from_u128(1)),
    });
    b.recovery_grant_digest = None;
    assert_eq!(
        code(p.run(p.commit_cmd(resign(b)))),
        ErrorCode::InvalidArgument
    );
    let mut b = p.binding(SessionKind::Search);
    b.old_access_revision = 3;
    b.new_access_revision = 4;
    assert_eq!(
        code(p.run(p.commit_cmd(resign(b)))),
        ErrorCode::StaleRevision
    );
    // Genesis on a loaded collection.
    let b = p.binding(SessionKind::Genesis);
    assert_eq!(
        code(p.run(p.commit_cmd(resign(b)))),
        ErrorCode::StaleRevision
    );
    let g = fx_with(
        Profile::PrivateAnnIdsHidden,
        CollectionStatus::Active,
        true,
        vec![],
    );
    g.run(g.commit_cmd(g.commit_request(g.binding(SessionKind::Genesis))))
        .unwrap();

    // New head must match the binding.
    let mut req = ok.clone();
    req.new_head.head.data_generation = 2;
    req.new_head.signature = sign_head(&owner_key(), &owner_id(), &req.new_head.head);
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::InvalidArgument);
    let mut req = ok.clone();
    req.new_head.head.last_request_digest = Some(d(1));
    req.new_head.signature = sign_head(&owner_key(), &owner_id(), &req.new_head.head);
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::InvalidArgument);
    let mut req = ok.clone();
    req.new_head.head.manifest_digest = d(1);
    req.new_head.signature = sign_head(&owner_key(), &owner_id(), &req.new_head.head);
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::PolicyMismatch);

    // Writeback buckets.
    let mut req = ok.clone();
    req.buckets[0].bucket.write_revision = 7;
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::InvalidArgument);
    let mut req = ok.clone();
    req.buckets.push(req.buckets[0].clone());
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::InvalidArgument);
    let mut req = ok.clone();
    req.buckets.push(IndexedBucket {
        index: idx("result"),
        bucket: p.bucket("result", 0, 6),
    });
    p.run(p.commit_cmd(req)).unwrap();
    let mut req = ok;
    req.buckets[0].index = idx("graph");
    assert_eq!(code(p.run(p.commit_cmd(req))), ErrorCode::InvalidArgument);
}

#[test]
fn private_session_open_rules() {
    let p = fx(Profile::PrivateAnnIdsVisible);
    let with_ttl = |ttl| p.open_with(SessionKind::Search, ttl);
    assert_eq!(code(p.run(with_ttl(0))), ErrorCode::InvalidArgument);
    assert_eq!(
        code(p.run(with_ttl(24 * 3_600_000))),
        ErrorCode::LimitExceeded
    );
    match p.run(with_ttl(30_000)).unwrap() {
        ExecutionPlan::PrivateOpen(o) => {
            assert_eq!(o.expires_at_unix_ms, NOW + 30_000);
            assert_eq!(o.owner_key.key_id, owner_id());
            assert_eq!(o.budget.total_windows(), 4);
        }
        other => panic!("{:?}", other.operation()),
    }
    assert_eq!(
        code(p.run(p.open(SessionKind::Genesis))),
        ErrorCode::StaleRevision
    );
    match p.run(p.open(SessionKind::Search)).unwrap() {
        ExecutionPlan::PrivateOpen(o) => assert_eq!(o.baseline_revision, 5),
        other => panic!("{:?}", other.operation()),
    }
}

/// Only the owner opens private sessions: the open is signed over the kind, ttl and the head
/// it starts from (a session can leave the collection `recovery_required`).
#[test]
fn private_open_requires_the_owner_signature() {
    let p = fx(Profile::PrivateAnnIdsVisible);
    let tamper = |f: &dyn Fn(&mut sec_protocol::wire::OpenSessionRequest)| {
        let mut cmd = p.open(SessionKind::Search);
        if let Command::PrivateOpenSession { request, .. } = &mut cmd {
            f(request);
        }
        cmd
    };
    assert_eq!(
        code(p.run(tamper(&|r| r.ttl_ms = 30_000))),
        ErrorCode::SignatureInvalid,
        "ttl not signed"
    );
    assert_eq!(
        code(p.run(tamper(&|r| r.kind = SessionKind::Recovery {
            original_session_id: session_id()
        }))),
        ErrorCode::SignatureInvalid,
        "kind not signed"
    );
    assert_eq!(
        code(p.run(tamper(&|r| r.request_id = rid("open-2")))),
        ErrorCode::SignatureInvalid,
        "request id not signed"
    );
    assert_eq!(
        code(p.run(tamper(&|r| {
            r.owner_signature = sign_private_open(
                &other_key(),
                &owner_id(),
                &tenant(),
                &p.manifest.collection_id,
                &p.manifest.incarnation_id,
                &r.request_id,
                &r.kind,
                r.ttl_ms,
                r.baseline_revision,
                r.expires_at_unix_ms,
            )
        }))),
        ErrorCode::SignatureInvalid,
        "signed by another key"
    );
    // Correctly signed, but over another head.
    let stale = {
        let m = &p.manifest;
        let request_id = rid("open-1");
        let owner_signature = sign_private_open(
            &owner_key(),
            &owner_id(),
            &tenant(),
            &m.collection_id,
            &m.incarnation_id,
            &request_id,
            &SessionKind::Search,
            60_000,
            4,
            OWNER_EXPIRY,
        );
        tamper(&|r| {
            r.baseline_revision = 4;
            r.owner_signature = owner_signature.clone();
        })
    };
    assert_eq!(code(p.run(stale)), ErrorCode::StaleRevision);
    assert_eq!(
        code(p.run(tamper(&|r| r.expires_at_unix_ms += 1))),
        ErrorCode::SignatureInvalid,
        "expiry not signed"
    );
    // Correctly signed, but expired or too far in the future (N2: bounded replay window).
    let signed_until = |expires: u64| {
        let m = &p.manifest;
        let owner_signature = sign_private_open(
            &owner_key(),
            &owner_id(),
            &tenant(),
            &m.collection_id,
            &m.incarnation_id,
            &rid("open-1"),
            &SessionKind::Search,
            60_000,
            p.ctx.head().head.access_revision,
            expires,
        );
        tamper(&move |r| {
            r.expires_at_unix_ms = expires;
            r.owner_signature = owner_signature.clone();
        })
    };
    let c = cfg();
    assert_eq!(
        code(p.run(signed_until(NOW - c.max_clock_skew_ms))),
        ErrorCode::InvalidArgument,
        "expired"
    );
    assert_eq!(
        code(p.run(signed_until(
            NOW + c.max_request_ttl_ms + c.max_clock_skew_ms + 1
        ))),
        ErrorCode::InvalidArgument,
        "expiry beyond the request lifetime"
    );
    match p.run(p.open(SessionKind::Search)).unwrap() {
        ExecutionPlan::PrivateOpen(o) => {
            assert_eq!(
                o.owner_request.valid_until_ms,
                OWNER_EXPIRY + c.max_clock_skew_ms
            );
            let ExecutionPlan::PrivateOpen(o2) = p.run(p.open(SessionKind::Search)).unwrap() else {
                panic!("open");
            };
            assert_eq!(
                o.owner_request.digest, o2.owner_request.digest,
                "stable key"
            );
        }
        other => panic!("{:?}", other.operation()),
    }
}

#[test]
fn private_abandon_rules() {
    let p = fx(Profile::PrivateAnnIdsVisible);
    match p.run(p.abandon(5)).unwrap() {
        ExecutionPlan::PrivateAbandon(a) => {
            assert_eq!(a.baseline_revision, 5);
            assert_eq!(a.request_id, rid("abandon-1"));
        }
        other => panic!("{:?}", other.operation()),
    }
    assert_eq!(code(p.run(p.abandon(4))), ErrorCode::StaleRevision);
    let mut cmd = p.abandon(5);
    if let Command::PrivateAbandon { request, .. } = &mut cmd {
        request.baseline_revision = 4;
    }
    assert_eq!(code(p.run(cmd)), ErrorCode::SignatureInvalid);
    let mut cmd = p.abandon(5);
    if let Command::PrivateAbandon { request, .. } = &mut cmd {
        request.expires_at_unix_ms += 1;
    }
    assert_eq!(
        code(p.run(cmd)),
        ErrorCode::SignatureInvalid,
        "expiry signed"
    );
    let m = fx(Profile::ManagedPayload);
    assert_eq!(code(m.run(m.abandon(3))), ErrorCode::UnsupportedCapability);
}

// ---------------------------------------------------------------------------------------------
// Ack, import lineage, context verification
// ---------------------------------------------------------------------------------------------

#[test]
fn ack_checkpoint_rules() {
    for profile in [Profile::ManagedPayload, Profile::PrivateAnnIdsHidden] {
        let f = fx(profile);
        let mut cmd = f.command(Operation::AckOperation);
        if let Command::AckOperation { request, .. } = &mut cmd {
            request.checkpoint_commitment = match request.checkpoint_commitment {
                Some(_) => None,
                None => Some(d(7)),
            };
        }
        assert_eq!(code(f.run(cmd)), ErrorCode::InvalidArgument, "{profile:?}");
    }
}

fn export_of(m: &sec_protocol::manifest::SecurityManifest) -> ExportManifest {
    ExportManifest {
        export_id: ExportId(Uuid::from_u128(9)),
        tenant_id: m.tenant_id.clone(),
        collection_id: m.collection_id,
        incarnation_id: m.incarnation_id,
        profile: m.profile,
        manifest_digest: m.manifest_digest(),
        policy_digest: m.policy_digest(),
        data_generation: 3,
        access_revision: 3,
        root_set: Vec::<RootEntry>::new(),
        key_id: m.key_id.clone(),
        key_epoch: m.key_epoch,
        context_digest: m.context_digest,
        checkpoint_commitment: None,
        item_count: 1,
        content_digest: d(3),
        created_at_unix_ms: NOW,
    }
}

#[test]
fn import_lineage() {
    let f = fx(Profile::ClientCkksStorage);
    let with_source = |em: ExportManifest, key: &sec_crypto::sign::SigningKey| {
        let mut req = f.import_request();
        req.source = Some(sign_export_manifest(key, &service_id(), em));
        Command::Import(req)
    };
    match f
        .run(with_source(export_of(&f.manifest), &service_key()))
        .unwrap()
    {
        ExecutionPlan::Import(i) => {
            assert!(i.source.is_some());
            assert!(matches!(i.records, ImportRecords::ClientCkks(ref v) if v.len() == 1));
        }
        other => panic!("{:?}", other.operation()),
    }
    assert_eq!(
        code(f.run(with_source(export_of(&f.manifest), &other_key()))),
        ErrorCode::SignatureInvalid
    );
    let mut em = export_of(&f.manifest);
    em.tenant_id = other_tenant();
    assert_eq!(
        code(f.run(with_source(em, &service_key()))),
        ErrorCode::PermissionDenied
    );
    let mut em = export_of(&f.manifest);
    em.profile = Profile::ManagedPayload;
    assert_eq!(
        code(f.run(with_source(em, &service_key()))),
        ErrorCode::PolicyMismatch
    );
    let new = manifest_for(Profile::ClientCkksStorage, NEW_COLLECTION);
    let em = export_of(&new);
    assert_eq!(
        code(f.run(with_source(em, &service_key()))),
        ErrorCode::InvalidArgument
    );
    // Records in an import are signed for the *new* identity.
    let mut req = f.import_request();
    req.records = vec![record_for(&f.manifest, "old-binding")];
    assert_eq!(
        code(f.run(Command::Import(req))),
        ErrorCode::SignatureInvalid
    );
}

#[test]
fn collection_context_verification() {
    let cfg = cfg();
    let m = manifest_for(Profile::ManagedPayload, COLLECTION);
    let head = head_for(&m, false);
    let mut bad = signed(m.clone());
    bad.signature.bytes[0] ^= 1;
    let err = CollectionContext::verify(bad, head.clone(), CollectionStatus::Active, vec![], &cfg)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::IntegrityViolation);

    // Signed by a service key this deployment does not know.
    let mut foreign = m.clone();
    foreign.authority = AuthorityRef::Service {
        key: other_key().key_ref(service_id()),
    };
    let sig = sign_manifest(&other_key(), &service_id(), &foreign);
    let fhead = head_for(&foreign, false);
    let err = CollectionContext::verify(
        sec_protocol::manifest::SignedManifest {
            manifest: foreign.clone(),
            signature: sig.clone(),
        },
        fhead.clone(),
        CollectionStatus::Active,
        vec![],
        &cfg,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::IntegrityViolation);
    // ...unless it is a retired service key.
    let mut rotated: PolicyConfig = cfg.clone();
    rotated.retired_service_authorities = vec![other_key().key_ref(service_id())];
    CollectionContext::verify(
        sec_protocol::manifest::SignedManifest {
            manifest: foreign,
            signature: sig,
        },
        fhead,
        CollectionStatus::Active,
        vec![],
        &rotated,
    )
    .unwrap();

    // Head of another manifest.
    let other = manifest_for(Profile::ManagedPayload, NEW_COLLECTION);
    let err = CollectionContext::verify(
        signed(m.clone()),
        head_for(&other, false),
        CollectionStatus::Active,
        vec![],
        &cfg,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::IntegrityViolation);
    let mut h: SignedStateHead = head.clone();
    h.head.manifest_digest = d(1);
    let err = CollectionContext::verify(signed(m), h, CollectionStatus::Active, vec![], &cfg)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::IntegrityViolation);
}
