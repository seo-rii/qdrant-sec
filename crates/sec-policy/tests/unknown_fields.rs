//! Unknown fields are rejected by serde (`deny_unknown_fields`, spec §10) for every request DTO
//! and every nested request object, so they never reach the policy.

mod common;

use common::*;
use sec_policy::Command;
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::wire::{
    AbortSessionRequest, AckRequest, CreateCollectionRequest, CreateExportRequest,
    DeleteRecordsRequest, GetRecordsRequest, ImportRequest, OpenSessionRequest,
    PrivateCommitRequest, PublicFilter, PublicValue, ReadWindowRequest, SearchQuery, SearchRequest,
    SessionKind, StageBucketsRequest, WriteRecordsRequest,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use uuid::Uuid;

/// `value` round-trips; adding an unknown key to the object at each `pointer` fails.
fn assert_strict<T: Serialize + DeserializeOwned>(value: &T, pointers: &[&str]) {
    let json = serde_json::to_value(value).unwrap();
    let back: T = serde_json::from_value(json.clone()).expect("valid DTO round-trips");
    assert_eq!(serde_json::to_value(&back).unwrap(), json);
    for pointer in pointers {
        let mut bad = json.clone();
        let obj = bad
            .pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("{pointer} is not an object in {json}"));
        obj.insert("unexpected_field".into(), Value::from(1));
        let err = serde_json::from_value::<T>(bad);
        assert!(
            err.is_err(),
            "{} accepted an unknown field at {pointer}",
            std::any::type_name::<T>()
        );
    }
}

macro_rules! extract {
    ($cmd:expr, $variant:path) => {
        match $cmd {
            $variant { request, .. } => request,
            _ => unreachable!(),
        }
    };
}

#[test]
fn create_and_import_requests() {
    let f = fx(Profile::ClientCkksStorage);
    let Command::CreateCollection(create) = f.command(Operation::CreateCollection) else {
        unreachable!()
    };
    assert_strict::<CreateCollectionRequest>(
        &create,
        &[
            "",
            "/manifest",
            "/manifest/limits",
            "/manifest/ckks",
            "/manifest/owner_signing_keys/0",
            "/manifest/public_fields/0",
            "/owner_signature",
        ],
    );
    let p = fx(Profile::PrivateAnnIdsVisible);
    let Command::CreateCollection(create) = p.command(Operation::CreateCollection) else {
        unreachable!()
    };
    assert_strict::<CreateCollectionRequest>(
        &create,
        &[
            "/manifest/private_index",
            "/manifest/private_index/hnsw",
            "/manifest/private_index/hnsw_oram",
            "/manifest/private_index/result_oram",
            "/manifest/private_index/budget",
        ],
    );
    let m = fx(Profile::ManagedPayload);
    let Command::CreateCollection(create) = m.command(Operation::CreateCollection) else {
        unreachable!()
    };
    assert_strict::<CreateCollectionRequest>(
        &create,
        &["/manifest/authority", "/manifest/authority/key"],
    );

    let Command::Import(import) = f.command(Operation::Import) else {
        unreachable!()
    };
    assert_strict::<ImportRequest>(&import, &["", "/manifest", "/records/0"]);
}

#[test]
fn record_requests() {
    let f = fx(Profile::ClientCkksStorage);
    let write: WriteRecordsRequest =
        extract!(f.command(Operation::WriteRecords), Command::WriteRecords);
    assert_strict(
        &write,
        &[
            "",
            "/meta",
            "/records/0",
            "/records/0/ckks",
            "/records/0/client_payload",
            "/records/0/signature",
        ],
    );
    let m = fx(Profile::ManagedPayload);
    let write: WriteRecordsRequest =
        extract!(m.command(Operation::WriteRecords), Command::WriteRecords);
    assert_strict(&write, &["/records/0"]);
    let delete: DeleteRecordsRequest =
        extract!(f.command(Operation::DeleteRecords), Command::DeleteRecords);
    assert_strict(&delete, &["", "/meta"]);
    let get: GetRecordsRequest = extract!(f.command(Operation::GetRecords), Command::GetRecords);
    assert_strict(&get, &[""]);
}

#[test]
fn search_requests() {
    let t = fx(Profile::TrustedCkks);
    let mut plain: SearchRequest = t.search(SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]));
    plain.filter = Some(PublicFilter::And(vec![
        PublicFilter::Match {
            path: fp("category"),
            value: PublicValue::Keyword("a".into()),
        },
        PublicFilter::Range {
            path: fp("score"),
            gte: Some(0.0),
            lte: None,
        },
    ]));
    // `/query` is the externally tagged enum object; an extra key next to the tag fails too.
    assert_strict(
        &plain,
        &[
            "",
            "/query",
            "/filter",
            "/filter/and/0/match",
            "/filter/and/1/range",
        ],
    );
    let cipher = t.cipher_query(ckks_ct(16), 5, Some(2));
    assert_strict(
        &cipher,
        &[
            "/query",
            "/query/ckks",
            "/query/ckks/ciphertext",
            "/query/ckks/signature",
        ],
    );
}

#[test]
fn private_requests() {
    let p = fx(Profile::PrivateAnnIdsHidden);
    let open: OpenSessionRequest = extract!(
        p.command(Operation::PrivateOpenSession),
        Command::PrivateOpenSession
    );
    assert_strict(&open, &[""]);
    let recover: OpenSessionRequest = extract!(
        p.command(Operation::PrivateRecover),
        Command::PrivateOpenSession
    );
    assert_strict(&recover, &["", "/kind"]);
    let read: ReadWindowRequest = extract!(p.command(Operation::PrivateRead), Command::PrivateRead);
    assert_strict(&read, &[""]);
    let stage: StageBucketsRequest =
        extract!(p.stage(vec![p.bucket("hnsw", 0, 6)]), Command::PrivateStage);
    assert_strict(&stage, &["", "/buckets/0"]);
    let commit: PrivateCommitRequest =
        extract!(p.command(Operation::PrivateCommit), Command::PrivateCommit);
    assert_strict(
        &commit,
        &[
            "",
            "/binding",
            "/binding/old_root_set/0",
            "/binding/new_root_set/0",
            "/signature",
            "/new_head",
            "/new_head/head",
            "/buckets/0",
            "/buckets/0/bucket",
        ],
    );
    let mut recovery = p.binding(SessionKind::Recovery {
        original_session_id: sec_protocol::ids::SessionId(Uuid::from_u128(1)),
    });
    recovery.recovery_grant_digest = Some(d(8));
    assert_strict(&p.commit_request(recovery), &["/binding/kind"]);
    let abort: AbortSessionRequest =
        extract!(p.command(Operation::PrivateAbort), Command::PrivateAbort);
    assert_strict(&abort, &[""]);
}

/// Unit variants of the internally tagged `SessionKind` (`{"kind": "search"}`).
#[test]
fn session_kind_unit_variants() {
    for kind in [SessionKind::Search, SessionKind::Genesis] {
        assert_strict(&kind, &[""]);
    }
    let id = Uuid::from_u128(1).to_string();
    for bad in [
        serde_json::json!({"kind": "search", "original_session_id": id}),
        serde_json::json!({"kind": "recovery"}),
        serde_json::json!({"kind": "append"}),
    ] {
        assert!(
            serde_json::from_value::<SessionKind>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    assert_eq!(
        serde_json::to_value(SessionKind::Search).unwrap(),
        serde_json::json!({"kind": "search"})
    );
}

#[test]
fn operation_and_export_requests() {
    let f = fx(Profile::ManagedPayload);
    let ack: AckRequest = extract!(f.command(Operation::AckOperation), Command::AckOperation);
    assert_strict(&ack, &[""]);
    let export: CreateExportRequest =
        extract!(f.command(Operation::CreateExport), Command::CreateExport);
    assert_strict(&export, &[""]);
}
