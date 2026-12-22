//! Golden JSON of the shared response views (`sec_protocol::views`): the service serializes
//! and the SDK deserializes these exact types, so their wire shape is pinned here, and
//! additional fields from a newer service are accepted (forward compatibility).

use std::str::FromStr;

use sec_protocol::Digest32;
use sec_protocol::ids::{CollectionId, ExportId, KeyEpoch, KeyId};
use sec_protocol::routes;
use sec_protocol::views::{
    CkksPublicView, DeletedView, ExportState, ExportStatusView, ManagedKeyInfo, RotateKeyView,
};
use sec_protocol::wire::CollectionStatus;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn cid() -> CollectionId {
    CollectionId::from_str("32345678-90ab-cdef-1234-567890abcdef").unwrap()
}

/// `v` serializes to exactly `golden`, and `golden` plus an unknown field parses back to `v`.
fn pin<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(v: &T, golden: Value) {
    assert_eq!(serde_json::to_value(v).unwrap(), golden);
    let mut extended = golden.clone();
    extended
        .as_object_mut()
        .unwrap()
        .insert("added_by_a_newer_service".into(), json!(1));
    assert_eq!(&serde_json::from_value::<T>(extended).unwrap(), v);
}

#[test]
fn response_views_are_pinned() {
    pin(
        &CkksPublicView {
            context_digest: Digest32([1; 32]),
            crypto_context: vec![1, 2, 3],
            public_key: vec![4, 5],
        },
        json!({
            "context_digest": Digest32([1; 32]).to_b64(),
            "crypto_context": "AQID",
            "public_key": "BAU",
        }),
    );
    pin(
        &DeletedView {
            collection_id: cid(),
            status: CollectionStatus::Deleted,
            dropped_projections: 2,
        },
        json!({
            "collection_id": "32345678-90ab-cdef-1234-567890abcdef",
            "status": "deleted",
            "dropped_projections": 2,
        }),
    );
    let export_id = ExportId::from_str("00000000-0000-4000-8000-0000000000e1").unwrap();
    for (state, text) in [
        (ExportState::Producing, "producing"),
        (ExportState::Completed, "completed"),
        (ExportState::Aborted, "aborted"),
    ] {
        pin(
            &ExportStatusView {
                export_id,
                collection_id: cid(),
                status: state,
                data_generation: 3,
                access_revision: 4,
                created_at_unix_ms: 1_700_000_000_000,
            },
            json!({
                "export_id": "00000000-0000-4000-8000-0000000000e1",
                "collection_id": "32345678-90ab-cdef-1234-567890abcdef",
                "status": text,
                "data_generation": 3,
                "access_revision": 4,
                "created_at_unix_ms": 1_700_000_000_000u64,
            }),
        );
    }
    pin(
        &RotateKeyView {
            key_id: KeyId::new("managed-1").unwrap(),
            key_epoch: KeyEpoch(2),
            rotated_records: 10,
            data_generation: 7,
        },
        json!({"key_id": "managed-1", "key_epoch": 2, "rotated_records": 10, "data_generation": 7}),
    );
    pin(
        &ManagedKeyInfo {
            key_id: KeyId::new("managed-1").unwrap(),
            key_epoch: KeyEpoch(1),
        },
        json!({"key_id": "managed-1", "key_epoch": 1}),
    );
}

/// The route templates the service mounts and the SDK calls are one table.
#[test]
fn route_templates_are_pinned() {
    assert_eq!(routes::ALL.len(), 25);
    assert_eq!(
        routes::path(
            routes::RECORDS_GET,
            &[("collection_id", &cid().to_string())]
        ),
        "/sec/v1/collections/32345678-90ab-cdef-1234-567890abcdef/records:get"
    );
    for t in routes::ALL {
        assert!(t.starts_with("/sec/v1/"), "{t}");
    }
}
