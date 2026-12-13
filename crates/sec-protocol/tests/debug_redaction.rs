//! `Debug` of wire DTOs never prints protected plaintext (spec §17).

use std::collections::BTreeMap;

use sec_protocol::ids::{FieldPath, LogicalId};
use sec_protocol::wire::{PublicFields, RecordView, RecordWrite};

fn protected() -> Option<BTreeMap<FieldPath, String>> {
    let mut m = BTreeMap::new();
    m.insert(FieldPath::new("body").unwrap(), "attack at dawn".to_owned());
    Some(m)
}

#[test]
fn record_dtos_redact_protected_plaintext() {
    let w = RecordWrite {
        logical_id: LogicalId::new("r1").unwrap(),
        vector: None,
        protected: protected(),
        public: PublicFields::default(),
        ckks: None,
        client_payload: None,
        signature: None,
        owner_version: None,
    };
    let v = RecordView {
        logical_id: LogicalId::new("r1").unwrap(),
        version_revision: 1,
        public: PublicFields::default(),
        vector: None,
        sealed: None,
        protected: protected(),
        ckks: None,
        client_payload: None,
        signature: None,
        owner_version: None,
    };
    for dbg in [
        format!("{w:?}"),
        format!("{v:?}"),
        format!("{:?}", vec![w.clone()]),
    ] {
        assert!(!dbg.contains("attack at dawn"), "{dbg}");
        assert!(dbg.contains("body") && dbg.contains("<redacted>"), "{dbg}");
        assert!(dbg.contains("r1"), "{dbg}");
    }
}
