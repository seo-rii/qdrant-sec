//! managed_payload end to end against a running service (see README.md).
//!
//! Env: `SEC_URL`, `SEC_TOKEN`, `SEC_AUTHORITY_KEY` (or `SEC_TRUST_ON_FIRST_USE=1`),
//! `SEC_TENANT` (default `tenant-a`), `SEC_MANAGED_KEY_ID` / `SEC_MANAGED_KEY_EPOCH`
//! (default: the first managed key the service lists).

use std::collections::BTreeMap;

use sec_client::records::{managed_record, write_request};
use sec_client::{ManifestBuilder, SecClientBuilder, new_request_id};
use sec_protocol::ids::{DisplayName, FieldPath, KeyEpoch, KeyId, LogicalId, TenantId};
use sec_protocol::profile::{Distance, PublicFieldKind};
use sec_protocol::wire::{
    CreateCollectionRequest, GetRecordsRequest, PublicValue, SearchQuery, SearchRequest,
};

type BoxError = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let client = SecClientBuilder::from_env()?.build()?;
    let caps = client.capabilities().await?;
    println!(
        "service api {} (authority {})",
        caps.api_version, caps.authority_key.key_id
    );
    let tenant = TenantId::new(std::env::var("SEC_TENANT").unwrap_or_else(|_| "tenant-a".into()))?;
    let (key_id, key_epoch) = match std::env::var("SEC_MANAGED_KEY_ID") {
        Ok(k) => (
            KeyId::new(k)?,
            KeyEpoch(
                std::env::var("SEC_MANAGED_KEY_EPOCH")
                    .unwrap_or_else(|_| "1".into())
                    .parse()?,
            ),
        ),
        Err(_) => {
            let k = caps
                .managed_keys
                .first()
                .ok_or("the service has no managed key")?;
            (k.key_id.clone(), k.key_epoch)
        }
    };

    let manifest = ManifestBuilder::new(
        tenant.clone(),
        DisplayName::new("example-managed")?,
        4,
        Distance::Cosine,
    )
    .public_field(FieldPath::new("lang")?, PublicFieldKind::Keyword)
    .managed_payload(&caps.authority_key, key_id, key_epoch)?;
    let cid = manifest.collection_id;
    client
        .create_collection(&CreateCollectionRequest {
            request_id: new_request_id("create")?,
            manifest,
            owner_signature: None,
        })
        .await?;
    println!("created collection {cid}");

    let docs = [
        ("doc-1", [0.9f32, 0.1, 0.0, 0.0], "ko", "첫 번째 비밀 본문"),
        ("doc-2", [0.1, 0.9, 0.0, 0.0], "en", "second secret body"),
        ("doc-3", [0.7, 0.3, 0.1, 0.0], "ko", "세 번째 비밀 본문"),
    ];
    let records = docs
        .iter()
        .map(|(id, v, lang, body)| {
            let mut protected = BTreeMap::new();
            protected.insert(FieldPath::new("body")?, (*body).to_owned());
            let mut public = BTreeMap::new();
            public.insert(
                FieldPath::new("lang")?,
                PublicValue::Keyword((*lang).to_owned()),
            );
            Ok(managed_record(
                LogicalId::new(*id)?,
                v.to_vec(),
                protected,
                public,
            ))
        })
        .collect::<Result<Vec<_>, BoxError>>()?;
    let meta = client.meta(&cid).await?.build()?;
    // Serialized once: a retry after a lost response resends the same bytes and returns the
    // same signed receipt.
    let receipt = client.write_records(&write_request(meta, records)).await?;
    println!(
        "write committed: data_generation={} (receipt verified against the pinned authority)",
        receipt.receipt.data_generation
    );

    let got = client
        .get_records(
            &cid,
            &GetRecordsRequest {
                tenant_id: tenant.clone(),
                ids: vec![LogicalId::new("doc-1")?],
                revision: None,
                decrypt: true,
            },
        )
        .await?;
    println!(
        "doc-1 protected fields (gateway-decrypted): {:?}",
        got.records[0].protected
    );

    // Search needs the Qdrant projection (eventual consistency).
    let search = SearchRequest {
        tenant_id: tenant,
        request_id: new_request_id("search")?,
        query: SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
        filter: None,
        limit: 2,
        with_public: true,
        revision: None,
    };
    for _ in 0..50 {
        match client.search(&cid, &search).await {
            Ok(r) if r.hits.len() == 2 => {
                for h in r.hits {
                    println!("hit {} score {:.4}", h.logical_id, h.score);
                }
                break;
            }
            Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
            Err(e) => {
                println!("search unavailable ({:?}): is Qdrant configured?", e.code);
                break;
            }
        }
    }

    client
        .delete_collection(&cid, &new_request_id("drop")?)
        .await?;
    println!("deleted collection {cid}");
    Ok(())
}
