//! Private ANN (client-side HNSW + Path ORAM) against a running service (see README.md).
//!
//! First run: creates the collection and bulk-builds it. Later runs with
//! `SEC_COLLECTION_ID` reopen it from the state directory (an interrupted operation is
//! recovered automatically) and search.
//!
//! Env: `SEC_URL`, `SEC_TOKEN`, `SEC_AUTHORITY_KEY` (or `SEC_TRUST_ON_FIRST_USE=1`),
//! `SEC_TENANT`, `SEC_OWNER_KEY_FILE` (default `owner.keys`, created if missing),
//! `SEC_STATE_DIR` (default `private-state`; one subdirectory per collection), `SEC_COLLECTION_ID` (reopen).

use std::path::PathBuf;
use std::sync::Arc;

use sec_client::private::{PrivateCollection, PrivateCollectionConfig, PrivateRecord};
use sec_client::{ManifestBuilder, OwnerKeys, PrivateParamsBuilder, SecClientBuilder};
use sec_protocol::ids::{CollectionId, DisplayName, KeyEpoch, KeyId, LogicalId, TenantId};
use sec_protocol::profile::Distance;

type BoxError = Box<dyn std::error::Error>;

const DIM: u32 = 8;

fn owner_keys(path: PathBuf) -> Result<OwnerKeys, BoxError> {
    if path.exists() {
        return Ok(OwnerKeys::load(&path)?);
    }
    let mut k = OwnerKeys::generate(
        KeyId::new("owner-1")?,
        KeyId::new("owner-data-1")?,
        KeyEpoch(1),
    )?;
    k.save(&path)?;
    Ok(k)
}

/// Well-spread pseudo-random demo vectors (exact duplicates would make a poor HNSW graph).
fn vector(i: usize) -> Vec<f32> {
    let mut x = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (0..DIM)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            ((x >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
        })
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let client = SecClientBuilder::from_env()?.build()?;
    let tenant = TenantId::new(std::env::var("SEC_TENANT").unwrap_or_else(|_| "tenant-a".into()))?;
    let keys = Arc::new(owner_keys(PathBuf::from(
        std::env::var("SEC_OWNER_KEY_FILE").unwrap_or_else(|_| "owner.keys".into()),
    ))?);
    // One state directory per collection: checkpoint, journal and pinned manifest.
    let state_root =
        PathBuf::from(std::env::var("SEC_STATE_DIR").unwrap_or_else(|_| "private-state".into()));

    let mut pc = match std::env::var("SEC_COLLECTION_ID") {
        Ok(id) => {
            let id: CollectionId = id.parse().map_err(|_| "invalid SEC_COLLECTION_ID")?;
            let cfg = PrivateCollectionConfig::new(state_root.join(id.to_string()));
            let mut pc = PrivateCollection::open(client, keys, id, cfg).await?;
            if let Some(r) = pc.take_recovered() {
                println!("recovered an interrupted operation: {r:?}");
            }
            pc
        }
        Err(_) => {
            let params = PrivateParamsBuilder::new(256, DIM)
                .max_logical_id_bytes(32)
                .max_payload_bytes(64)
                .key_id_bytes(keys.data_key_id().as_str().len())
                .build()?;
            let manifest = ManifestBuilder::new(
                tenant,
                DisplayName::new("example-private")?,
                DIM,
                Distance::Cosine,
            )
            .private_ann(&keys, true, params, true)?;
            let cfg = PrivateCollectionConfig::new(
                state_root.join(manifest.manifest.collection_id.to_string()),
            );
            let mut pc = PrivateCollection::create(client, keys, manifest, cfg).await?;
            let records = (0..100)
                .map(|i| {
                    Ok(PrivateRecord {
                        logical_id: LogicalId::new(format!("item-{i}"))?,
                        vector: vector(i),
                        payload: Some(format!("비공개 페이로드 {i}").into_bytes()),
                    })
                })
                .collect::<Result<Vec<_>, BoxError>>()?;
            let receipt = pc.bulk_build(records).await?;
            println!(
                "created and built private collection {} (access_revision {})",
                pc.collection_id(),
                receipt.receipt.access_revision
            );
            println!("reopen later with SEC_COLLECTION_ID={}", pc.collection_id());
            pc
        }
    };

    // Results are returned only after the receipt was verified, the new checkpoint promoted
    // and the operation acknowledged.
    let hits = pc.search(&vector(42), 3).await?;
    for h in hits {
        let payload = h.payload.as_deref().map(String::from_utf8_lossy);
        println!(
            "hit {} score {:.4} payload {:?}",
            h.logical_id, h.score, payload
        );
    }
    println!("checkpoint at access_revision {:?}", pc.access_revision());
    Ok(())
}
