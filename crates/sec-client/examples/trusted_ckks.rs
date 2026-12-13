//! trusted_ckks with client-side encryption against a running service (see README.md).
//!
//! The service has a configured OpenFHE context. The client fetches its public material,
//! recomputes the context digest, starts a local `--public-only` worker, ingests one
//! owner-signed ciphertext and runs an owner-signed encrypted query.
//!
//! Env: `SEC_URL`, `SEC_TOKEN`, `SEC_AUTHORITY_KEY` (or `SEC_TRUST_ON_FIRST_USE=1`),
//! `SEC_TENANT`, `SEC_OPENFHE_WORKER` (path of `openfhe-ckks-worker`), `SEC_OWNER_KEY_FILE`
//! (created if missing, mode 0600).

use std::path::PathBuf;

use sec_client::records::{signed_ckks_record, trusted_plaintext_record, write_request};
use sec_client::{
    CkksSearch, LocalCkksEncryptor, ManifestBuilder, OwnerKeys, SecClientBuilder, new_request_id,
};
use sec_protocol::ids::{DisplayName, KeyEpoch, KeyId, LogicalId, TenantId};
use sec_protocol::profile::Distance;
use sec_protocol::wire::CreateCollectionRequest;

type BoxError = Box<dyn std::error::Error>;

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

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let client = SecClientBuilder::from_env()?.build()?;
    let caps = client.capabilities().await?;
    let tenant = TenantId::new(std::env::var("SEC_TENANT").unwrap_or_else(|_| "tenant-a".into()))?;
    let worker = PathBuf::from(std::env::var("SEC_OPENFHE_WORKER")?);
    let owner = owner_keys(PathBuf::from(
        std::env::var("SEC_OWNER_KEY_FILE").unwrap_or_else(|_| "owner.keys".into()),
    ))?;
    let ckks = caps
        .ckks_profiles
        .iter()
        .find(|p| p.real_backend)
        .ok_or("the service has no OpenFHE context")?
        .clone();
    let managed = caps
        .managed_keys
        .first()
        .ok_or("the service has no managed key")?;

    let dim = 8;
    let manifest = ManifestBuilder::new(
        tenant.clone(),
        DisplayName::new("example-trusted")?,
        dim,
        Distance::Cosine,
    )
    .trusted_ckks(
        &caps.authority_key,
        managed.key_id.clone(),
        managed.key_epoch,
        &ckks,
        Some(&owner),
        true,
        true,
    )?;
    let cid = manifest.collection_id;
    client
        .create_collection(&CreateCollectionRequest {
            request_id: new_request_id("create")?,
            manifest: manifest.clone(),
            owner_signature: None,
        })
        .await?;
    println!(
        "created trusted_ckks collection {cid} on context {}",
        ckks.profile_name
    );

    // Plaintext ingest: the gateway's worker encrypts.
    let plain = (0..5)
        .map(|i| {
            let v: Vec<f32> = (0..dim)
                .map(|j| ((i * 7 + j * 3) % 11) as f32 - 5.0)
                .collect();
            Ok(trusted_plaintext_record(
                LogicalId::new(format!("plain-{i}"))?,
                v,
                Default::default(),
            ))
        })
        .collect::<Result<Vec<_>, BoxError>>()?;
    client
        .write_records(&write_request(client.meta(&cid).await?.build()?, plain))
        .await?;

    // Local public-only worker from the service's public material.
    let work = std::env::temp_dir().join(format!("sec-ckks-public-{}", new_request_id("dir")?));
    let material = client.ckks_public(&ckks.context_digest).await?;
    let enc = LocalCkksEncryptor::from_public_material(
        &worker,
        sec_client::ckks::sha256_file(&worker)?,
        &work,
        &ckks.profile_name,
        &material,
        manifest.context_digest.ok_or("no context digest")?,
    )
    .await?;
    let secret_vector = vec![0.5f32, -1.0, 2.0, 0.25, 1.5, -0.5, 1.0, 0.75];
    let ct = enc
        .encrypt_for(&manifest, std::slice::from_ref(&secret_vector))
        .await?
        .remove(0);
    let rec = signed_ckks_record(
        &owner,
        &manifest,
        LogicalId::new("client-ct")?,
        ct,
        None,
        Default::default(),
        None,
    )?;
    client
        .write_records(&write_request(client.meta(&cid).await?.build()?, vec![rec]))
        .await?;

    let qct = enc
        .encrypt_for(&manifest, std::slice::from_ref(&secret_vector))
        .await?
        .remove(0);
    let request_id = new_request_id("ckks-query")?;
    let request = owner.ckks_search_request(&manifest, qct, CkksSearch::new(request_id, 3))?;
    let r = client.search(&cid, &request).await?;
    for h in &r.hits {
        println!("hit {} score {:.4}", h.logical_id, h.score);
    }
    println!(
        "scanned {:?} records at revision {}",
        r.scanned, r.applied_revision
    );

    enc.shutdown();
    let _ = std::fs::remove_dir_all(&work);
    client
        .delete_collection(&cid, &new_request_id("drop")?)
        .await?;
    Ok(())
}
