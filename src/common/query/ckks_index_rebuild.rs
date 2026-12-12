//! Explicit coordinator-local CKKS index recovery. Only the trusted scorer may
//! produce a similarity graph. A restart discards it and a rebuild reads every
//! shard again, without accepting graph files supplied by storage or clients.

use collection::collection::Collection;
use collection::config::CryptoMigrationState;
use tokio::sync::Semaphore;

use super::*;
use crate::common::crypto::run_blocking_crypto_runtime_task;

#[cfg(test)]
mod tests;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_TIMEOUT: Duration = Duration::from_secs(600);
const SCROLL_PAGE_SIZE: usize = 8;
const MAX_SCANNED_POINTS: usize = 4096;
const MAX_INDEXED_POINTS: usize = CKKS_MATRIX_SAMPLE_MAX;
const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;
const SCORE_BATCH_SIZE: usize = 32;
static REBUILD_SLOT: Semaphore = Semaphore::const_new(1);

#[derive(Serialize)]
pub(crate) struct CkksIndexRebuild {
    pub(crate) indexed_points: usize,
}

#[derive(Clone, Copy)]
struct Deadline {
    start: Instant,
    timeout: Duration,
}

impl Deadline {
    fn new(timeout: Option<Duration>) -> Result<Self, StorageError> {
        let timeout = timeout.unwrap_or(DEFAULT_TIMEOUT);
        if !(Duration::from_secs(1)..=MAX_TIMEOUT).contains(&timeout) {
            return Err(StorageError::bad_input(
                "CKKS index rebuild timeout must be between 1 and 600 seconds",
            ));
        }
        Ok(Self {
            start: Instant::now(),
            timeout,
        })
    }

    fn timeout_error(self) -> StorageError {
        StorageError::timeout(self.timeout, "CKKS index rebuild")
    }

    fn remaining(self) -> Result<Duration, StorageError> {
        self.timeout
            .checked_sub(self.start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| self.timeout_error())
    }
}

#[derive(Default)]
struct ScanBudget {
    scanned: usize,
    indexed: usize,
    bytes: usize,
}

impl ScanBudget {
    fn charge(&mut self, record: Option<&CkksSidecarSearchRecord>) -> Result<(), StorageError> {
        self.scanned += 1;
        if self.scanned > MAX_SCANNED_POINTS {
            return Err(StorageError::bad_input(format!(
                "CKKS index rebuild can scan at most {MAX_SCANNED_POINTS} collection points",
            )));
        }
        let Some(record) = record else {
            return Ok(());
        };
        self.indexed += 1;
        if self.indexed > MAX_INDEXED_POINTS {
            return Err(StorageError::bad_input(format!(
                "CKKS index rebuild supports at most {MAX_INDEXED_POINTS} encrypted vectors",
            )));
        }
        let envelope = &record.encrypted.envelope;
        self.bytes += std::mem::size_of_val(record)
            + record.point_id.len()
            + match &record.shard_key {
                Some(ShardKey::Keyword(value)) => value.len(),
                _ => 0,
            }
            + record.encrypted.scheme.len()
            + envelope.algorithm.len()
            + envelope.key_id.len()
            + envelope.material_fingerprint.len()
            + envelope.rk_id.len()
            + envelope.nonce.len()
            + envelope.ciphertext.len();
        if self.bytes > MAX_RECORD_BYTES {
            return Err(StorageError::bad_input(
                "CKKS index rebuild exceeds the 64 MiB record budget",
            ));
        }
        Ok(())
    }
}

async fn scan_records(
    collection: &Collection,
    vector_name: &str,
    deadline: Deadline,
) -> Result<Vec<CkksSidecarSearchRecord>, StorageError> {
    let mut records = Vec::new();
    let mut offset = None;
    let mut budget = ScanBudget::default();
    loop {
        // Use the same point-id order, routing and sidecar selector as the
        // distributed search fallback. Never accept a truncated scan.
        let page = collection
            .scroll_by(
                ScrollRequestInternal {
                    offset,
                    limit: Some(SCROLL_PAGE_SIZE),
                    filter: None,
                    with_payload: Some(encrypted_vector_sidecar_payload_selector()),
                    with_vector: WithVector::Bool(false),
                    order_by: None,
                },
                None,
                &ShardSelectorInternal::All,
                Some(deadline.remaining()?),
                HwMeasurementAcc::disposable(),
            )
            .await?;

        for point in page.points {
            let encrypted = match point.payload.as_ref() {
                Some(payload) => {
                    if payload
                        .0
                        .get(ENCRYPTED_VECTOR_SIDECAR_FIELD)
                        .is_some_and(|v| !v.is_object())
                    {
                        return Err(StorageError::service_error(
                            "malformed CKKS sidecar payload",
                        ));
                    }
                    encrypted_vector_from_payload(payload, vector_name)?
                }
                None => None,
            };
            let record = encrypted.map(|encrypted| CkksSidecarSearchRecord {
                id: point.id,
                point_id: point.id.to_string(),
                shard_key: point.shard_key,
                encrypted,
            });
            budget.charge(record.as_ref())?;
            records.extend(record);
        }
        let Some(next) = page.next_page_offset else {
            break;
        };
        offset = Some(next);
    }
    Ok(records)
}

fn build_graph(
    records: &[CkksSidecarSearchRecord],
    m: usize,
    order: Order,
    deadline: Deadline,
    mut score: impl FnMut(
        &CkksSidecarSearchRecord,
        &[(String, EncryptedCkksVector)],
    ) -> Result<Vec<f32>, StorageError>,
) -> Result<Arc<CkksSidecarHnswGraph>, StorageError> {
    // Every retained ciphertext must be opened by the bridge scoring path.
    // With fewer than two vertices no pair would be authenticated.
    if !(2..=MAX_INDEXED_POINTS).contains(&records.len()) {
        return Err(StorageError::bad_input(format!(
            "CKKS index rebuild requires 2 to {MAX_INDEXED_POINTS} encrypted vectors",
        )));
    }
    CkksSidecarHnswGraph::build(records.len(), m, order, |index| {
        let mut scores = Vec::with_capacity(index);
        for chunk in records[..index].chunks(SCORE_BATCH_SIZE) {
            deadline.remaining()?;
            let items = chunk
                .iter()
                .map(|r| (r.point_id.clone(), r.encrypted.clone()))
                .collect::<Vec<_>>();
            let batch = score(&records[index], &items)?;
            if batch.len() != items.len() || batch.iter().any(|score| !score.is_finite()) {
                return Err(StorageError::service_error(
                    "invalid CKKS rebuild score batch",
                ));
            }
            scores.extend(batch);
        }
        Ok(scores)
    })
    .map(Arc::new)
    .map_err(ckks_ciphertext_score_error_to_storage_error)
}

fn changed_error() -> StorageError {
    StorageError::PreconditionFailed {
        description: "collection or encrypted vectors changed during CKKS index rebuild"
            .to_string(),
    }
}

fn publish_graph(
    cache: &mut CkksSidecarHnswGraphCache,
    key: CkksSidecarHnswGraphCacheKey,
    current: &CkksSidecarHnswGraphCacheKey,
    graph: Arc<CkksSidecarHnswGraph>,
    deadline: Deadline,
) -> Result<(), StorageError> {
    deadline.remaining()?;
    if &key != current {
        return Err(changed_error());
    }
    cache.insert(key, graph);
    Ok(())
}

pub(crate) async fn rebuild_ckks_index(
    toc: &TableOfContent,
    collection_name: &str,
    vector_name: &str,
    settings: Arc<Settings>,
    auth: &Auth,
    timeout: Option<Duration>,
) -> Result<CkksIndexRebuild, StorageError> {
    let pass = auth.check_collection_access(
        collection_name,
        AccessRequirements::new().manage(),
        "rebuild_ckks_index",
    )?;
    let deadline = Deadline::new(timeout)?;
    let permit = REBUILD_SLOT.try_acquire().map_err(|_| {
        StorageError::rate_limit_exceeded("a CKKS index rebuild is already in progress", None)
    })?;
    let rebuild = async move {
        let collection = toc.get_collection(&pass).await?;
        let config = collection.config_snapshot().await;
        let active = config.params.encryption.as_ref().is_some_and(|encryption| {
            encryption.migration_state == CryptoMigrationState::Active
                && encryption.rules.iter().any(|rule| {
                    matches!(&rule.selector, EncryptionSelector::VectorNames { names } if names.iter().any(|name| name == vector_name))
                        && settings.crypto.instances.get(&rule.instance).is_some_and(|instance| {
                            instance.provider == qdrant_sec::VECTOR_OPENFHE_CKKS_PROVIDER
                        })
                })
        });
        if !active {
            return Err(StorageError::bad_input(
                "index rebuild requires an active trusted OpenFHE CKKS vector",
            ));
        }
        let crypto_id = config.stable_crypto_id(collection_name)?;
        let params = config.params.clone();
        let owner = collection_name.to_owned();
        let name = vector_name.to_owned();
        let records = scan_records(&collection, vector_name, deadline).await?;
        let indexed_points = records.len();
        // Keep the permit in the worker. A timed-out request must neither
        // publish a late graph nor enable concurrent blocking rebuilds.
        let (permit, key, graph, distance) = run_blocking_crypto_runtime_task(move || {
            deadline.remaining()?;
            let plan = vector_write_plan_for_collection_with_crypto_id(
                &settings, &owner, &crypto_id, &params,
            )?
            .ok_or_else(ckks_search_plan_lost_rule_error)?;
            let distance = plan
                .distance_for_vector(&name)
                .ok_or_else(ckks_search_plan_lost_rule_error)?;
            let order = distance.distance_order();
            let key = ckks_sidecar_hnsw_cache_key(&crypto_id, &name, distance, order, &records)?;
            let graph = build_graph(&records, key.m, order, deadline, |query, items| {
                plan.score_stored_query_batch(
                    &owner,
                    &name,
                    &query.point_id,
                    &query.encrypted,
                    items,
                )?
                .ok_or_else(ckks_search_plan_lost_rule_error)
            })?;
            Ok((permit, key, graph, distance))
        })
        .await?;

        // Scroll again after pairwise scoring. This also covers writes served
        // by other peers, which do not invalidate this process's cache.
        let current = scan_records(&collection, vector_name, deadline).await?;
        let expected = key.clone();
        let (_permit, current_key) = run_blocking_crypto_runtime_task(move || {
            let observed = ckks_sidecar_hnsw_cache_key(
                &expected.collection_identity,
                &expected.vector_name,
                distance,
                distance.distance_order(),
                &current,
            )?;
            Ok((permit, observed))
        })
        .await?;
        let resolved = toc.get_collection(&pass).await?;
        if !Arc::ptr_eq(&collection, &resolved) || config != resolved.config_snapshot().await {
            return Err(changed_error());
        }
        let mut cache = CKKS_SIDECAR_HNSW_GRAPH_CACHE.lock().map_err(|_| {
            StorageError::service_error("CKKS sidecar HNSW graph cache mutex was poisoned")
        })?;
        publish_graph(&mut cache, key, &current_key, graph, deadline)?;
        Ok(CkksIndexRebuild { indexed_points })
    };
    tokio::time::timeout(deadline.timeout, rebuild)
        .await
        .map_err(|_| deadline.timeout_error())?
}
