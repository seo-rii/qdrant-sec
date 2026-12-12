use collection::operations::consistency_params::ReadConsistency;
use storage::rbac::GlobalAccessMode;

use super::*;
use crate::common::query::ckks_index_rebuild::rebuild_ckks_index;
use crate::common::query::{do_query_points, invalidate_ckks_sidecar_hnsw_graph_cache};

const COLLECTION: &str = "ckks_rebuild";
const VECTOR: &str = "embedding";
// A limit of one fills up to 33 candidates. Use more points to force graph navigation.
const POINTS: u64 = 36;

#[test]
fn ckks_rebuild_recovers_two_shard_hnsw_after_coordinator_cache_loss() {
    let runtime = Runtime::new().unwrap();
    let dir = Builder::new().prefix("ckks-rebuild").tempdir().unwrap();
    let storage = update_test_storage_config(dir.path());
    let toc = update_test_toc(&storage);
    let dispatcher = Dispatcher::new(toc.clone());
    let auth = Auth::new_internal(Access::full("For test"));
    let bridge = fake_openfhe_bridge();
    let program = bridge.path().join("openfhe-bridge");
    // The usual two-point fixture does not support arbitrary-sized score batches.
    fs::write(
        &program,
        r#"#!/usr/bin/env bash
set -euo pipefail
IFS= read -r request
printf '{"version":1,"security_profile":"ckks-128-n16384-d4-scale50",'
case "$request" in
  *'"operation":"score_encrypted_query"'*|*'"operation":"score_plaintext_query"'*)
    printf '"score":1.0}\n'
    ;;
  *'"operation":"score_encrypted_query_batch"'*|*'"operation":"score_plaintext_query_batch"'*)
    printf '"scores":['
    items=${request#*\"items\":}
    comma=
    while [[ "$items" == *'"point_id":'* ]]; do
      printf '%s1.0' "$comma"
      comma=,
      items=${items#*\"point_id\":}
    done
    printf ']}\n'
    ;;
  *'"operation":"encrypt"'*|*'"operation":"encrypt_query"'*)
    printf '"ciphertext":"ZmFrZS1ja2tzLWNpcGhlcnRleHQ6MQ"}\n'
    ;;
  *) exit 7 ;;
esac
"#,
    )
    .unwrap();
    let settings = Arc::new(vector_runtime_settings(&program));

    runtime.block_on(async {
        let params = encrypted_vector_params();
        dispatcher
            .submit_collection_meta_op(
                CollectionMetaOperations::CreateCollection(
                    CreateCollectionOperation::new(
                        COLLECTION.to_string(),
                        CreateCollection {
                            vectors: params.vectors,
                            encryption: params.encryption,
                            shard_number: Some(2),
                            sparse_vectors: None,
                            hnsw_config: None,
                            wal_config: None,
                            optimizers_config: None,
                            on_disk_payload: None,
                            replication_factor: None,
                            write_consistency_factor: None,
                            quantization_config: None,
                            sharding_method: None,
                            strict_mode_config: None,
                            uuid: None,
                            metadata: None,
                        },
                    )
                    .unwrap(),
                ),
                auth.clone(),
                None,
            )
            .await
            .unwrap();
        do_upsert_points(
            UncheckedTocProvider::new_unchecked(&toc),
            COLLECTION.to_string(),
            PointInsertOperations::PointsList(api::rest::schema::PointsList {
                points: (1..=POINTS)
                    .map(|id| api::rest::PointStruct {
                        id: id.into(),
                        vector: api::rest::VectorStruct::Named(HashMap::from([(
                            VECTOR.to_string(),
                            api::rest::Vector::Dense(vec![1.0, 0.0]),
                        )])),
                        payload: None,
                    })
                    .collect(),
                shard_key: None,
                update_filter: None,
                update_mode: None,
            }),
            InternalUpdateParams::default(),
            UpdateParams {
                wait: true,
                ordering: WriteOrdering::default(),
                timeout: None,
            },
            auth.clone(),
            InferenceParams::default(),
            HwMeasurementAcc::disposable(),
            Some(&settings),
        )
        .await
        .unwrap();

        let read_only = Auth::new_internal(Access::Global(GlobalAccessMode::Read));
        assert!(matches!(
            rebuild_ckks_index(&toc, COLLECTION, VECTOR, settings.clone(), &read_only, None).await,
            Err(StorageError::Forbidden { .. })
        ));
        assert!(matches!(
            rebuild_ckks_index(&toc, COLLECTION, "missing", settings.clone(), &auth, None).await,
            Err(StorageError::BadInput { .. })
        ));

        let search = |consistency| {
            do_query_points(
                &toc,
                COLLECTION,
                CollectionQueryRequest {
                    prefetch: vec![],
                    query: Some(Query::Vector(VectorQuery::Nearest(
                        VectorInputInternal::Vector(VectorInternal::Dense(vec![1.0, 0.0])),
                    ))),
                    using: VECTOR.to_string(),
                    filter: None,
                    score_threshold: None,
                    limit: 1,
                    offset: 0,
                    params: Some(SearchParams {
                        hnsw_ef: Some(1),
                        ..Default::default()
                    }),
                    with_vector: WithVector::Bool(false),
                    with_payload: WithPayloadInterface::Bool(false),
                    lookup_from: None,
                },
                consistency,
                ShardSelectorInternal::All,
                auth.clone(),
                None,
                HwMeasurementAcc::disposable(),
                Some(&settings),
            )
        };
        let pass = auth
            .check_collection_access(COLLECTION, AccessRequirements::new(), "test")
            .unwrap();
        let uuid = toc
            .get_collection(&pass)
            .await
            .unwrap()
            .config_snapshot()
            .await
            .stable_crypto_id(COLLECTION)
            .unwrap();
        // Explicit consistency exercises the same all-shard scroll path as a remote shard.
        let consistency = Some(ReadConsistency::Factor(1));
        for _ in 0..2 {
            let missing = search(consistency).await.unwrap_err();
            assert!(
                missing
                    .to_string()
                    .contains("query-time graph build is disabled"),
                "{missing}"
            );
            let result =
                rebuild_ckks_index(&toc, COLLECTION, VECTOR, settings.clone(), &auth, None)
                    .await
                    .unwrap();
            assert_eq!(result.indexed_points, POINTS as usize);
            assert_eq!(search(consistency).await.unwrap().len(), 1);
            assert_eq!(search(None).await.unwrap().len(), 1);
            invalidate_ckks_sidecar_hnsw_graph_cache(&uuid, &[VECTOR.to_string()]).unwrap();
        }
    });
}
