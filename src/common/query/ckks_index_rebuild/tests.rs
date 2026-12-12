use segment::index::hnsw_index::ckks_ciphertext_graph::CkksCiphertextHnswGraphKind;

use super::*;

fn record(id: u64) -> CkksSidecarSearchRecord {
    CkksSidecarSearchRecord {
        id: id.into(),
        point_id: id.to_string(),
        shard_key: None,
        encrypted: EncryptedCkksVector {
            version: 1,
            scheme: CKKS_SCHEME.to_string(),
            envelope: qdrant_sec::EncryptedEnvelope {
                version: 1,
                algorithm: "AES-256-GCM".to_string(),
                key_id: "key".to_string(),
                material_fingerprint: "material".to_string(),
                rk_id: "rk".to_string(),
                rk_epoch: Some(1),
                nonce: "AAAAAAAAAAAAAAAA".to_string(),
                ciphertext: format!("ciphertext-{id}"),
            },
        },
    }
}

fn key(records: &[CkksSidecarSearchRecord]) -> CkksSidecarHnswGraphCacheKey {
    ckks_sidecar_hnsw_cache_key(
        "uuid",
        "embedding",
        Distance::Dot,
        Order::LargeBetter,
        records,
    )
    .unwrap()
}

#[test]
fn rejects_over_budget_scans_even_when_most_points_have_no_vector() {
    let mut budget = ScanBudget::default();
    for _ in 0..MAX_SCANNED_POINTS {
        budget.charge(None).unwrap();
    }
    assert!(budget.charge(None).is_err());

    let record = record(1);
    let mut budget = ScanBudget::default();
    for _ in 0..MAX_INDEXED_POINTS {
        budget.charge(Some(&record)).unwrap();
    }
    assert!(budget.charge(Some(&record)).is_err());

    let mut budget = ScanBudget {
        bytes: MAX_RECORD_BYTES - record.encrypted.envelope.ciphertext.len(),
        ..Default::default()
    };
    assert!(budget.charge(Some(&record)).is_err());
}

#[test]
fn rejects_invalid_deadlines_incomplete_scoring_and_non_finite_scores() {
    assert!(Deadline::new(Some(Duration::ZERO)).is_err());
    assert!(Deadline::new(Some(MAX_TIMEOUT + Duration::from_secs(1))).is_err());
    let records = [record(1), record(2)];
    let deadline = Deadline::new(None).unwrap();
    for scores in [vec![], vec![1.0, 2.0], vec![f32::NAN], vec![f32::INFINITY]] {
        assert!(
            build_graph(&records, 1, Order::LargeBetter, deadline, |_, _| {
                Ok(scores.clone())
            })
            .is_err()
        );
    }
    for records in [&records[..0], &records[..1]] {
        assert!(
            build_graph(records, 1, Order::LargeBetter, deadline, |_, _| {
                panic!("no pair to validate")
            })
            .is_err()
        );
    }

    let expired = Deadline {
        start: Instant::now() - MAX_TIMEOUT,
        ..deadline
    };
    assert!(
        build_graph(&records, 1, Order::LargeBetter, expired, |_, _| {
            panic!("expired rebuild must not invoke scorer")
        })
        .is_err()
    );
}

#[test]
fn only_publish_complete_similarity_graph_for_unchanged_records() {
    let mut records = (0..SCORE_BATCH_SIZE as u64 + 2)
        .map(record)
        .collect::<Vec<_>>();
    let original_key = key(&records);
    let deadline = Deadline::new(None).unwrap();
    let mut pairs = HashSet::new();
    let graph = build_graph(
        &records,
        original_key.m,
        Order::LargeBetter,
        deadline,
        |query, items| {
            assert!(items.len() <= SCORE_BATCH_SIZE);
            for (point_id, _) in items {
                assert!(pairs.insert((query.point_id.clone(), point_id.clone())));
            }
            Ok(vec![1.0; items.len()])
        },
    )
    .unwrap();
    assert_eq!(pairs.len(), records.len() * (records.len() - 1) / 2);
    assert_eq!(graph.kind(), CkksCiphertextHnswGraphKind::Similarity);
    assert!(CkksSidecarHnswGraph::links_are_connected(graph.links()));

    let mut cache = CkksSidecarHnswGraphCache::default();
    records[0].encrypted.envelope.rk_epoch = Some(2);
    let changed_key = key(&records);
    assert!(
        publish_graph(
            &mut cache,
            original_key.clone(),
            &changed_key,
            graph.clone(),
            deadline
        )
        .is_err()
    );
    assert!(cache.get(&original_key).is_none());
    assert!(cache.get(&changed_key).is_none());
    let expired = Deadline {
        start: Instant::now() - MAX_TIMEOUT,
        ..deadline
    };
    assert!(
        publish_graph(
            &mut cache,
            original_key.clone(),
            &original_key,
            graph.clone(),
            expired
        )
        .is_err()
    );
    assert!(cache.get(&original_key).is_none());
    publish_graph(
        &mut cache,
        original_key.clone(),
        &original_key,
        graph,
        deadline,
    )
    .unwrap();
    assert!(cache.get(&original_key).is_some());
    assert!(cache.get(&changed_key).is_none());
}
