//! Property tests: block and bucket codecs round-trip, are fixed-size, and reject (never
//! panic on) arbitrary bytes.

use proptest::prelude::*;
use sec_private_index::codec::{
    NodeBlock, NodeLayout, ResultRecord, Slot, bucket_plaintext_len, decode_bucket, encode_bucket,
};
use sec_protocol::ids::LogicalId;
use sec_protocol::manifest::{HnswParams, OramParams};

const DIM: u32 = 4;
const NODES: u32 = 50;

fn layout() -> NodeLayout {
    NodeLayout::new(
        DIM,
        &HnswParams {
            m: 3,
            ef_construction: 8,
            ef_search: 8,
            max_layers: 3,
            fixed_neighbor_slots: 6,
        },
        &OramParams {
            tree_height: 4,
            bucket_size: 3,
            block_size_bytes: 96,
        },
    )
    .unwrap()
}

fn node_block() -> impl Strategy<Value = NodeBlock> {
    (0..NODES, 0u8..3).prop_flat_map(|(id, top)| {
        let levels = top as usize + 1;
        (
            Just(id),
            Just(top),
            prop::collection::vec(-10.0f32..10.0, DIM as usize),
            prop::collection::vec(
                prop::collection::btree_set(0..NODES, 0..=3usize),
                levels..=levels,
            ),
        )
            .prop_map(|(node_id, top_level, vector, sets)| {
                let neighbors: Vec<Vec<u32>> = sets
                    .into_iter()
                    .enumerate()
                    .map(|(l, s)| {
                        let cap = if l == 0 { 6 } else { 3 };
                        s.into_iter().filter(|x| *x != node_id).take(cap).collect()
                    })
                    .collect();
                NodeBlock {
                    node_id,
                    top_level,
                    vector,
                    neighbors,
                }
            })
    })
}

proptest! {
    #[test]
    fn node_blocks_round_trip(block in node_block()) {
        let l = layout();
        let bytes = block.encode(&l).unwrap();
        prop_assert_eq!(bytes.len(), l.block_size as usize);
        let back = NodeBlock::decode(&bytes, &l, NODES).unwrap();
        prop_assert_eq!(back.node_id, block.node_id);
        prop_assert_eq!(back.top_level, block.top_level);
        prop_assert_eq!(&back.vector, &block.vector);
        for lvl in 0..=block.top_level as usize {
            prop_assert_eq!(back.links(lvl), block.neighbors[lvl].as_slice());
        }
    }

    #[test]
    fn node_decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = NodeBlock::decode(&bytes, &layout(), NODES);
    }

    #[test]
    fn result_records_round_trip(
        node_id in 0..NODES,
        id in "[a-z0-9-]{1,20}",
        payload in prop::option::of(prop::collection::vec(any::<u8>(), 1..30)),
    ) {
        let r = ResultRecord {
            node_id,
            logical_id: LogicalId::new(id).unwrap(),
            payload,
        };
        let bytes = r.encode(80).unwrap();
        prop_assert_eq!(bytes.len(), 80);
        let back = ResultRecord::decode(&bytes, 80, node_id).unwrap();
        prop_assert_eq!(&back.logical_id, &r.logical_id);
        prop_assert_eq!(&back.payload, &r.payload);
        prop_assert!(ResultRecord::decode(&bytes, 80, node_id + 1).is_err());
    }

    #[test]
    fn result_decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..100)) {
        let _ = ResultRecord::decode(&bytes, 80, 1);
    }

    #[test]
    fn buckets_round_trip(
        ids in prop::collection::btree_set(0u32..1000, 0..=3usize),
        fill in any::<u8>(),
    ) {
        let slots: Vec<Slot> = ids
            .into_iter()
            .map(|block_id| Slot { block_id, leaf: block_id % 16, data: vec![fill; 8] })
            .collect();
        let pt = encode_bucket(3, 8, &slots).unwrap();
        prop_assert_eq!(pt.len(), bucket_plaintext_len(3, 8));
        prop_assert_eq!(decode_bucket(&pt, 3, 8).unwrap(), slots);
    }

    #[test]
    fn bucket_decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..120)) {
        let _ = decode_bucket(&bytes, 3, 8);
    }
}

#[test]
fn overfull_bucket_is_rejected() {
    let slots: Vec<Slot> = (0..4)
        .map(|i| Slot {
            block_id: i,
            leaf: 0,
            data: vec![0; 8],
        })
        .collect();
    assert!(encode_bucket(3, 8, &slots).is_err());
}
