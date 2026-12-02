use segment::types::ShardKey;

use super::ShardReplicaSet;
use crate::collection::ckks_search::CkksCiphertextSegmentSearchSnapshot;
use crate::operations::types::CollectionResult;
use crate::shards::shard::Shard;

impl ShardReplicaSet {
    pub async fn ckks_ciphertext_segment_search_snapshot(
        &self,
        vector_name: &str,
        shard_key: Option<ShardKey>,
    ) -> CollectionResult<CkksCiphertextSegmentSearchSnapshot> {
        let local = self.local.read().await;
        if !self.peer_is_readable(self.this_peer_id()) {
            return Ok(Default::default());
        }
        let Some(Shard::Local(local_shard)) = local.as_ref() else {
            return Ok(Default::default());
        };

        local_shard.ckks_ciphertext_segment_search_snapshot(vector_name, shard_key)
    }
}
