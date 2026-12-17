//! Mutable state head (spec §10): references the manifest digest and carries the revision
//! counters and the full root set.

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalEncode, CanonicalWriter};
use crate::ids::{CollectionId, IncarnationId, IndexName};
use crate::manifest::Signature;
use crate::{Digest32, SecError, domains};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootEntry {
    pub index: IndexName,
    pub root: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateHead {
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub manifest_digest: Digest32,
    /// Logical dataset generation; +1 on record writes/deletes and private bulk load.
    pub data_generation: u64,
    /// Commit order including ORAM accesses; +1 on every commit.
    pub access_revision: u64,
    /// Sorted by index name, no duplicates. Empty for non-private profiles.
    pub root_set: Vec<RootEntry>,
    pub client_checkpoint_commitment: Option<Digest32>,
    pub last_request_digest: Option<Digest32>,
}

impl StateHead {
    pub fn genesis(
        collection_id: CollectionId,
        incarnation_id: IncarnationId,
        manifest_digest: Digest32,
    ) -> Self {
        StateHead {
            collection_id,
            incarnation_id,
            manifest_digest,
            data_generation: 0,
            access_revision: 0,
            root_set: Vec::new(),
            client_checkpoint_commitment: None,
            last_request_digest: None,
        }
    }

    pub fn root(&self, index: &IndexName) -> Option<&Digest32> {
        self.root_set
            .iter()
            .find(|r| &r.index == index)
            .map(|r| &r.root)
    }

    pub fn validate(&self) -> Result<(), SecError> {
        validate_root_set(&self.root_set)
    }
}

pub fn validate_root_set(roots: &[RootEntry]) -> Result<(), SecError> {
    for pair in roots.windows(2) {
        if pair[0].index >= pair[1].index {
            return Err(SecError::invalid("root set must be sorted and unique"));
        }
    }
    Ok(())
}

pub fn encode_root_set(w: &mut CanonicalWriter, roots: &[RootEntry]) {
    w.list(roots.iter(), |w, r| {
        w.str(r.index.as_str()).digest(&r.root);
    });
}

impl CanonicalEncode for StateHead {
    const DOMAIN: &'static str = domains::STATE_HEAD;

    fn encode_fields(&self, w: &mut CanonicalWriter) {
        w.uuid(self.collection_id.as_uuid())
            .uuid(self.incarnation_id.as_uuid())
            .digest(&self.manifest_digest)
            .u64(self.data_generation)
            .u64(self.access_revision);
        encode_root_set(w, &self.root_set);
        w.opt(self.client_checkpoint_commitment.as_ref(), |w, d| {
            w.digest(d);
        })
        .opt(self.last_request_digest.as_ref(), |w, d| {
            w.digest(d);
        });
    }
}

pub fn head_signing_message(head_digest: &Digest32) -> Vec<u8> {
    let mut w = CanonicalWriter::new(domains::STATE_HEAD_SIGNATURE);
    w.digest(head_digest);
    w.finish()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStateHead {
    pub head: StateHead,
    pub signature: Signature,
}
