//! Fixed-size block and bucket codecs (design doc §12.1).
//!
//! ```text
//! HNSW node block (block id = node id):
//!   u32be node_id | u8 top_level | f32le × d
//!   | level 0: fixed_neighbor_slots × u32be | level 1..max_layers-1: m × u32be   (empty = 0xFFFF_FFFF)
//!   | zero padding to B
//! result block (block id = node id):
//!   u32be node_id | u32be len || logical_id | u32be len || client_payload_envelope (0 = none)
//!   | zero padding to B
//! bucket plaintext:
//!   "QSB2" | u32be Z | u32be B | Z × (u32be block_id | u32be leaf | data[B])
//!   empty slot: block_id = 0xFFFF_FFFF, leaf = 0, data = 0
//! ```
//!
//! Every decoder is strict: exact sizes, zero padding, no trailing data, ids in range, finite
//! floats. Decoded values are plaintext of the owner (vectors, logical ids), so `Debug` never
//! prints them.

use std::fmt;

use sec_protocol::ids::LogicalId;
use sec_protocol::manifest::{HnswParams, OramParams};

use crate::error::{Result, integrity, invalid};

/// Empty slot / empty neighbor marker.
pub const EMPTY: u32 = u32::MAX;
/// Bucket plaintext magic.
pub const BUCKET_MAGIC: &[u8; 4] = b"QSB2";
/// Largest logical id accepted in a result block (matches `LogicalId`).
pub const MAX_LOGICAL_ID_BYTES: usize = 256;

/// Layout of HNSW node blocks for one collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeLayout {
    pub dim: u32,
    pub m: u32,
    pub fixed_neighbor_slots: u32,
    pub max_layers: u32,
    pub block_size: u32,
}

impl NodeLayout {
    /// Layout from manifest parameters; checks `B >= 5 + 4d + 4·(F + (L−1)·m)`.
    pub fn new(dim: u32, hnsw: &HnswParams, oram: &OramParams) -> Result<Self> {
        let layout = NodeLayout {
            dim,
            m: hnsw.m,
            fixed_neighbor_slots: hnsw.fixed_neighbor_slots,
            max_layers: hnsw.max_layers,
            block_size: oram.block_size_bytes,
        };
        if dim == 0
            || hnsw.max_layers == 0
            || hnsw.max_layers > 255
            || hnsw.m == 0
            || hnsw.fixed_neighbor_slots < hnsw.m
        {
            return Err(invalid("invalid HNSW block parameters"));
        }
        if u64::from(layout.block_size) < layout.min_block_size() {
            return Err(invalid("ORAM block too small for HNSW node"));
        }
        Ok(layout)
    }

    pub fn min_block_size(&self) -> u64 {
        5 + 4 * u64::from(self.dim)
            + 4 * (u64::from(self.fixed_neighbor_slots)
                + u64::from(self.max_layers - 1) * u64::from(self.m))
    }

    /// Neighbor capacity at `level`.
    pub fn slots_at(&self, level: usize) -> usize {
        if level == 0 {
            self.fixed_neighbor_slots as usize
        } else {
            self.m as usize
        }
    }
}

/// A decoded HNSW node. `neighbors[l]` lists the links at level `l` for `l <= top_level`.
#[derive(Clone, PartialEq)]
pub struct NodeBlock {
    pub node_id: u32,
    pub top_level: u8,
    pub vector: Vec<f32>,
    pub neighbors: Vec<Vec<u32>>,
}

impl fmt::Debug for NodeBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeBlock")
            .field("node_id", &self.node_id)
            .field("top_level", &self.top_level)
            .field("dim", &self.vector.len())
            .finish_non_exhaustive()
    }
}

impl NodeBlock {
    /// Links at `level` (empty when the node does not reach that level).
    pub fn links(&self, level: usize) -> &[u32] {
        self.neighbors.get(level).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn encode(&self, layout: &NodeLayout) -> Result<Vec<u8>> {
        if self.vector.len() != layout.dim as usize
            || u32::from(self.top_level) >= layout.max_layers
            || self.neighbors.len() != usize::from(self.top_level) + 1
            || self.node_id == EMPTY
        {
            return Err(invalid("node block does not match layout"));
        }
        let mut out = Vec::with_capacity(layout.block_size as usize);
        out.extend_from_slice(&self.node_id.to_be_bytes());
        out.push(self.top_level);
        for x in &self.vector {
            if !x.is_finite() {
                return Err(invalid("non-finite vector component"));
            }
            out.extend_from_slice(&x.to_le_bytes());
        }
        for level in 0..layout.max_layers as usize {
            let cap = layout.slots_at(level);
            let links = self.links(level);
            if links.len() > cap || links.contains(&EMPTY) {
                return Err(invalid("too many neighbors for node block"));
            }
            for i in 0..cap {
                out.extend_from_slice(&links.get(i).copied().unwrap_or(EMPTY).to_be_bytes());
            }
        }
        out.resize(layout.block_size as usize, 0);
        Ok(out)
    }

    /// Strict decoder. `node_count` bounds neighbor ids.
    pub fn decode(bytes: &[u8], layout: &NodeLayout, node_count: u32) -> Result<Self> {
        let bad = || integrity("malformed node block");
        if bytes.len() != layout.block_size as usize {
            return Err(bad());
        }
        let mut pos = 0usize;
        let mut take = |n: usize| -> &[u8] {
            let s = &bytes[pos..pos + n];
            pos += n;
            s
        };
        let node_id = u32::from_be_bytes(take(4).try_into().map_err(|_| bad())?);
        let top_level = take(1)[0];
        if node_id >= node_count || u32::from(top_level) >= layout.max_layers {
            return Err(bad());
        }
        let mut vector = Vec::with_capacity(layout.dim as usize);
        for _ in 0..layout.dim {
            let x = f32::from_le_bytes(take(4).try_into().map_err(|_| bad())?);
            if !x.is_finite() {
                return Err(bad());
            }
            vector.push(x);
        }
        let mut neighbors = Vec::with_capacity(usize::from(top_level) + 1);
        for level in 0..layout.max_layers as usize {
            let cap = layout.slots_at(level);
            let mut links = Vec::new();
            let mut ended = false;
            for _ in 0..cap {
                let v = u32::from_be_bytes(take(4).try_into().map_err(|_| bad())?);
                if v == EMPTY {
                    ended = true;
                    continue;
                }
                // Links are compact, in range, not self, unique, and absent above top_level.
                if ended
                    || level > usize::from(top_level)
                    || v >= node_count
                    || v == node_id
                    || links.contains(&v)
                {
                    return Err(bad());
                }
                links.push(v);
            }
            if level <= usize::from(top_level) {
                neighbors.push(links);
            }
        }
        if bytes[pos..].iter().any(|b| *b != 0) {
            return Err(bad());
        }
        Ok(NodeBlock {
            node_id,
            top_level,
            vector,
            neighbors,
        })
    }
}

/// A decoded result record.
#[derive(Clone, PartialEq, Eq)]
pub struct ResultRecord {
    pub node_id: u32,
    pub logical_id: LogicalId,
    /// Opaque client payload envelope bytes (never empty when present).
    pub payload: Option<Vec<u8>>,
}

impl fmt::Debug for ResultRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResultRecord")
            .field("node_id", &self.node_id)
            .field("payload_len", &self.payload.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

impl ResultRecord {
    /// Encoded size before padding.
    pub fn encoded_len(&self) -> usize {
        12 + self.logical_id.as_str().len() + self.payload.as_ref().map_or(0, Vec::len)
    }

    pub fn encode(&self, block_size: u32) -> Result<Vec<u8>> {
        if self.payload.as_ref().is_some_and(Vec::is_empty) {
            return Err(invalid("empty client payload; use none"));
        }
        if self.encoded_len() > block_size as usize {
            return Err(sec_protocol::SecError::new(
                sec_protocol::ErrorCode::LimitExceeded,
                "result record does not fit the result block",
            ));
        }
        let id = self.logical_id.as_str().as_bytes();
        let payload = self.payload.as_deref().unwrap_or(&[]);
        let mut out = Vec::with_capacity(block_size as usize);
        out.extend_from_slice(&self.node_id.to_be_bytes());
        out.extend_from_slice(&(id.len() as u32).to_be_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out.resize(block_size as usize, 0);
        Ok(out)
    }

    pub fn decode(bytes: &[u8], block_size: u32, expected_node: u32) -> Result<Self> {
        let bad = || integrity("malformed result block");
        if bytes.len() != block_size as usize || bytes.len() < 12 {
            return Err(bad());
        }
        let u32_at = |p: usize| -> Result<u32> {
            Ok(u32::from_be_bytes(
                bytes
                    .get(p..p + 4)
                    .ok_or_else(bad)?
                    .try_into()
                    .map_err(|_| bad())?,
            ))
        };
        let node_id = u32_at(0)?;
        if node_id != expected_node {
            return Err(bad());
        }
        let id_len = u32_at(4)? as usize;
        if id_len == 0 || id_len > MAX_LOGICAL_ID_BYTES || 8 + id_len + 4 > bytes.len() {
            return Err(bad());
        }
        let id = std::str::from_utf8(&bytes[8..8 + id_len]).map_err(|_| bad())?;
        let logical_id = LogicalId::new(id).map_err(|_| bad())?;
        let p = 8 + id_len;
        let payload_len = u32_at(p)? as usize;
        let start = p + 4;
        let end = start.checked_add(payload_len).ok_or_else(bad)?;
        if end > bytes.len() || bytes[end..].iter().any(|b| *b != 0) {
            return Err(bad());
        }
        let payload = (payload_len > 0).then(|| bytes[start..end].to_vec());
        Ok(ResultRecord {
            node_id,
            logical_id,
            payload,
        })
    }
}

/// One occupied bucket slot.
#[derive(Clone, PartialEq, Eq)]
pub struct Slot {
    pub block_id: u32,
    pub leaf: u32,
    pub data: Vec<u8>,
}

impl fmt::Debug for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Slot")
            .field("block_id", &self.block_id)
            .field("leaf", &self.leaf)
            .finish_non_exhaustive()
    }
}

/// Bucket plaintext length `12 + Z·(8 + B)`.
pub fn bucket_plaintext_len(z: u32, b: u32) -> usize {
    12 + z as usize * (8 + b as usize)
}

/// Encode a bucket with at most `z` occupied slots (empty slots appended).
pub fn encode_bucket(z: u32, b: u32, slots: &[Slot]) -> Result<Vec<u8>> {
    if slots.len() > z as usize {
        return Err(invalid("too many blocks for bucket"));
    }
    let mut out = Vec::with_capacity(bucket_plaintext_len(z, b));
    out.extend_from_slice(BUCKET_MAGIC);
    out.extend_from_slice(&z.to_be_bytes());
    out.extend_from_slice(&b.to_be_bytes());
    for s in slots {
        if s.block_id == EMPTY || s.data.len() != b as usize {
            return Err(invalid("invalid bucket slot"));
        }
        out.extend_from_slice(&s.block_id.to_be_bytes());
        out.extend_from_slice(&s.leaf.to_be_bytes());
        out.extend_from_slice(&s.data);
    }
    for _ in slots.len()..z as usize {
        out.extend_from_slice(&EMPTY.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.resize(out.len() + b as usize, 0);
    }
    debug_assert_eq!(out.len(), bucket_plaintext_len(z, b));
    Ok(out)
}

/// Strict bucket decoder: returns the occupied slots in slot order. Block ids are unique;
/// range/path checks need the tree and live in [`crate::oram`].
pub fn decode_bucket(plaintext: &[u8], z: u32, b: u32) -> Result<Vec<Slot>> {
    let bad = || integrity("malformed bucket");
    if plaintext.len() != bucket_plaintext_len(z, b) || &plaintext[..4] != BUCKET_MAGIC {
        return Err(bad());
    }
    let rd = |p: usize| {
        u32::from_be_bytes([
            plaintext[p],
            plaintext[p + 1],
            plaintext[p + 2],
            plaintext[p + 3],
        ])
    };
    if rd(4) != z || rd(8) != b {
        return Err(bad());
    }
    let mut out: Vec<Slot> = Vec::new();
    let slot_len = 8 + b as usize;
    for i in 0..z as usize {
        let p = 12 + i * slot_len;
        let block_id = rd(p);
        let leaf = rd(p + 4);
        let data = &plaintext[p + 8..p + slot_len];
        if block_id == EMPTY {
            if leaf != 0 || data.iter().any(|x| *x != 0) {
                return Err(bad());
            }
            continue;
        }
        if out.iter().any(|s| s.block_id == block_id) {
            return Err(bad());
        }
        out.push(Slot {
            block_id,
            leaf,
            data: data.to_vec(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> NodeLayout {
        NodeLayout::new(
            3,
            &HnswParams {
                m: 2,
                ef_construction: 4,
                ef_search: 4,
                max_layers: 3,
                fixed_neighbor_slots: 4,
            },
            &OramParams {
                tree_height: 2,
                bucket_size: 2,
                block_size_bytes: 64,
            },
        )
        .unwrap()
    }

    #[test]
    fn node_roundtrip_and_strictness() {
        let l = layout();
        assert_eq!(l.min_block_size(), 5 + 12 + 4 * (4 + 2 * 2));
        let n = NodeBlock {
            node_id: 3,
            top_level: 1,
            vector: vec![0.5, -1.0, 2.0],
            neighbors: vec![vec![1, 2, 4], vec![2]],
        };
        let bytes = n.encode(&l).unwrap();
        assert_eq!(bytes.len(), 64);
        assert_eq!(NodeBlock::decode(&bytes, &l, 5).unwrap(), n);
        // neighbor id out of range
        assert!(NodeBlock::decode(&bytes, &l, 4).is_err());
        // nonzero padding
        let mut p = bytes.clone();
        *p.last_mut().unwrap() = 1;
        assert!(NodeBlock::decode(&p, &l, 5).is_err());
        // wrong size
        assert!(NodeBlock::decode(&bytes[..63], &l, 5).is_err());
        // link above top level
        let mut hi = bytes.clone();
        let lvl2 = 5 + 12 + 4 * 4 + 4 * 2;
        hi[lvl2..lvl2 + 4].copy_from_slice(&1u32.to_be_bytes());
        assert!(NodeBlock::decode(&hi, &l, 5).is_err());
        // NaN
        let mut nan = bytes.clone();
        nan[5..9].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(NodeBlock::decode(&nan, &l, 5).is_err());
        // too small block rejected by layout
        assert!(
            NodeLayout::new(
                3,
                &HnswParams {
                    m: 2,
                    ef_construction: 4,
                    ef_search: 4,
                    max_layers: 3,
                    fixed_neighbor_slots: 4
                },
                &OramParams {
                    tree_height: 2,
                    bucket_size: 2,
                    block_size_bytes: 40
                }
            )
            .is_err()
        );
        assert!(!format!("{n:?}").contains("0.5"));
    }

    #[test]
    fn result_roundtrip_and_strictness() {
        let r = ResultRecord {
            node_id: 7,
            logical_id: LogicalId::new("doc-7").unwrap(),
            payload: Some(vec![1, 2, 3]),
        };
        let bytes = r.encode(32).unwrap();
        assert_eq!(ResultRecord::decode(&bytes, 32, 7).unwrap(), r);
        assert!(ResultRecord::decode(&bytes, 32, 8).is_err());
        let none = ResultRecord {
            payload: None,
            ..r.clone()
        };
        let b2 = none.encode(32).unwrap();
        assert_eq!(ResultRecord::decode(&b2, 32, 7).unwrap(), none);
        assert!(r.encode(16).is_err());
        let mut p = bytes.clone();
        p[31] = 9;
        assert!(ResultRecord::decode(&p, 32, 7).is_err());
        assert!(
            ResultRecord {
                payload: Some(vec![]),
                ..r
            }
            .encode(32)
            .is_err()
        );
    }

    #[test]
    fn bucket_roundtrip_and_strictness() {
        let s = vec![Slot {
            block_id: 4,
            leaf: 2,
            data: vec![9; 8],
        }];
        let pt = encode_bucket(3, 8, &s).unwrap();
        assert_eq!(pt.len(), bucket_plaintext_len(3, 8));
        assert_eq!(decode_bucket(&pt, 3, 8).unwrap(), s);
        assert!(decode_bucket(&pt, 2, 8).is_err());
        let mut bad = pt.clone();
        bad[0] = b'X';
        assert!(decode_bucket(&bad, 3, 8).is_err());
        let mut dirty_empty = pt.clone();
        let last = dirty_empty.len() - 1;
        dirty_empty[last] = 1;
        assert!(decode_bucket(&dirty_empty, 3, 8).is_err());
        let dup = encode_bucket(3, 8, &[s[0].clone(), s[0].clone()]).unwrap();
        assert!(decode_bucket(&dup, 3, 8).is_err());
        assert!(encode_bucket(1, 8, &[s[0].clone(), s[0].clone()]).is_err());
    }
}
