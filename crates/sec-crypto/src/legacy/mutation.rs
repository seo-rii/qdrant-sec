//! Legacy private ORAM v2 append contract (family B; notes 01 §9,
//! legacy `lib/crypto/src/private_oram_mutation.rs`).
//!
//! Structs mirror the legacy JSON shapes so `sec-migrate` can parse exported fixtures/state
//! directly. Tags: index kind `hnsw=1, result=2`; vector encoding `f32_le=1, i8_quantized=2,
//! pq_code=3, binary_quantized=4`; distance `cosine=1, dot=2, euclid=3, manhattan=4`; ORAM kind
//! `path_oram=1`; result privacy `ids_visible=1, private_payload_oram_required=2`; point
//! operation `visible_point_record=1, no_server_point_record=2`.

#[cfg(feature = "legacy-vectors")]
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

#[cfg(feature = "legacy-vectors")]
use super::encoding::b64_decode_exact;
use super::encoding::{LegacyWriter, sha256_b64};
use crate::{CryptoError, Result};

pub const MANIFEST_V2_DOMAIN: &str = "qdrant-sec/private-oram-v2-manifest-signature/v1";
pub const SIGNED_STATE_V2_DOMAIN: &str = "qdrant-sec/private-oram-signed-state/v2";
pub const MUTATION_V1_DOMAIN: &str = "qdrant-sec/private-oram-mutation/v1";
pub const APPEND_READ_TRANSCRIPT_V1_DOMAIN: &str =
    "qdrant-sec/private-oram-append-read-transcript/v1";
pub const APPEND_WRITEBACK_V1_DOMAIN: &str = "qdrant-sec/private-oram-append-writeback/v1";
pub const NO_SERVER_POINT_RECORD_V1_DOMAIN: &str =
    "qdrant-sec/private-oram-no-server-point-record/v1";
pub const VISIBLE_POINT_RECORD_V1_DOMAIN: &str = "qdrant-sec/private-oram-visible-point-record/v1";

/// Legacy limits (`private_oram_mutation.rs:38-40`).
pub const MAX_INDEXES: usize = 1024;
pub const MAX_BUCKET_REFS: usize = 65_536;

fn tag(map: &[(&str, u8)], value: &str, what: &'static str) -> Result<u8> {
    map.iter()
        .find(|(k, _)| *k == value)
        .map(|(_, t)| *t)
        .ok_or(CryptoError::InvalidInput(what))
}

pub fn index_kind_tag(kind: &str) -> Result<u8> {
    tag(
        &[("hnsw", 1), ("result", 2)],
        kind,
        "unknown legacy index kind",
    )
}

fn vector_encoding_tag(v: &str) -> Result<u8> {
    tag(
        &[
            ("f32_le", 1),
            ("i8_quantized", 2),
            ("pq_code", 3),
            ("binary_quantized", 4),
        ],
        v,
        "unknown legacy vector encoding",
    )
}

fn distance_tag(v: &str) -> Result<u8> {
    tag(
        &[("cosine", 1), ("dot", 2), ("euclid", 3), ("manhattan", 4)],
        v,
        "unknown legacy distance",
    )
}

fn result_privacy_tag(v: &str) -> Result<u8> {
    tag(
        &[("ids_visible", 1), ("private_payload_oram_required", 2)],
        v,
        "unknown legacy result privacy",
    )
}

#[cfg(feature = "legacy-vectors")]
fn point_operation_tag(v: &str) -> Result<u8> {
    tag(
        &[("visible_point_record", 1), ("no_server_point_record", 2)],
        v,
        "unknown legacy point operation",
    )
}

fn len_u32(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| CryptoError::LimitExceeded("legacy list too long"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyOramParamsV2 {
    pub kind: String,
    pub bucket_size: u32,
    pub block_size_bytes: u32,
    pub tree_height: u32,
    pub path_batch_size: u32,
}

impl LegacyOramParamsV2 {
    fn write(&self, w: &mut LegacyWriter) -> Result<()> {
        w.u8(tag(
            &[("path_oram", 1)],
            &self.kind,
            "unknown legacy ORAM kind",
        )?)
        .u32(self.bucket_size)
        .u32(self.block_size_bytes)
        .u32(self.tree_height)
        .u32(self.path_batch_size);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyHnswGraphParams {
    pub m: u32,
    pub ef_construction: u32,
    pub max_layers: u32,
    pub fixed_neighbor_slots: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyFixedSearchBudget {
    pub enabled: bool,
    pub upper_layer_steps: u32,
    pub base_layer_steps: u32,
    pub paths_per_round: u32,
    pub fixed_result_k: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyHnswParamsV2 {
    pub provider: String,
    pub binding: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    pub dim: u32,
    pub vector_encoding: String,
    pub distance: String,
    pub hnsw: LegacyHnswGraphParams,
    pub oram: LegacyOramParamsV2,
    pub fixed_search_budget: LegacyFixedSearchBudget,
    pub max_neighbor_rewrites: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyResultParamsV2 {
    pub provider: String,
    pub binding: String,
    pub key_id: String,
    pub rk_id: String,
    pub rk_epoch: u64,
    pub oram: LegacyOramParamsV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LegacyIndexParamsV2 {
    Hnsw(LegacyHnswParamsV2),
    Result(LegacyResultParamsV2),
}

impl LegacyIndexParamsV2 {
    pub fn kind_tag(&self) -> u8 {
        match self {
            LegacyIndexParamsV2::Hnsw(_) => 1,
            LegacyIndexParamsV2::Result(_) => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyCapacityV2 {
    pub bucket_count: u64,
    pub logical_capacity: u64,
    pub reserved_physical_slots: u64,
    pub max_client_stash_blocks: u32,
    pub fixed_append_read_path_count: u32,
    pub fixed_append_write_bucket_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyManifestIndexV2 {
    pub index_name: String,
    pub params: LegacyIndexParamsV2,
    pub capacity: LegacyCapacityV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyImmutableManifestV2 {
    pub version: u16,
    pub collection_id: String,
    pub manifest_nonce: String,
    pub indexes: Vec<LegacyManifestIndexV2>,
    pub result_privacy: String,
    pub owner_signing_key_id: String,
    pub created_at_unix: u64,
}

fn check_index_order<'a>(items: impl Iterator<Item = (u8, &'a str)>) -> Result<()> {
    let mut prev: Option<(u8, &str)> = None;
    let mut n = 0usize;
    for cur in items {
        n += 1;
        if let Some(p) = prev
            && (p.0, p.1.as_bytes()) >= (cur.0, cur.1.as_bytes())
        {
            return Err(CryptoError::InvalidInput(
                "legacy indexes must be strictly ascending",
            ));
        }
        prev = Some(cur);
    }
    if n == 0 || n > MAX_INDEXES {
        return Err(CryptoError::InvalidInput("invalid legacy index count"));
    }
    Ok(())
}

impl LegacyImmutableManifestV2 {
    pub fn signature_message(&self) -> Result<Vec<u8>> {
        check_index_order(
            self.indexes
                .iter()
                .map(|i| (i.params.kind_tag(), i.index_name.as_str())),
        )?;
        let mut w = LegacyWriter::family_b(MANIFEST_V2_DOMAIN);
        w.u16(self.version)
            .str(&self.collection_id)
            .str(&self.manifest_nonce)
            .u32(len_u32(self.indexes.len())?);
        for ix in &self.indexes {
            w.u8(ix.params.kind_tag()).str(&ix.index_name);
            match &ix.params {
                LegacyIndexParamsV2::Hnsw(p) => {
                    w.str(&p.provider)
                        .str(&p.binding)
                        .str(&p.key_id)
                        .str(&p.rk_id)
                        .u64(p.rk_epoch)
                        .u32(p.dim)
                        .u8(vector_encoding_tag(&p.vector_encoding)?)
                        .u8(distance_tag(&p.distance)?)
                        .u32(p.hnsw.m)
                        .u32(p.hnsw.ef_construction)
                        .u32(p.hnsw.max_layers)
                        .u32(p.hnsw.fixed_neighbor_slots);
                    p.oram.write(&mut w)?;
                    let b = &p.fixed_search_budget;
                    w.bool(b.enabled)
                        .u32(b.upper_layer_steps)
                        .u32(b.base_layer_steps)
                        .u32(b.paths_per_round)
                        .u32(b.fixed_result_k)
                        .u32(p.max_neighbor_rewrites);
                }
                LegacyIndexParamsV2::Result(p) => {
                    w.str(&p.provider)
                        .str(&p.binding)
                        .str(&p.key_id)
                        .str(&p.rk_id)
                        .u64(p.rk_epoch);
                    p.oram.write(&mut w)?;
                }
            }
            let c = &ix.capacity;
            w.u64(c.bucket_count)
                .u64(c.logical_capacity)
                .u64(c.reserved_physical_slots)
                .u32(c.max_client_stash_blocks)
                .u32(c.fixed_append_read_path_count)
                .u32(c.fixed_append_write_bucket_count);
        }
        w.u8(result_privacy_tag(&self.result_privacy)?)
            .str(&self.owner_signing_key_id)
            .u64(self.created_at_unix);
        Ok(w.finish())
    }

    /// `manifest_digest` = b64url(SHA-256(signature message)).
    pub fn digest(&self) -> Result<String> {
        Ok(sha256_b64(&self.signature_message()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyStateIndexV2 {
    pub kind: String,
    pub index_name: String,
    pub index_epoch: u64,
    pub root_hash: String,
    pub logical_count: u64,
    pub dummy_count: u64,
    pub last_writeback_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacySignedStateV2 {
    pub version: u16,
    pub collection_id: String,
    pub manifest_digest: String,
    pub layout_generation: u64,
    pub layout_digest: String,
    pub state_sequence: u64,
    pub indexes: Vec<LegacyStateIndexV2>,
    pub client_state_digest: String,
    #[serde(default)]
    pub last_mutation_id: Option<String>,
    pub owner_signing_key_id: String,
    pub signed_at_unix: u64,
}

#[cfg(feature = "legacy-vectors")]
impl LegacySignedStateV2 {
    pub fn signature_message(&self) -> Result<Vec<u8>> {
        let tags = self
            .indexes
            .iter()
            .map(|i| index_kind_tag(&i.kind).map(|t| (t, i.index_name.as_str())))
            .collect::<Result<Vec<_>>>()?;
        check_index_order(tags.iter().copied())?;
        let mut w = LegacyWriter::family_b(SIGNED_STATE_V2_DOMAIN);
        w.u16(self.version)
            .str(&self.collection_id)
            .str(&self.manifest_digest)
            .u64(self.layout_generation)
            .str(&self.layout_digest)
            .u64(self.state_sequence)
            .u32(len_u32(self.indexes.len())?);
        for (ix, (t, _)) in self.indexes.iter().zip(&tags) {
            w.u8(*t)
                .str(&ix.index_name)
                .u64(ix.index_epoch)
                .str(&ix.root_hash)
                .u64(ix.logical_count)
                .u64(ix.dummy_count)
                .str(&ix.last_writeback_digest);
        }
        w.str(&self.client_state_digest)
            .opt_str(self.last_mutation_id.as_deref())
            .str(&self.owner_signing_key_id)
            .u64(self.signed_at_unix);
        Ok(w.finish())
    }

    /// State digest = b64url(SHA-256(signature message)).
    pub fn digest(&self) -> Result<String> {
        Ok(sha256_b64(&self.signature_message()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyStateSignature {
    pub alg: String,
    pub key_id: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacySignedStateEnvelopeV2 {
    pub state: LegacySignedStateV2,
    pub signature: LegacyStateSignature,
}

#[cfg(feature = "legacy-vectors")]
impl LegacySignedStateEnvelopeV2 {
    /// Verify the owner signature over the state message.
    pub fn verify(&self, public_key: &[u8]) -> Result<()> {
        if self.signature.alg != super::ED25519
            || self.signature.key_id != self.state.owner_signing_key_id
        {
            return Err(CryptoError::SignatureInvalid);
        }
        let sig =
            b64_decode_exact(&self.signature.sig, 64).map_err(|_| CryptoError::SignatureInvalid)?;
        super::verify_ed25519(public_key, &self.state.signature_message()?, &sig)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyBucketRef {
    pub bucket_id: u64,
    pub ciphertext_sha256: String,
    pub bucket_commitment: String,
}

#[cfg(feature = "legacy-vectors")]
fn write_bucket_refs(w: &mut LegacyWriter, refs: &[LegacyBucketRef]) -> Result<()> {
    if refs.len() > MAX_BUCKET_REFS {
        return Err(CryptoError::LimitExceeded("too many legacy bucket refs"));
    }
    // Ordered occurrences: duplicates are allowed here (unlike the v1 commit messages).
    w.u32(len_u32(refs.len())?);
    for r in refs {
        w.u64(r.bucket_id)
            .str(&r.ciphertext_sha256)
            .str(&r.bucket_commitment);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyIndexWritebackV1 {
    pub kind: String,
    pub index_name: String,
    pub read_path_count: u32,
    pub read_transcript_digest: String,
    pub updated_buckets: Vec<LegacyBucketRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyAppendMutationV1 {
    pub version: u16,
    pub mutation_id: String,
    pub collection_id: String,
    pub manifest_digest: String,
    pub layout_generation: u64,
    pub writer_lease_digest: String,
    pub writer_fence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub old_state: LegacySignedStateEnvelopeV2,
    pub new_state: LegacySignedStateEnvelopeV2,
    pub point_operation_kind: String,
    pub point_operation_digest: String,
    pub writebacks: Vec<LegacyIndexWritebackV1>,
    pub owner_signing_key_id: String,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyAppendMutationV1 {
    /// The embedded state signatures are not part of the message; only the state digests.
    pub fn signature_message(&self) -> Result<Vec<u8>> {
        let tags = self
            .writebacks
            .iter()
            .map(|wb| index_kind_tag(&wb.kind).map(|t| (t, wb.index_name.as_str())))
            .collect::<Result<Vec<_>>>()?;
        check_index_order(tags.iter().copied())?;
        let mut w = LegacyWriter::family_b(MUTATION_V1_DOMAIN);
        w.u16(self.version)
            .str(&self.mutation_id)
            .str(&self.collection_id)
            .str(&self.manifest_digest)
            .u64(self.layout_generation)
            .str(&self.writer_lease_digest)
            .u64(self.writer_fence)
            .u64(self.issued_at_unix)
            .u64(self.expires_at_unix)
            .str(self.old_state.state.digest()?)
            .str(self.new_state.state.digest()?)
            .u8(point_operation_tag(&self.point_operation_kind)?)
            .str(&self.point_operation_digest)
            .u32(len_u32(self.writebacks.len())?);
        for (wb, (t, _)) in self.writebacks.iter().zip(&tags) {
            w.u8(*t)
                .str(&wb.index_name)
                .u32(wb.read_path_count)
                .str(&wb.read_transcript_digest);
            write_bucket_refs(&mut w, &wb.updated_buckets)?;
        }
        w.str(&self.owner_signing_key_id);
        Ok(w.finish())
    }

    /// `append_writeback_v1` message of writeback `i`, pairing it with the old and new state
    /// entries of the same index.
    pub fn writeback_message(&self, i: usize) -> Result<Vec<u8>> {
        let wb = self
            .writebacks
            .get(i)
            .ok_or(CryptoError::InvalidInput("writeback index out of range"))?;
        let find = |s: &LegacySignedStateV2| {
            s.indexes
                .iter()
                .find(|x| x.kind == wb.kind && x.index_name == wb.index_name)
                .cloned()
                .ok_or(CryptoError::InvalidInput(
                    "writeback index missing from state",
                ))
        };
        let old = find(&self.old_state.state)?;
        let new = find(&self.new_state.state)?;
        append_writeback_message(&self.collection_id, &self.manifest_digest, &old, &new, wb)
    }
}

/// `append_writeback_v1` (digest = new state `last_writeback_digest`).
#[cfg(feature = "legacy-vectors")]
pub fn append_writeback_message(
    collection_id: &str,
    manifest_digest: &str,
    old: &LegacyStateIndexV2,
    new: &LegacyStateIndexV2,
    wb: &LegacyIndexWritebackV1,
) -> Result<Vec<u8>> {
    if old.index_epoch.checked_add(1) != Some(new.index_epoch) {
        return Err(CryptoError::InvalidInput(
            "legacy writeback epoch must advance by one",
        ));
    }
    if wb.read_path_count == 0 {
        return Err(CryptoError::InvalidInput("legacy writeback without reads"));
    }
    let mut w = LegacyWriter::family_b(APPEND_WRITEBACK_V1_DOMAIN);
    w.str(collection_id)
        .str(manifest_digest)
        .u8(index_kind_tag(&wb.kind)?)
        .str(&wb.index_name)
        .u64(old.index_epoch)
        .u64(new.index_epoch)
        .str(&old.root_hash)
        .str(&new.root_hash)
        .u32(wb.read_path_count)
        .str(&wb.read_transcript_digest);
    write_bucket_refs(&mut w, &wb.updated_buckets)?;
    Ok(w.finish())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyReadWindowV1 {
    pub sequence: u32,
    /// Path ids: 11-char b64url of the u64be leaf.
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyAppendReadTranscriptV1 {
    pub collection_id: String,
    pub manifest_digest: String,
    pub mutation_id: String,
    pub old_state_digest: String,
    pub writer_lease_digest: String,
    pub writer_fence: u64,
    pub paths_per_window: u32,
    pub tree_height: u32,
    pub kind: String,
    pub index_name: String,
    pub windows: Vec<LegacyReadWindowV1>,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyAppendReadTranscriptV1 {
    pub fn digest_message(&self) -> Result<Vec<u8>> {
        if self.writer_fence == 0 || !(1..=62).contains(&self.tree_height) {
            return Err(CryptoError::InvalidInput("invalid legacy read transcript"));
        }
        let mut w = LegacyWriter::family_b(APPEND_READ_TRANSCRIPT_V1_DOMAIN);
        w.str(&self.collection_id)
            .str(&self.manifest_digest)
            .str(&self.mutation_id)
            .str(&self.old_state_digest)
            .str(&self.writer_lease_digest)
            .u64(self.writer_fence)
            .u32(self.paths_per_window)
            .u32(self.tree_height)
            .u8(index_kind_tag(&self.kind)?)
            .str(&self.index_name)
            .u32(len_u32(self.windows.len())?);
        for (i, win) in self.windows.iter().enumerate() {
            if win.sequence as usize != i || win.paths.len() != self.paths_per_window as usize {
                return Err(CryptoError::InvalidInput("invalid legacy read window"));
            }
            let mut seen = HashSet::new();
            w.u32(win.sequence).u32(len_u32(win.paths.len())?);
            for p in &win.paths {
                let raw = b64_decode_exact(p, 8)?;
                let leaf = u64::from_be_bytes(raw.try_into().expect("8 bytes"));
                if leaf >= (1u64 << self.tree_height) || !seen.insert(leaf) {
                    return Err(CryptoError::InvalidInput("invalid legacy read path"));
                }
                w.str(p);
            }
        }
        Ok(w.finish())
    }

    pub fn digest(&self) -> Result<String> {
        Ok(sha256_b64(&self.digest_message()?))
    }
}

/// `no_server_point_record_v1` (digest = mutation `point_operation_digest`).
#[cfg(feature = "legacy-vectors")]
pub fn no_server_point_record_message(
    collection_id: &str,
    manifest_digest: &str,
    mutation_id: &str,
) -> Vec<u8> {
    let mut w = LegacyWriter::family_b(NO_SERVER_POINT_RECORD_V1_DOMAIN);
    w.str(collection_id).str(manifest_digest).str(mutation_id);
    w.finish()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "legacy-vectors")]
pub struct LegacyVisiblePointRecordV1 {
    pub collection_id: String,
    pub manifest_digest: String,
    pub mutation_id: String,
    pub point_id: String,
    pub staged_insert_sha256: String,
}

#[cfg(feature = "legacy-vectors")]
impl LegacyVisiblePointRecordV1 {
    pub fn digest_message(&self) -> Vec<u8> {
        let mut w = LegacyWriter::family_b(VISIBLE_POINT_RECORD_V1_DOMAIN);
        w.str(&self.collection_id)
            .str(&self.manifest_digest)
            .str(&self.mutation_id)
            .str(&self.point_id)
            .str(&self.staged_insert_sha256);
        w.finish()
    }
}
