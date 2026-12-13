//! Physical layout of a private collection's ORAM indexes (design §12.1, §12.2).
//!
//! A private collection has exactly two ORAM trees, `hnsw` and `result` (index names sort in
//! this order, which is also the root-set order). Search windows have a fixed shape derived
//! from the manifest's [`SearchBudget`]: seq `0..R_h` read `hnsw` with `paths_per_round`
//! leaves each, seq `R_h..R_h+R_r` read `result` with `result_paths_per_round` leaves each.

use sec_protocol::ids::IndexName;
use sec_protocol::manifest::{OramParams, SearchBudget, SecurityManifest};
use sec_protocol::{ErrorCode, SecError};

pub const HNSW_INDEX: &str = "hnsw";
pub const RESULT_INDEX: &str = "result";

/// One ORAM tree of a private collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexLayout {
    pub index: IndexName,
    pub params: OramParams,
    /// Exact ciphertext length of every bucket of this index.
    pub bucket_ciphertext_len: usize,
}

/// The indexes of a private manifest, sorted by name. Non-private manifests have none.
pub fn index_layouts(manifest: &SecurityManifest) -> Result<Vec<IndexLayout>, SecError> {
    let Some(pi) = &manifest.private_index else {
        return Err(SecError::new(
            ErrorCode::UnsupportedCapability,
            "collection has no private index",
        ));
    };
    let mk = |name: &str, params: &OramParams| -> Result<IndexLayout, SecError> {
        let len = sec_crypto::envelope::bucket_ciphertext_len(
            params.bucket_size,
            params.block_size_bytes,
        )
        .map_err(SecError::from)?;
        Ok(IndexLayout {
            index: IndexName::new(name).map_err(|_| SecError::internal())?,
            params: params.clone(),
            bucket_ciphertext_len: len,
        })
    };
    Ok(vec![
        mk(HNSW_INDEX, &pi.hnsw_oram)?,
        mk(RESULT_INDEX, &pi.result_oram)?,
    ])
}

pub fn find_layout<'a>(
    layouts: &'a [IndexLayout],
    index: &IndexName,
) -> Result<&'a IndexLayout, SecError> {
    layouts
        .iter()
        .find(|l| &l.index == index)
        .ok_or_else(|| SecError::invalid("unknown index"))
}

/// Expected `(index name, leaf count)` of search window `seq`, or `BudgetExceeded` past the
/// fixed transcript.
pub fn window_shape(budget: &SearchBudget, seq: u32) -> Result<(&'static str, u32), SecError> {
    let rh = budget.hnsw_rounds();
    if seq < rh {
        Ok((HNSW_INDEX, budget.paths_per_round))
    } else if seq < budget.total_windows() {
        Ok((RESULT_INDEX, budget.result_paths_per_round))
    } else {
        Err(SecError::new(
            ErrorCode::BudgetExceeded,
            "read window beyond the fixed transcript budget",
        ))
    }
}
