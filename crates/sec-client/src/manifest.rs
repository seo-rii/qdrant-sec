//! Manifest builders for every profile (spec §9, §10).
//!
//! - `managed_payload` / `trusted_ckks`: authority = the pinned service key; the manifest is
//!   sent unsigned and the service signs it (the SDK verifies the stored manifest).
//! - `client_ckks_storage` / `private_ann_*`: authority = owner; the owner signs.

use sec_crypto::aead::{AeadKey, Nonce};
use sec_crypto::envelope::{EnvelopeBinding, ObjectRef, SealedEnvelope};
use sec_private_index::codec::NodeLayout;
use sec_private_index::tuning;
use sec_protocol::ids::{
    CollectionId, DisplayName, FieldPath, IncarnationId, KeyEpoch, KeyId, LogicalId, TenantId,
};
use sec_protocol::manifest::{
    AuthorityRef, CkksPacking, CkksProfileRef, HnswParams, Limits, OramParams, PrivateIndexParams,
    PublicField, SearchBudget, SecurityManifest, SignedManifest, SigningKeyRef, hard_limits,
};
use sec_protocol::profile::{Distance, PayloadProtection, Profile, PublicFieldKind, ResultPrivacy};
use sec_protocol::wire::CkksProfileInfo;
use sec_protocol::{Digest32, ErrorCode};

use crate::error::{Result, err, invalid};
use crate::keys::OwnerKeys;

/// Common manifest fields; finish with one of the profile methods.
#[derive(Debug, Clone)]
pub struct ManifestBuilder {
    tenant_id: TenantId,
    display_name: DisplayName,
    dimension: u32,
    distance: Distance,
    collection_id: CollectionId,
    incarnation_id: IncarnationId,
    limits: Limits,
    /// `limits` was set by the caller (never widened for a private index).
    limits_explicit: bool,
    public_fields: Vec<PublicField>,
}

fn ckks_ref(info: &CkksProfileInfo, plaintext_ingest: bool, result_mask: bool) -> CkksProfileRef {
    CkksProfileRef {
        profile_name: info.profile_name.clone(),
        context_digest: info.context_digest,
        packing: CkksPacking::OneVectorPerCiphertext,
        result_mask,
        trusted_plaintext_ingest: plaintext_ingest,
    }
}

impl ManifestBuilder {
    /// New collection identity (random collection and incarnation ids).
    pub fn new(
        tenant_id: TenantId,
        display_name: DisplayName,
        dimension: u32,
        distance: Distance,
    ) -> Self {
        ManifestBuilder {
            tenant_id,
            display_name,
            dimension,
            distance,
            collection_id: CollectionId::new_random(),
            incarnation_id: IncarnationId::new_random(),
            limits: Limits::default(),
            limits_explicit: false,
            public_fields: Vec::new(),
        }
    }

    pub fn collection_id(mut self, id: CollectionId) -> Self {
        self.collection_id = id;
        self
    }

    pub fn incarnation_id(mut self, id: IncarnationId) -> Self {
        self.incarnation_id = id;
        self
    }

    /// Manifest limits (default: `Limits::default()`). Explicit limits are used as given: a
    /// private index whose budget does not fit them fails validation.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self.limits_explicit = true;
        self
    }

    /// Allowlist one public (filterable, projected) field.
    pub fn public_field(mut self, path: FieldPath, kind: PublicFieldKind) -> Self {
        self.public_fields.push(PublicField { path, kind });
        self
    }

    fn base(
        self,
        profile: Profile,
        key_id: KeyId,
        key_epoch: KeyEpoch,
        authority: AuthorityRef,
        owner_signing_keys: Vec<SigningKeyRef>,
    ) -> SecurityManifest {
        SecurityManifest {
            schema_version: sec_protocol::SCHEMA_VERSION,
            tenant_id: self.tenant_id,
            collection_id: self.collection_id,
            incarnation_id: self.incarnation_id,
            display_name: self.display_name,
            profile,
            dimension: self.dimension,
            distance: self.distance,
            context_digest: None,
            key_id,
            key_epoch,
            owner_signing_keys,
            authority,
            limits: self.limits,
            result_privacy: ResultPrivacy::IdsVisible,
            payload_protection: PayloadProtection::None,
            public_fields: self.public_fields,
            ckks: None,
            private_index: None,
        }
    }

    /// `managed_payload`: protected fields sealed by the gateway with the managed key
    /// `key_id/key_epoch` (one of `CapabilitiesView::managed_keys`).
    pub fn managed_payload(
        self,
        authority: &SigningKeyRef,
        key_id: KeyId,
        key_epoch: KeyEpoch,
    ) -> Result<SecurityManifest> {
        let mut m = self.base(
            Profile::ManagedPayload,
            key_id,
            key_epoch,
            AuthorityRef::Service {
                key: authority.clone(),
            },
            Vec::new(),
        );
        m.payload_protection = PayloadProtection::ManagedAead;
        m.validate()?;
        Ok(m)
    }

    /// `trusted_ckks`: full-scan CKKS search on the configured context `ckks`. `owner` (if
    /// given) is listed so it can ingest client ciphertexts and sign ciphertext queries.
    #[allow(clippy::too_many_arguments)]
    pub fn trusted_ckks(
        self,
        authority: &SigningKeyRef,
        key_id: KeyId,
        key_epoch: KeyEpoch,
        ckks: &CkksProfileInfo,
        owner: Option<&OwnerKeys>,
        plaintext_ingest: bool,
        result_mask: bool,
    ) -> Result<SecurityManifest> {
        let mut m = self.base(
            Profile::TrustedCkks,
            key_id,
            key_epoch,
            AuthorityRef::Service {
                key: authority.clone(),
            },
            owner.map(|o| vec![o.signing_key_ref()]).unwrap_or_default(),
        );
        m.context_digest = Some(ckks.context_digest);
        m.ckks = Some(ckks_ref(ckks, plaintext_ingest, result_mask));
        m.validate()?;
        Ok(m)
    }

    /// `client_ckks_storage`: owner-signed opaque CKKS records with client payload AEAD, under
    /// the owner's **own** CKKS context `ckks` (see [`crate::ckks::ClientCkksContext`]; the
    /// service refuses a context it serves itself).
    pub fn client_ckks_storage(
        self,
        owner: &OwnerKeys,
        ckks: &crate::ckks::ClientCkksContext,
    ) -> Result<SignedManifest> {
        if self.dimension > ckks.max_dimension() {
            return Err(err(
                ErrorCode::InvalidArgument,
                "dimension exceeds the CKKS profile's slots",
            ));
        }
        let mut m = self.base(
            Profile::ClientCkksStorage,
            owner.data_key_id().clone(),
            owner.data_key_epoch(),
            AuthorityRef::Owner,
            vec![owner.signing_key_ref()],
        );
        m.payload_protection = PayloadProtection::ClientAead;
        m.context_digest = Some(ckks.context_digest());
        m.ckks = Some(CkksProfileRef {
            profile_name: ckks.profile_name().to_owned(),
            context_digest: ckks.context_digest(),
            packing: CkksPacking::OneVectorPerCiphertext,
            result_mask: true,
            trusted_plaintext_ingest: false,
        });
        owner.sign_manifest(m)
    }

    /// `private_ann_ids_visible` / `private_ann_ids_hidden` with fixed parameters `params`.
    /// Payloads (client AEAD, inside the result ORAM) are enabled with `client_payloads`.
    ///
    /// Unless [`Self::limits`] was called, the private limits are widened to what `params`
    /// needs ([`fit_private_limits`]); the default limits (16 paths per window, 256 windows,
    /// 64 MiB writeback) are smaller than the recommended budgets of
    /// [`PrivateParamsBuilder`] for larger collections.
    pub fn private_ann(
        self,
        owner: &OwnerKeys,
        ids_hidden: bool,
        params: PrivateIndexParams,
        client_payloads: bool,
    ) -> Result<SignedManifest> {
        let limits_explicit = self.limits_explicit;
        let profile = if ids_hidden {
            Profile::PrivateAnnIdsHidden
        } else {
            Profile::PrivateAnnIdsVisible
        };
        if ids_hidden && !self.public_fields.is_empty() {
            return Err(err(
                ErrorCode::PolicyMismatch,
                "ids_hidden collections cannot have public fields",
            ));
        }
        let mut m = self.base(
            profile,
            owner.data_key_id().clone(),
            owner.data_key_epoch(),
            AuthorityRef::Owner,
            vec![owner.signing_key_ref()],
        );
        m.result_privacy = if ids_hidden {
            ResultPrivacy::IdsHidden
        } else {
            ResultPrivacy::IdsVisible
        };
        if client_payloads {
            m.payload_protection = PayloadProtection::ClientAead;
        }
        if !limits_explicit {
            m.limits = fit_private_limits(m.limits, &params)?;
        }
        m.private_index = Some(params);
        owner.sign_manifest(m)
    }
}

/// Parameters for a private index.
///
/// Defaults come from [`sec_private_index::tuning::recommended`]: HNSW `m` = 16,
/// `ef_construction` = 200, `2m` level-0 slots, `ceil(log_m capacity)` layers, 64 paths per
/// round, and a layer-0 budget that fetches
/// [`sec_private_index::tuning::worst_case_fetch_fraction`] of the capacity (0.85 → 0.5 of N
/// for N = 1k → 10k at d ≤ 128, all of N at d ≥ 512). That meets spec §22 (recall@10 mean ≥
/// 0.95, p10 ≥ 0.90) on every grid corpus, uniform included, for N ≤ 10k (PRIVATE_INDEX
/// §13.2). Structured data (clusters, real embeddings) needs far less: measure on the owner's
/// own data and lower the budget with [`Self::fetch_fraction`] or [`Self::budget`].
#[derive(Debug, Clone)]
pub struct PrivateParamsBuilder {
    capacity: u32,
    dimension: u32,
    max_logical_id_bytes: usize,
    max_payload_bytes: usize,
    key_id_bytes: usize,
    bucket_size: u32,
    hnsw: Option<HnswParams>,
    budget: Option<(u32, u32, u32)>,
    fetch_fraction: Option<f64>,
    max_paths_per_round: u32,
    max_windows: u32,
    fixed_result_k: u32,
}

fn round_up(n: u64, to: u64) -> u64 {
    n.div_ceil(to) * to
}

impl PrivateParamsBuilder {
    pub fn new(capacity: u32, dimension: u32) -> Self {
        PrivateParamsBuilder {
            capacity,
            dimension,
            max_logical_id_bytes: 64,
            max_payload_bytes: 0,
            key_id_bytes: 64,
            bucket_size: 4,
            hnsw: None,
            budget: None,
            fetch_fraction: None,
            max_paths_per_round: hard_limits::MAX_PATHS_PER_ROUND,
            max_windows: hard_limits::MAX_ROUNDS,
            fixed_result_k: 10,
        }
    }

    /// Longest logical id stored in the result ORAM.
    pub fn max_logical_id_bytes(mut self, n: usize) -> Self {
        self.max_logical_id_bytes = n;
        self
    }

    /// Largest client payload plaintext (0 = no payloads).
    pub fn max_payload_bytes(mut self, n: usize) -> Self {
        self.max_payload_bytes = n;
        self
    }

    /// Length of the owner's data key id (part of the payload envelope header).
    pub fn key_id_bytes(mut self, n: usize) -> Self {
        self.key_id_bytes = n;
        self
    }

    /// Explicit HNSW parameters (default: the recommended graph with `ef_search` equal to the
    /// layer-0 fetch capacity; a smaller `ef_search` ends the beam before the budget is spent).
    pub fn hnsw(mut self, hnsw: HnswParams) -> Self {
        self.hnsw = Some(hnsw);
        self
    }

    /// Fixed search budget: rounds above layer 0, rounds on layer 0 and paths per round
    /// (default: the recommended budget, see the type documentation).
    pub fn budget(mut self, upper_rounds: u32, base_rounds: u32, paths_per_round: u32) -> Self {
        self.budget = Some((upper_rounds, base_rounds, paths_per_round));
        self
    }

    /// Size the default layer-0 budget to fetch `fraction` (0–1) of the capacity instead of
    /// the worst-case fraction (e.g. ≈ 0.2 for clustered data at N = 10k, PRIVATE_INDEX §13.2).
    pub fn fetch_fraction(mut self, fraction: f64) -> Self {
        self.fetch_fraction = Some(fraction);
        self
    }

    /// Plan the default budget within these manifest limits (paths per window, windows per
    /// search); default: the protocol's hard limits, which `ManifestBuilder::private_ann`
    /// then writes into the manifest limits.
    pub fn within_limits(mut self, limits: &Limits) -> Self {
        self.max_paths_per_round = limits.private_window_paths;
        self.max_windows = limits.private_rounds;
        self
    }

    /// Number of result records every search fetches (the largest usable `k`).
    pub fn fixed_result_k(mut self, k: u32) -> Self {
        self.fixed_result_k = k;
        self
    }

    /// Size of a client payload envelope as stored in the result ORAM.
    fn envelope_bytes(&self) -> Result<usize> {
        if self.max_payload_bytes == 0 {
            return Ok(0);
        }
        let id = "x".repeat(self.max_logical_id_bytes.max(1));
        let kid = "k".repeat(self.key_id_bytes.clamp(1, 128));
        let binding = EnvelopeBinding {
            profile: Profile::PrivateAnnIdsHidden,
            collection_id: CollectionId(uuid::Uuid::nil()),
            incarnation_id: IncarnationId(uuid::Uuid::nil()),
            object: ObjectRef::Logical {
                logical_id: LogicalId::new(id)
                    .map_err(|_| invalid("logical id bound too large"))?,
                field_path: None,
            },
            key_id: KeyId::new(kid).map_err(|_| invalid("invalid key id length"))?,
            key_epoch: KeyEpoch(u64::MAX),
            writer_epoch: 0,
            context_digest: Some(Digest32::ZERO),
        };
        let pt = vec![0u8; self.max_payload_bytes];
        let env = SealedEnvelope::seal(
            &AeadKey::from_bytes([0; 32]),
            binding,
            Nonce([0; 12]),
            &pt,
            u32::try_from(self.max_payload_bytes).map_err(|_| invalid("payload too large"))?,
        )?;
        Ok(env.to_bytes().len())
    }

    pub fn build(self) -> Result<PrivateIndexParams> {
        if self.capacity == 0 || self.dimension == 0 {
            return Err(invalid("capacity and dimension must be positive"));
        }
        let z = self.bucket_size;
        // 2^h * Z >= 2 * capacity, at least 8 leaves.
        let leaves_needed = (2 * u64::from(self.capacity)).div_ceil(u64::from(z)).max(8);
        let tree_height = 64 - (leaves_needed - 1).leading_zeros();
        let result_paths_per_round = 5;
        let result_rounds = self.fixed_result_k.div_ceil(result_paths_per_round).max(1);
        let rec = tuning::recommended(
            self.capacity,
            self.dimension,
            self.fetch_fraction,
            self.max_paths_per_round,
            self.max_windows.saturating_sub(result_rounds),
        );
        let (upper_rounds, base_rounds, paths_per_round) =
            self.budget
                .unwrap_or((rec.upper_rounds, rec.base_rounds, rec.paths_per_round));
        let hnsw = self.hnsw.clone().unwrap_or_else(|| HnswParams {
            ef_search: u32::try_from(u64::from(base_rounds) * u64::from(paths_per_round))
                .unwrap_or(u32::MAX)
                .max(self.fixed_result_k),
            ..rec.hnsw
        });
        let probe = OramParams {
            tree_height,
            bucket_size: z,
            block_size_bytes: 1 << 16,
        };
        let layout = NodeLayout::new(self.dimension, &hnsw, &probe)?;
        let hnsw_block = round_up(layout.min_block_size(), 16);
        // u32 node | u32 len | id | u32 len | envelope
        let result_block = round_up(
            (12 + self.max_logical_id_bytes + self.envelope_bytes()?) as u64,
            16,
        )
        .max(16);
        let to_u32 = |v: u64| u32::try_from(v).map_err(|_| invalid("block size too large"));
        Ok(PrivateIndexParams {
            hnsw,
            hnsw_oram: OramParams {
                tree_height,
                bucket_size: z,
                block_size_bytes: to_u32(hnsw_block)?,
            },
            result_oram: OramParams {
                tree_height,
                bucket_size: z,
                block_size_bytes: to_u32(result_block)?,
            },
            capacity: self.capacity,
            budget: SearchBudget {
                upper_rounds,
                base_rounds,
                paths_per_round,
                result_rounds,
                result_paths_per_round,
                fixed_result_k: self.fixed_result_k,
            },
        })
    }
}

/// Smallest `max_stash_blocks` [`private_index_advice`] accepts without a warning.
pub const RECOMMENDED_MIN_STASH_BLOCKS: u32 = 64;

/// Worst-case writeback bytes of one search: every bucket on every read path of both trees,
/// sealed (`min(2^(h+1)−1, R·P·(h+1)) · C` per tree, PRIVATE_INDEX §13.3).
pub fn private_writeback_worst_case(params: &PrivateIndexParams) -> Result<u64> {
    let tree = |o: &OramParams, rounds: u32, paths: u32| -> Result<u64> {
        let all = (1u64 << (o.tree_height + 1)) - 1;
        let read = u64::from(rounds) * u64::from(paths) * u64::from(o.tree_height + 1);
        let c = sec_crypto::envelope::bucket_ciphertext_len(o.bucket_size, o.block_size_bytes)
            .map_err(|_| invalid("invalid ORAM geometry"))? as u64;
        Ok(all.min(read) * c)
    };
    let b = &params.budget;
    Ok(tree(&params.hnsw_oram, b.hnsw_rounds(), b.paths_per_round)?
        + tree(
            &params.result_oram,
            b.result_rounds,
            b.result_paths_per_round,
        )?)
}

/// Worst-case JSON size of one read window (`max_response_bytes` bounds it): every bucket of
/// `min(2^(h+1)−1, P·(h+1))` base64-encoded with its id and revision, plus as many frontier
/// hashes, plus the envelope.
pub fn private_window_response_worst_case(params: &PrivateIndexParams) -> Result<u64> {
    let window = |o: &OramParams, paths: u32| -> Result<u64> {
        let all = (1u64 << (o.tree_height + 1)) - 1;
        let buckets = all.min(u64::from(paths) * u64::from(o.tree_height + 1));
        let c = sec_crypto::envelope::bucket_ciphertext_len(o.bucket_size, o.block_size_bytes)
            .map_err(|_| invalid("invalid ORAM geometry"))? as u64;
        Ok(buckets * (c.div_ceil(3) * 4 + 256) + 4096)
    };
    let b = &params.budget;
    Ok(window(&params.hnsw_oram, b.paths_per_round)?
        .max(window(&params.result_oram, b.result_paths_per_round)?))
}

/// `limits` widened (never narrowed) so that `params` validates and its searches fit: paths
/// per window, windows per search, worst-case writeback ([`private_writeback_worst_case`])
/// and worst-case read-window response ([`private_window_response_worst_case`]). Values that
/// do not fit a `u32` saturate.
pub fn fit_private_limits(mut limits: Limits, params: &PrivateIndexParams) -> Result<Limits> {
    let sat = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    let b = &params.budget;
    limits.private_window_paths = limits
        .private_window_paths
        .max(b.paths_per_round)
        .max(b.result_paths_per_round);
    limits.private_rounds = limits.private_rounds.max(b.total_windows());
    limits.private_writeback_bytes = limits
        .private_writeback_bytes
        .max(sat(private_writeback_worst_case(params)?));
    limits.max_response_bytes = limits
        .max_response_bytes
        .max(sat(private_window_response_worst_case(params)?));
    Ok(limits)
}

/// Parameter warnings for a private index (empty = nothing to report). Manifest validation
/// accepts all of these; they are operational risks, not protocol errors:
///
/// - bucket size below 4 or `max_stash_blocks` below [`RECOMMENDED_MIN_STASH_BLOCKS`]: the
///   stash outgrows its bound more often. That no longer blocks searches (the bound is soft
///   after reads), but the checkpoint then stores the stash unpadded, so its file length shows
///   the stash size (PRIVATE_INDEX §9, §13.4).
/// - `private_writeback_bytes` below [`private_writeback_worst_case`]: a search whose writeback
///   exceeds the limit fails with `LIMIT_EXCEEDED` after its reads, and the deterministic
///   recovery replay fails the same way, so the collection stays `recovery_required` until the
///   owner abandons the operation or rebuilds (PRIVATE_INDEX §13.3, RECOVERY §7.1).
/// - `ef_search` below the layer-0 fetch capacity (`base_rounds × paths_per_round`): the beam
///   can end while rounds remain, which then carry only dummies (same transcript, lower
///   recall than the budget allows).
/// - a layer-0 budget below [`tuning::worst_case_fetch_fraction`] of the capacity: recall on
///   unstructured data can miss spec §22 (structured data usually needs far less, measure).
pub fn private_index_advice(limits: &Limits, params: &PrivateIndexParams) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for (name, o) in [("hnsw", &params.hnsw_oram), ("result", &params.result_oram)] {
        if o.bucket_size < 4 {
            out.push(format!(
                "{name} ORAM bucket size {} is below 4: expect more stash overflows",
                o.bucket_size
            ));
        }
    }
    if limits.max_stash_blocks < RECOMMENDED_MIN_STASH_BLOCKS {
        out.push(format!(
            "max_stash_blocks {} is below {RECOMMENDED_MIN_STASH_BLOCKS}: an overflowed stash \
             is stored unpadded in the checkpoint",
            limits.max_stash_blocks
        ));
    }
    let b = &params.budget;
    let fetches = u64::from(b.base_rounds) * u64::from(b.paths_per_round);
    if u64::from(params.hnsw.ef_search) < fetches {
        out.push(format!(
            "ef_search {} is below the layer-0 fetch capacity {fetches}: the search can stop \
             early and pad the remaining rounds with dummies",
            params.hnsw.ef_search
        ));
    }
    // The parameters do not name the dimension; the node block bounds it (padding adds < 4).
    let h = &params.hnsw;
    let links = 4
        * (u64::from(h.fixed_neighbor_slots)
            + u64::from(h.max_layers.saturating_sub(1)) * u64::from(h.m));
    let dim = (u64::from(params.hnsw_oram.block_size_bytes).saturating_sub(5 + links) / 4)
        .clamp(1, u64::from(u32::MAX)) as u32;
    let fraction = tuning::worst_case_fetch_fraction(params.capacity, dim);
    let needed = (f64::from(params.capacity) * fraction).ceil() as u64;
    if fetches < needed {
        out.push(format!(
            "layer-0 budget {fetches} is below {needed} ({:.0} % of the capacity): recall on \
             unstructured data can miss the spec §22 target; measure on your data",
            fraction * 100.0
        ));
    }
    let worst = private_writeback_worst_case(params)?;
    if u64::from(limits.private_writeback_bytes) < worst {
        out.push(format!(
            "private_writeback_bytes {} is below the worst-case writeback {worst}: a search can \
             fail after its reads and leave the collection recovery_required",
            limits.private_writeback_bytes
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_index_advice_flags_risky_parameters() {
        let p = PrivateParamsBuilder::new(1000, 32).build().unwrap();
        let worst = private_writeback_worst_case(&p).unwrap();
        let good = Limits {
            max_stash_blocks: 96,
            private_writeback_bytes: u32::try_from(worst).unwrap(),
            ..Limits::default()
        };
        assert!(private_index_advice(&good, &p).unwrap().is_empty());
        let mut small_z = p.clone();
        small_z.hnsw_oram.bucket_size = 2;
        let bad = Limits {
            max_stash_blocks: 16,
            private_writeback_bytes: u32::try_from(private_writeback_worst_case(&small_z).unwrap())
                .unwrap()
                - 1,
            ..Limits::default()
        };
        let advice = private_index_advice(&bad, &small_z).unwrap();
        assert_eq!(advice.len(), 3, "{advice:?}");
        assert!(advice[0].contains("hnsw ORAM bucket size 2"));
        assert!(advice[1].contains("max_stash_blocks 16"));
        assert!(advice[2].contains("worst-case writeback"));
        // The worst case is every bucket of a tree once the read paths cover it.
        let h = p.hnsw_oram.tree_height;
        let c = sec_crypto::envelope::bucket_ciphertext_len(
            p.hnsw_oram.bucket_size,
            p.hnsw_oram.block_size_bytes,
        )
        .unwrap() as u64;
        let mut huge = p.clone();
        huge.budget.base_rounds = 10_000;
        let w = private_writeback_worst_case(&huge).unwrap();
        assert!(w >= ((1u64 << (h + 1)) - 1) * c);
    }

    #[test]
    fn default_private_params_carry_the_recommended_budget() {
        for (n, d) in [(1000, 128), (1000, 768), (10_000, 128), (10_000, 768)] {
            let p = PrivateParamsBuilder::new(n, d).build().unwrap();
            let b = &p.budget;
            let fetches = u64::from(b.base_rounds) * u64::from(b.paths_per_round);
            let needed = (f64::from(n) * tuning::worst_case_fetch_fraction(n, d)).ceil() as u64;
            assert!(fetches >= needed, "n={n} d={d}: {fetches} < {needed}");
            assert_eq!(u64::from(p.hnsw.ef_search), fetches);
            assert_eq!(b.paths_per_round, 64);
            // The default limits are too small; the fitted ones validate and raise no advice.
            let fitted = fit_private_limits(Limits::default(), &p).unwrap();
            p.validate(&fitted).unwrap();
            assert!(private_index_advice(&fitted, &p).unwrap().is_empty());
            assert!(fitted.private_window_paths >= 64);
            // A lower budget on request is flagged; planning within the default limits fits them.
            let low = PrivateParamsBuilder::new(n, d)
                .fetch_fraction(0.1)
                .build()
                .unwrap();
            let advice =
                private_index_advice(&fit_private_limits(Limits::default(), &low).unwrap(), &low)
                    .unwrap();
            assert!(
                advice.iter().any(|a| a.contains("layer-0 budget")),
                "{advice:?}"
            );
            let small = PrivateParamsBuilder::new(n, d)
                .within_limits(&Limits::default())
                .build()
                .unwrap();
            small.validate(&Limits::default()).unwrap();
        }
        // An explicit ef_search below the budget is flagged.
        let mut p = PrivateParamsBuilder::new(1000, 32).build().unwrap();
        p.hnsw.ef_search = 16;
        let l = fit_private_limits(Limits::default(), &p).unwrap();
        let advice = private_index_advice(&l, &p).unwrap();
        assert!(
            advice.iter().any(|a| a.contains("ef_search 16")),
            "{advice:?}"
        );
    }

    #[test]
    fn private_params_validate_in_a_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let mut owner = OwnerKeys::generate(
            KeyId::new("owner-1").unwrap(),
            KeyId::new("data-1").unwrap(),
            KeyEpoch(1),
        )
        .unwrap();
        owner.save(dir.path().join("k")).unwrap();
        for (n, d, payload) in [(64, 8, 0), (300, 16, 64), (1000, 32, 200)] {
            let p = PrivateParamsBuilder::new(n, d)
                .max_payload_bytes(payload)
                .build()
                .unwrap();
            let signed = ManifestBuilder::new(
                TenantId::new("tenant-a").unwrap(),
                DisplayName::new("p").unwrap(),
                d,
                Distance::Cosine,
            )
            .private_ann(&owner, true, p.clone(), payload > 0)
            .unwrap();
            signed.manifest.validate().unwrap();
            assert_eq!(
                signed.manifest.limits,
                fit_private_limits(Limits::default(), &p).unwrap()
            );
            // Explicit limits are kept as given, so a budget that needs more fails.
            let explicit = ManifestBuilder::new(
                TenantId::new("tenant-a").unwrap(),
                DisplayName::new("p").unwrap(),
                d,
                Distance::Cosine,
            )
            .limits(Limits::default())
            .private_ann(&owner, true, p, payload > 0);
            assert!(explicit.is_err());
        }
    }
}
