//! Encrypted per-operation journal (design doc §12.4; spec §13.3, §15).
//!
//! One operation at a time. The journal is rewritten atomically (temp + fsync + rename +
//! fsync dir) at every step:
//!
//! 1. intent `{request_id, op (query, k), op_seed, baseline revision/roots}` before the first
//!    session request,
//! 2. the signed session grant,
//! 3. each window `{seq, index, leaves}` **before** it is sent,
//! 4. `prepared`: the exact commit request and the new checkpoint (and the results), before
//!    the commit is sent,
//! 5. the verified receipt, then `promoted` once the checkpoint was atomically promoted.
//!
//! The journal is deleted after the ACK. File format:
//!
//! ```text
//! header = canonical(CHECKPOINT_AAD; u8 2, u32 version, uuid collection_id, uuid incarnation_id,
//!                    digest32 manifest_digest, str request_id)
//! key    = HKDF-SHA256(ikm = HKDF(master, purpose = Journal), info = header)   (per operation)
//! file   = u32be(len(header)) || header || nonce(12) || AES-256-GCM(JSON) || tag
//! ```
//!
//! A journal whose JSON exceeds one AEAD message (`aead::MAX_PLAINTEXT_LEN`, 64 MiB; genesis
//! journals of large indexes and searches with a large write-back) is sealed in chunks instead,
//! with `version = 2` in the header (so a different per-operation key):
//!
//! ```text
//! file   = u32be(len(header)) || header || chunk_0 || ... || chunk_{n-1}
//! chunk  = nonce(12) || AES-256-GCM(plaintext[i * C .. (i + 1) * C]) || tag,  C = 32 MiB
//! aad_i  = header || u32be(i) || u8(i == n - 1)
//! ```
//!
//! The index and the last-chunk flag in the AAD reject reordered, dropped, duplicated or
//! truncated chunks. Journals up to 64 MiB keep the single-message format byte for byte.
//!
//! The per-operation key is used for a handful of random-nonce encryptions only, so the
//! journal needs no long-lived usage counter.

use std::fmt;

use sec_crypto::SecretKey32;
use sec_crypto::aead::{self, AeadKey, NONCE_LEN, Nonce, TAG_LEN};
use sec_crypto::kdf::hkdf_sha256;
use sec_protocol::canonical::{CanonicalReader, CanonicalWriter};
use sec_protocol::head::RootEntry;
use sec_protocol::ids::{IndexName, RequestId};
use sec_protocol::manifest::SecurityManifest;
use sec_protocol::request::SignedReceipt;
use sec_protocol::wire::{PrivateCommitRequest, SignedSessionGrant};
use sec_protocol::{Digest32, domains};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, integrity, internal};

const VERSION: u32 = 1;
/// Header version of the chunked format (the journal JSON itself stays `VERSION`).
const VERSION_CHUNKED: u32 = 2;
/// Plaintext bytes per chunk of the chunked format.
const CHUNK_PLAINTEXT: usize = 32 << 20;
const KIND_JOURNAL: u8 = 2;
/// Hard bound on a journal file (genesis journals carry every bucket).
pub const MAX_JOURNAL_BYTES: usize = 1 << 30;

/// The operation being journaled.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum JournalOp {
    Genesis,
    Search {
        /// Query as little-endian `f32` bytes (exact round trip).
        #[serde(with = "sec_protocol::b64::serde_bytes")]
        query: Vec<u8>,
        k: u32,
    },
    /// Re-randomize the positions an abandoned operation revealed (RECOVERY §7.2): read
    /// exactly the `revealed` leaves (plus uniform dummies to the fixed shape) and give every
    /// block whose position is one of them a fresh, never revealed leaf. Runs as a search
    /// session with no results.
    Refresh {
        /// Windows the abandoned operation(s) showed the server, from the local journal and
        /// the service's abandon response.
        revealed: Vec<JournalWindow>,
    },
}

/// An owner-signed abandon that has to reach the service before the refresh may start
/// (journaled first, so a resend after a crash is byte-identical).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAbandon {
    pub request_id: RequestId,
    pub expires_at_unix_ms: u64,
}

/// One window, journaled before it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalWindow {
    pub seq: u32,
    pub index: IndexName,
    pub leaves: Vec<u64>,
}

/// One search result kept until the operation is acknowledged.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalHit {
    pub logical_id: String,
    pub score_bits: u32,
    #[serde(with = "sec_protocol::b64::serde_opt_bytes", default)]
    pub payload: Option<Vec<u8>>,
}

/// Prepared commit: exact request and new checkpoint, durable before sending.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    pub commit: PrivateCommitRequest,
    pub binding_digest: Digest32,
    #[serde(with = "sec_protocol::b64::serde_bytes")]
    pub checkpoint: Vec<u8>,
    pub checkpoint_commitment: Digest32,
    pub hits: Vec<JournalHit>,
}

/// Journal content.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub version: u32,
    pub request_id: RequestId,
    pub op: JournalOp,
    #[serde(with = "sec_protocol::b64::serde_bytes")]
    pub op_seed: Vec<u8>,
    pub baseline_revision: u64,
    pub baseline_roots: Vec<RootEntry>,
    /// Commitment of the checkpoint the operation started from (`None` for genesis).
    pub baseline_commitment: Option<Digest32>,
    /// Grant of the session that started the operation.
    pub session: Option<SignedSessionGrant>,
    /// Grant of the latest recovery session, if any.
    pub recovery: Option<SignedSessionGrant>,
    pub windows: Vec<JournalWindow>,
    pub prepared: Option<Prepared>,
    /// Binding digests of every commit ever prepared for this operation (a recovery rebind
    /// replaces `prepared`; the server may still name the original one).
    #[serde(default)]
    pub prepared_history: Vec<Digest32>,
    pub receipt: Option<SignedReceipt>,
    pub promoted: bool,
    /// Expiry signed into the operation's latest owner open authorization: fixed when the
    /// operation is journaled (so a resent first open is byte-identical) and raised before
    /// every open that starts a new session, since the service accepts a signed open only
    /// once (absent in older journals).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_expires_at_unix_ms: Option<u64>,
    /// `Refresh` only: the abandon that precedes it, until the service answered it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abandon: Option<PendingAbandon>,
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Journal")
            .field("request_id", &self.request_id)
            .field("windows", &self.windows.len())
            .field("prepared", &self.prepared.is_some())
            .field("receipt", &self.receipt.is_some())
            .field("promoted", &self.promoted)
            .finish_non_exhaustive()
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.op_seed.zeroize();
        if let JournalOp::Search { query, .. } = &mut self.op {
            query.zeroize();
        }
    }
}

impl Journal {
    pub fn new(
        request_id: RequestId,
        op: JournalOp,
        op_seed: [u8; 32],
        baseline_revision: u64,
        baseline_roots: Vec<RootEntry>,
        baseline_commitment: Option<Digest32>,
    ) -> Self {
        Journal {
            version: VERSION,
            request_id,
            op,
            op_seed: op_seed.to_vec(),
            baseline_revision,
            baseline_roots,
            baseline_commitment,
            session: None,
            recovery: None,
            windows: Vec::new(),
            prepared: None,
            prepared_history: Vec::new(),
            receipt: None,
            promoted: false,
            open_expires_at_unix_ms: None,
            abandon: None,
        }
    }

    /// Record a prepared commit (call before persisting the journal).
    pub fn set_prepared(&mut self, p: Prepared) {
        self.prepared_history.push(p.binding_digest);
        self.prepared = Some(p);
    }

    pub fn op_seed(&self) -> Result<[u8; 32]> {
        self.op_seed
            .as_slice()
            .try_into()
            .map_err(|_| integrity("malformed journal"))
    }

    /// Whether any read may have reached the server.
    pub fn has_reads(&self) -> bool {
        !self.windows.is_empty()
    }
}

fn chunk_aad(header: &[u8], index: usize, last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 5);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&(index as u32).to_be_bytes());
    aad.push(u8::from(last));
    aad
}

/// Encodes a query vector for the journal.
pub fn encode_query(q: &[f32]) -> Vec<u8> {
    q.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// Decodes a journaled query vector.
pub fn decode_query(b: &[u8]) -> Result<Vec<f32>> {
    if !b.len().is_multiple_of(4) {
        return Err(integrity("malformed journal"));
    }
    Ok(b.chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect())
}

/// Seals and opens journals of one collection.
pub struct JournalCodec {
    manifest: SecurityManifest,
    manifest_digest: Digest32,
    master: SecretKey32,
}

impl fmt::Debug for JournalCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalCodec").finish_non_exhaustive()
    }
}

impl JournalCodec {
    pub fn new(manifest: &SecurityManifest, master: SecretKey32) -> Self {
        JournalCodec {
            manifest_digest: manifest.manifest_digest(),
            manifest: manifest.clone(),
            master,
        }
    }

    fn header(&self, request_id: &RequestId, version: u32) -> Vec<u8> {
        let m = &self.manifest;
        let mut w = CanonicalWriter::new(domains::CHECKPOINT_AAD);
        w.u8(KIND_JOURNAL)
            .u32(version)
            .uuid(m.collection_id.as_uuid())
            .uuid(m.incarnation_id.as_uuid())
            .digest(&self.manifest_digest)
            .str(request_id.as_str());
        w.finish()
    }

    fn key(&self, header: &[u8]) -> Result<AeadKey> {
        let mut k = Zeroizing::new([0u8; 32]);
        hkdf_sha256(self.master.expose(), header, &mut k[..])?;
        Ok(AeadKey::from_bytes(*k))
    }

    pub fn seal(&self, journal: &Journal) -> Result<Vec<u8>> {
        let pt = Zeroizing::new(
            serde_json::to_vec(journal).map_err(|_| internal("journal encoding failed"))?,
        );
        self.seal_bytes(
            &journal.request_id,
            &pt,
            CHUNK_PLAINTEXT,
            aead::MAX_PLAINTEXT_LEN,
        )
    }

    /// `single` is the largest plaintext sealed as one message; larger ones are split into
    /// `chunk`-byte chunks (`chunk <= single <= aead::MAX_PLAINTEXT_LEN`).
    fn seal_bytes(
        &self,
        request_id: &RequestId,
        pt: &[u8],
        chunk: usize,
        single: usize,
    ) -> Result<Vec<u8>> {
        debug_assert!(chunk <= single && single <= aead::MAX_PLAINTEXT_LEN);
        let n = pt.len().div_ceil(chunk).max(1);
        if 4 + 1024 + n * (NONCE_LEN + TAG_LEN) + pt.len() > MAX_JOURNAL_BYTES {
            // `open` refuses files above the bound (the header is at most 1024 bytes).
            return Err(internal("journal too large"));
        }
        let chunked = pt.len() > single;
        let header = self.header(request_id, if chunked { VERSION_CHUNKED } else { VERSION });
        let key = self.key(&header)?;
        let mut out = Vec::with_capacity(4 + header.len() + n * (NONCE_LEN + TAG_LEN) + pt.len());
        out.extend_from_slice(&(header.len() as u32).to_be_bytes());
        out.extend_from_slice(&header);
        if !chunked {
            let (nonce, ct) = aead::seal_random(&key, &header, pt)?;
            out.extend_from_slice(&nonce.0);
            out.extend_from_slice(&ct);
            return Ok(out);
        }
        for (i, part) in pt.chunks(chunk).enumerate() {
            let (nonce, ct) = aead::seal_random(&key, &chunk_aad(&header, i, i + 1 == n), part)?;
            out.extend_from_slice(&nonce.0);
            out.extend_from_slice(&ct);
        }
        Ok(out)
    }

    pub fn open(&self, bytes: &[u8]) -> Result<Journal> {
        let (request_id, pt) = self.open_bytes(bytes, CHUNK_PLAINTEXT)?;
        let bad = || integrity("malformed journal");
        let j: Journal = serde_json::from_slice(&pt).map_err(|_| bad())?;
        if j.request_id != request_id || j.version != VERSION || j.op_seed.len() != 32 {
            return Err(bad());
        }
        Ok(j)
    }

    fn open_bytes(&self, bytes: &[u8], chunk: usize) -> Result<(RequestId, Zeroizing<Vec<u8>>)> {
        let bad = || integrity("malformed journal");
        if bytes.len() < 4 || bytes.len() > MAX_JOURNAL_BYTES {
            return Err(bad());
        }
        let hlen = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if hlen > 1024 || bytes.len() < 4 + hlen + NONCE_LEN + TAG_LEN {
            return Err(bad());
        }
        let header = &bytes[4..4 + hlen];
        let mut r = CanonicalReader::new(header, domains::CHECKPOINT_AAD).map_err(|_| bad())?;
        let m = &self.manifest;
        if r.u8()? != KIND_JOURNAL {
            return Err(bad());
        }
        let version = r.u32()?;
        let ok = (version == VERSION || version == VERSION_CHUNKED)
            && r.uuid()? == *m.collection_id.as_uuid()
            && r.uuid()? == *m.incarnation_id.as_uuid()
            && r.digest()? == self.manifest_digest;
        if !ok {
            return Err(bad());
        }
        let request_id = RequestId::new(r.str(128)?).map_err(|_| bad())?;
        r.finish()?;
        let key = self.key(header)?;
        let body = &bytes[4 + hlen..];
        if version == VERSION {
            let nonce = Nonce::from_slice(&body[..NONCE_LEN])?;
            let pt = aead::open(&key, &nonce, header, &body[NONCE_LEN..])?;
            return Ok((request_id, Zeroizing::new(pt.expose().to_vec())));
        }
        // Chunked: every chunk but the last is full, so the chunk count follows from the size.
        let full = NONCE_LEN + chunk + TAG_LEN;
        let n = body.len().div_ceil(full);
        let last = body.len() - (n - 1) * full;
        if n < 2 || last < NONCE_LEN + TAG_LEN {
            return Err(bad());
        }
        let mut pt = Zeroizing::new(Vec::with_capacity(body.len()));
        for (i, c) in body.chunks(full).enumerate() {
            let nonce = Nonce::from_slice(&c[..NONCE_LEN])?;
            let part = aead::open(
                &key,
                &nonce,
                &chunk_aad(header, i, i + 1 == n),
                &c[NONCE_LEN..],
            )?;
            pt.extend_from_slice(part.expose());
        }
        Ok((request_id, pt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_protocol::ids::{CollectionId, DisplayName, IncarnationId, KeyEpoch, KeyId, TenantId};
    use sec_protocol::manifest::{AuthorityRef, Limits};
    use sec_protocol::profile::{Distance, PayloadProtection, Profile, ResultPrivacy};

    /// The codec reads only the collection, incarnation and manifest digest.
    fn codec() -> JournalCodec {
        let manifest = SecurityManifest {
            schema_version: 2,
            tenant_id: TenantId::new("tenant-a").unwrap(),
            collection_id: CollectionId(uuid::Uuid::from_u128(0xC0)),
            incarnation_id: IncarnationId(uuid::Uuid::from_u128(0x1C)),
            display_name: DisplayName::new("journal").unwrap(),
            profile: Profile::PrivateAnnIdsHidden,
            dimension: 4,
            distance: Distance::Cosine,
            context_digest: None,
            key_id: KeyId::new("owner/private-index").unwrap(),
            key_epoch: KeyEpoch(1),
            owner_signing_keys: vec![],
            authority: AuthorityRef::Owner,
            limits: Limits::default(),
            result_privacy: ResultPrivacy::IdsHidden,
            payload_protection: PayloadProtection::ClientAead,
            public_fields: vec![],
            ckks: None,
            private_index: None,
        };
        JournalCodec::new(&manifest, SecretKey32::from_bytes([7u8; 32]))
    }

    fn rid() -> RequestId {
        RequestId::new("journal-test").unwrap()
    }

    #[test]
    fn small_journals_keep_the_single_message_format() {
        let c = codec();
        let pt: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let sealed = c.seal_bytes(&rid(), &pt, 1000, 4000).unwrap();
        let hlen = u32::from_be_bytes(sealed[..4].try_into().unwrap()) as usize;
        assert_eq!(sealed.len(), 4 + hlen + NONCE_LEN + pt.len() + TAG_LEN);
        assert_eq!(&c.open_bytes(&sealed, 1000).unwrap().1[..], &pt[..]);
    }

    #[test]
    fn large_journals_are_chunked_and_chunk_tampering_is_rejected() {
        let c = codec();
        for len in [1001usize, 2000, 2500, 5000] {
            let pt: Vec<u8> = (0..len as u32).map(|i| (i * 31) as u8).collect();
            let sealed = c.seal_bytes(&rid(), &pt, 1000, 1000).unwrap();
            let (id, opened) = c.open_bytes(&sealed, 1000).unwrap();
            assert_eq!((id, &opened[..]), (rid(), &pt[..]), "len {len}");
        }
        let pt = vec![5u8; 3500];
        let sealed = c.seal_bytes(&rid(), &pt, 1000, 1000).unwrap();
        let hlen = u32::from_be_bytes(sealed[..4].try_into().unwrap()) as usize;
        let (head, body) = sealed.split_at(4 + hlen);
        let full = NONCE_LEN + 1000 + TAG_LEN;
        let chunks: Vec<&[u8]> = body.chunks(full).collect();
        assert_eq!(chunks.len(), 4);
        let build = |parts: &[&[u8]]| -> Vec<u8> {
            let mut v = head.to_vec();
            for p in parts {
                v.extend_from_slice(p);
            }
            v
        };
        let cases: [(&str, Vec<u8>); 5] = [
            (
                "swapped",
                build(&[chunks[1], chunks[0], chunks[2], chunks[3]]),
            ),
            ("last dropped", build(&chunks[..3])),
            ("truncated at a full chunk", build(&chunks[..2])),
            (
                "duplicated",
                build(&[chunks[0], chunks[0], chunks[1], chunks[2], chunks[3]]),
            ),
            (
                "cut inside the last chunk",
                sealed[..sealed.len() - 1].to_vec(),
            ),
        ];
        for (what, bytes) in cases {
            assert!(
                c.open_bytes(&bytes, 1000).is_err(),
                "{what} must be rejected"
            );
        }
        let mut flipped = sealed.clone();
        let at = 4 + hlen + full + NONCE_LEN + 3;
        flipped[at] ^= 1;
        assert!(c.open_bytes(&flipped, 1000).is_err(), "flipped byte");
    }

    #[test]
    fn a_journal_larger_than_one_aead_message_round_trips() {
        let c = codec();
        let mut j = Journal::new(rid(), JournalOp::Genesis, [9u8; 32], 0, Vec::new(), None);
        // ~72 MiB of JSON: more than `aead::MAX_PLAINTEXT_LEN`.
        j.windows = vec![
            JournalWindow {
                seq: 0,
                index: crate::hnsw_index(),
                leaves: vec![u64::MAX; 3_800_000],
            };
            1
        ];
        let sealed = c.seal(&j).unwrap();
        assert!(sealed.len() > aead::MAX_PLAINTEXT_LEN);
        let back = c.open(&sealed).unwrap();
        assert_eq!(back.windows, j.windows);
        assert_eq!(back.request_id, j.request_id);
    }
}
