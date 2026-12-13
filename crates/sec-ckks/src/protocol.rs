//! CKKS worker protocol v1 (design doc §6, §13): framed canonical messages between the
//! service and `workers/openfhe-ckks`.
//!
//! ```text
//! frame    := u32be(len) || payload                      (len <= max_frame_bytes)
//! request  := canonical(CKKS_WORKER_FRAME; u8 msg_type, fields...)
//! response := canonical(CKKS_WORKER_FRAME; u8 msg_type (echo), u8 status,
//!                       status 0: fields... | status 1: u16be error_code)
//! ```
//!
//! Messages: `Hello{u32}`, `ContextInfo{}`, `ExportPublic{}`, `Encrypt{list<list<f64>>}`,
//! `ScoreBatch{plan, bytes query_ct, list<bytes> record_cts}`, `Shutdown{}`. There is no
//! message that decrypts an arbitrary ciphertext (spec §12.3).
//!
//! Both directions are implemented here (the worker side is used by the scripted test worker
//! and by the shared fixture tests in `workers/openfhe-ckks/testdata/frame-fixtures.txt`).

use std::fmt;

use sec_protocol::canonical::{CanonicalReader, CanonicalWriter};
use sec_protocol::profile::Distance;
use sec_protocol::{Digest32, ErrorCode, ProtocolError, SecError, domains};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u32 = 1;
/// Default `--max-frame-bytes` (also the pool default). A 64-record ScoreBatch at N=16384 is
/// about 51 MB.
pub const DEFAULT_MAX_FRAME_BYTES: u32 = 64 * 1024 * 1024;
/// Upper bound accepted for `--max-frame-bytes` by the worker.
pub const MAX_FRAME_BYTES_LIMIT: u32 = 1 << 30;
/// Maximum vectors per Encrypt and records per ScoreBatch.
pub const MAX_BATCH: u32 = 4096;
pub const MAX_OPERATION_ID_BYTES: usize = 256;
const MAX_TEXT_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MsgType {
    Hello = 1,
    ContextInfo = 2,
    ExportPublic = 3,
    Encrypt = 4,
    ScoreBatch = 5,
    Shutdown = 6,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<MsgType> {
        Some(match v {
            1 => MsgType::Hello,
            2 => MsgType::ContextInfo,
            3 => MsgType::ExportPublic,
            4 => MsgType::Encrypt,
            5 => MsgType::ScoreBatch,
            6 => MsgType::Shutdown,
            _ => return None,
        })
    }
}

/// Stable worker error codes (`u16` on the wire). Mirrors `ErrCode` in `protocol.hpp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkerErrorCode {
    MalformedFrame,
    UnsupportedMessage,
    ProtocolVersion,
    FrameTooLarge,
    ContextMismatch,
    QueryDigestMismatch,
    CountMismatch,
    InvalidVector,
    InvalidCiphertext,
    NotPermitted,
    EvalFailed,
    NonFiniteResult,
    LimitExceeded,
    Internal,
    UnsupportedMetric,
    /// A code this version does not know.
    Unknown(u16),
}

impl WorkerErrorCode {
    pub fn to_u16(self) -> u16 {
        match self {
            WorkerErrorCode::MalformedFrame => 1,
            WorkerErrorCode::UnsupportedMessage => 2,
            WorkerErrorCode::ProtocolVersion => 3,
            WorkerErrorCode::FrameTooLarge => 4,
            WorkerErrorCode::ContextMismatch => 5,
            WorkerErrorCode::QueryDigestMismatch => 6,
            WorkerErrorCode::CountMismatch => 7,
            WorkerErrorCode::InvalidVector => 8,
            WorkerErrorCode::InvalidCiphertext => 9,
            WorkerErrorCode::NotPermitted => 10,
            WorkerErrorCode::EvalFailed => 11,
            WorkerErrorCode::NonFiniteResult => 12,
            WorkerErrorCode::LimitExceeded => 13,
            WorkerErrorCode::Internal => 14,
            WorkerErrorCode::UnsupportedMetric => 15,
            WorkerErrorCode::Unknown(c) => c,
        }
    }

    pub fn from_u16(v: u16) -> WorkerErrorCode {
        match v {
            1 => WorkerErrorCode::MalformedFrame,
            2 => WorkerErrorCode::UnsupportedMessage,
            3 => WorkerErrorCode::ProtocolVersion,
            4 => WorkerErrorCode::FrameTooLarge,
            5 => WorkerErrorCode::ContextMismatch,
            6 => WorkerErrorCode::QueryDigestMismatch,
            7 => WorkerErrorCode::CountMismatch,
            8 => WorkerErrorCode::InvalidVector,
            9 => WorkerErrorCode::InvalidCiphertext,
            10 => WorkerErrorCode::NotPermitted,
            11 => WorkerErrorCode::EvalFailed,
            12 => WorkerErrorCode::NonFiniteResult,
            13 => WorkerErrorCode::LimitExceeded,
            14 => WorkerErrorCode::Internal,
            15 => WorkerErrorCode::UnsupportedMetric,
            c => WorkerErrorCode::Unknown(c),
        }
    }

    /// Whether the worker's stream state is suspect after this error, so the pool replaces the
    /// process instead of reusing it.
    pub fn poisons_worker(self) -> bool {
        matches!(
            self,
            WorkerErrorCode::MalformedFrame
                | WorkerErrorCode::UnsupportedMessage
                | WorkerErrorCode::ProtocolVersion
                | WorkerErrorCode::FrameTooLarge
                | WorkerErrorCode::Internal
                | WorkerErrorCode::Unknown(_)
        )
    }

    /// Public error. Messages are static: the worker never forwards library text.
    pub fn to_sec_error(self) -> SecError {
        let (code, msg) = match self {
            WorkerErrorCode::MalformedFrame => (
                ErrorCode::Internal,
                "ckks worker rejected a malformed frame",
            ),
            WorkerErrorCode::UnsupportedMessage => (
                ErrorCode::Internal,
                "ckks worker does not support the message",
            ),
            WorkerErrorCode::ProtocolVersion => (
                ErrorCode::Unavailable,
                "ckks worker protocol version mismatch",
            ),
            WorkerErrorCode::FrameTooLarge => (
                ErrorCode::LimitExceeded,
                "ckks request exceeds the frame limit",
            ),
            WorkerErrorCode::ContextMismatch => (
                ErrorCode::ContextMismatch,
                "evaluation plan is bound to another CKKS context",
            ),
            WorkerErrorCode::QueryDigestMismatch => (
                ErrorCode::IntegrityViolation,
                "query ciphertext does not match the evaluation plan",
            ),
            WorkerErrorCode::CountMismatch => (
                ErrorCode::InvalidArgument,
                "record count does not match the evaluation plan",
            ),
            WorkerErrorCode::InvalidVector => (
                ErrorCode::InvalidArgument,
                "invalid vector for CKKS encryption",
            ),
            WorkerErrorCode::InvalidCiphertext => {
                (ErrorCode::InvalidArgument, "invalid CKKS ciphertext")
            }
            WorkerErrorCode::NotPermitted => (
                ErrorCode::PermissionDenied,
                "ckks worker has no decryption authority",
            ),
            WorkerErrorCode::EvalFailed => (ErrorCode::Internal, "ckks evaluation failed"),
            WorkerErrorCode::NonFiniteResult => (
                ErrorCode::Internal,
                "ckks evaluation produced a non-finite score",
            ),
            WorkerErrorCode::LimitExceeded => (
                ErrorCode::LimitExceeded,
                "ckks request exceeds a worker limit",
            ),
            WorkerErrorCode::Internal | WorkerErrorCode::Unknown(_) => {
                (ErrorCode::Internal, "ckks worker internal error")
            }
            WorkerErrorCode::UnsupportedMetric => {
                (ErrorCode::UnsupportedCapability, "unsupported CKKS metric")
            }
        };
        SecError::new(code, msg)
    }
}

/// Evaluation plan bound into every ScoreBatch (spec §12.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalPlan {
    pub operation_id: String,
    /// SHA-256 of the exact query ciphertext bytes.
    pub query_digest: Digest32,
    pub context_digest: Digest32,
    pub revision: u64,
    pub metric: Distance,
    /// Number of record ciphertexts in this batch.
    pub expected_count: u32,
    pub result_mask: bool,
}

#[derive(Clone, PartialEq)]
pub enum Request<'a> {
    Hello {
        protocol_version: u32,
    },
    ContextInfo,
    ExportPublic,
    Encrypt {
        vectors: Vec<Vec<f64>>,
    },
    ScoreBatch {
        plan: EvalPlan,
        query_ct: &'a [u8],
        record_cts: Vec<&'a [u8]>,
    },
    Shutdown,
}

impl fmt::Debug for Request<'_> {
    // Never prints vector values or ciphertext bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Request::Hello { protocol_version } => {
                write!(f, "Hello {{ protocol_version: {protocol_version} }}")
            }
            Request::ContextInfo => f.write_str("ContextInfo"),
            Request::ExportPublic => f.write_str("ExportPublic"),
            Request::Encrypt { vectors } => {
                write!(f, "Encrypt {{ vectors: <{} redacted> }}", vectors.len())
            }
            Request::ScoreBatch {
                plan, record_cts, ..
            } => {
                write!(
                    f,
                    "ScoreBatch {{ plan: {plan:?}, records: {} }}",
                    record_cts.len()
                )
            }
            Request::Shutdown => f.write_str("Shutdown"),
        }
    }
}

impl Request<'_> {
    pub fn msg_type(&self) -> MsgType {
        match self {
            Request::Hello { .. } => MsgType::Hello,
            Request::ContextInfo => MsgType::ContextInfo,
            Request::ExportPublic => MsgType::ExportPublic,
            Request::Encrypt { .. } => MsgType::Encrypt,
            Request::ScoreBatch { .. } => MsgType::ScoreBatch,
            Request::Shutdown => MsgType::Shutdown,
        }
    }

    /// Canonical payload (without the frame length prefix).
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut w = CanonicalWriter::new(domains::CKKS_WORKER_FRAME);
        w.u8(self.msg_type() as u8);
        match self {
            Request::Hello { protocol_version } => {
                w.u32(*protocol_version);
            }
            Request::ContextInfo | Request::ExportPublic | Request::Shutdown => {}
            Request::Encrypt { vectors } => {
                list_len(vectors.len())?;
                w.u32(vectors.len() as u32);
                for v in vectors {
                    list_len(v.len())?;
                    w.u32(v.len() as u32);
                    for x in v {
                        w.f64(*x)?;
                    }
                }
            }
            Request::ScoreBatch {
                plan,
                query_ct,
                record_cts,
            } => {
                if plan.operation_id.len() > MAX_OPERATION_ID_BYTES {
                    return Err(ProtocolError::InvalidValue("operation_id too long"));
                }
                list_len(record_cts.len())?;
                w.str(&plan.operation_id)
                    .digest(&plan.query_digest)
                    .digest(&plan.context_digest)
                    .u64(plan.revision)
                    .u8(plan.metric.tag())
                    .u32(plan.expected_count)
                    .bool(plan.result_mask)
                    .bytes(query_ct)
                    .u32(record_cts.len() as u32);
                for ct in record_cts {
                    w.bytes(ct);
                }
            }
        }
        Ok(w.finish())
    }

    /// Worker-side decoder. `max_dim` bounds each Encrypt vector.
    pub fn decode(payload: &[u8], max_dim: u32) -> Result<Request<'_>, DecodedRequestError> {
        let mut r = CanonicalReader::new(payload, domains::CKKS_WORKER_FRAME)
            .map_err(DecodedRequestError::Malformed)?;
        let raw_type = r.u8().map_err(DecodedRequestError::Malformed)?;
        let Some(t) = MsgType::from_u8(raw_type) else {
            return Err(DecodedRequestError::UnknownType(raw_type));
        };
        let req = decode_request_body(&mut r, t, payload.len(), max_dim)
            .map_err(DecodedRequestError::Malformed)?;
        r.finish().map_err(DecodedRequestError::Malformed)?;
        Ok(req)
    }
}

/// Why a worker could not decode a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedRequestError {
    Malformed(ProtocolError),
    UnknownType(u8),
}

fn decode_request_body<'a>(
    r: &mut CanonicalReader<'a>,
    t: MsgType,
    max_bytes: usize,
    max_dim: u32,
) -> Result<Request<'a>, ProtocolError> {
    Ok(match t {
        MsgType::Hello => Request::Hello {
            protocol_version: r.u32()?,
        },
        MsgType::ContextInfo => Request::ContextInfo,
        MsgType::ExportPublic => Request::ExportPublic,
        MsgType::Shutdown => Request::Shutdown,
        MsgType::Encrypt => Request::Encrypt {
            vectors: r.list(MAX_BATCH, |r| r.list(max_dim, |r| r.f64()))?,
        },
        MsgType::ScoreBatch => {
            let operation_id = r.str(MAX_OPERATION_ID_BYTES)?.to_owned();
            let query_digest = r.digest()?;
            let context_digest = r.digest()?;
            let revision = r.u64()?;
            let metric = Distance::from_tag(r.u8()?)?;
            let expected_count = r.u32()?;
            let result_mask = r.bool()?;
            let query_ct = r.bytes(max_bytes)?;
            let record_cts = r.list(MAX_BATCH, |r| r.bytes(max_bytes))?;
            Request::ScoreBatch {
                plan: EvalPlan {
                    operation_id,
                    query_digest,
                    context_digest,
                    revision,
                    metric,
                    expected_count,
                    result_mask,
                },
                query_ct,
                record_cts,
            }
        }
    })
}

fn list_len(n: usize) -> Result<(), ProtocolError> {
    u32::try_from(n)
        .map(|_| ())
        .map_err(|_| ProtocolError::InvalidValue("list too long"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloInfo {
    pub protocol_version: u32,
    pub build_id: String,
    pub openfhe_version: String,
}

/// Context description as reported by the worker (design doc §13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerContextInfo {
    pub context_digest: Digest32,
    pub profile_name: String,
    pub ring_dim: u32,
    pub slots: u32,
    pub mult_depth: u32,
    pub scale_bits: u32,
    pub security_level_bits: u32,
    pub has_secret_key: bool,
}

/// Serialized public CKKS material (OpenFHE BINARY serialization).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicMaterial {
    pub crypto_context: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl fmt::Debug for PublicMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicMaterial {{ crypto_context: <{} bytes>, public_key: <{} bytes> }}",
            self.crypto_context.len(),
            self.public_key.len()
        )
    }
}

#[derive(Clone, PartialEq)]
pub enum Response {
    Hello(HelloInfo),
    ContextInfo(WorkerContextInfo),
    ExportPublic(PublicMaterial),
    Encrypt(Vec<Vec<u8>>),
    ScoreBatch(Vec<f64>),
    Shutdown,
}

impl fmt::Debug for Response {
    // Never prints scores or ciphertext bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Response::Hello(h) => write!(f, "Hello({h:?})"),
            Response::ContextInfo(c) => write!(f, "ContextInfo({c:?})"),
            Response::ExportPublic(p) => write!(f, "ExportPublic({p:?})"),
            Response::Encrypt(c) => write!(f, "Encrypt(<{} ciphertexts>)", c.len()),
            Response::ScoreBatch(s) => write!(f, "ScoreBatch(<{} scores redacted>)", s.len()),
            Response::Shutdown => f.write_str("Shutdown"),
        }
    }
}

impl Response {
    pub fn msg_type(&self) -> MsgType {
        match self {
            Response::Hello(_) => MsgType::Hello,
            Response::ContextInfo(_) => MsgType::ContextInfo,
            Response::ExportPublic(_) => MsgType::ExportPublic,
            Response::Encrypt(_) => MsgType::Encrypt,
            Response::ScoreBatch(_) => MsgType::ScoreBatch,
            Response::Shutdown => MsgType::Shutdown,
        }
    }

    /// Worker-side encoder for a successful response.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut w = CanonicalWriter::new(domains::CKKS_WORKER_FRAME);
        w.u8(self.msg_type() as u8).u8(0);
        match self {
            Response::Hello(h) => {
                w.u32(h.protocol_version)
                    .str(&h.build_id)
                    .str(&h.openfhe_version);
            }
            Response::ContextInfo(c) => {
                w.digest(&c.context_digest)
                    .str(&c.profile_name)
                    .u32(c.ring_dim)
                    .u32(c.slots)
                    .u32(c.mult_depth)
                    .u32(c.scale_bits)
                    .u32(c.security_level_bits)
                    .bool(c.has_secret_key);
            }
            Response::ExportPublic(p) => {
                w.bytes(&p.crypto_context).bytes(&p.public_key);
            }
            Response::Encrypt(cts) => {
                list_len(cts.len())?;
                w.u32(cts.len() as u32);
                for c in cts {
                    w.bytes(c);
                }
            }
            Response::ScoreBatch(scores) => {
                list_len(scores.len())?;
                w.u32(scores.len() as u32);
                for s in scores {
                    w.f64(*s)?;
                }
            }
            Response::Shutdown => {}
        }
        Ok(w.finish())
    }

    /// Worker-side encoder for an error response. `msg_type` is the raw request type byte
    /// (0 when it could not be read).
    pub fn encode_error(msg_type: u8, code: WorkerErrorCode) -> Vec<u8> {
        let mut w = CanonicalWriter::new(domains::CKKS_WORKER_FRAME);
        w.u8(msg_type).u8(1).fixed(&code.to_u16().to_be_bytes());
        w.finish()
    }

    /// Client-side decoder. The echoed type must equal `expected` (or 0 for frame-level
    /// errors); anything else means the stream is out of sync.
    pub fn decode(
        payload: &[u8],
        expected: MsgType,
    ) -> Result<Result<Response, WorkerErrorCode>, ProtocolError> {
        let mut r = CanonicalReader::new(payload, domains::CKKS_WORKER_FRAME)?;
        let t = r.u8()?;
        let status = r.u8()?;
        match status {
            0 => {
                if t != expected as u8 {
                    return Err(ProtocolError::Decode("response type mismatch"));
                }
                let max = payload.len();
                let resp = match expected {
                    MsgType::Hello => Response::Hello(HelloInfo {
                        protocol_version: r.u32()?,
                        build_id: r.str(MAX_TEXT_BYTES)?.to_owned(),
                        openfhe_version: r.str(MAX_TEXT_BYTES)?.to_owned(),
                    }),
                    MsgType::ContextInfo => Response::ContextInfo(WorkerContextInfo {
                        context_digest: r.digest()?,
                        profile_name: r.str(MAX_TEXT_BYTES)?.to_owned(),
                        ring_dim: r.u32()?,
                        slots: r.u32()?,
                        mult_depth: r.u32()?,
                        scale_bits: r.u32()?,
                        security_level_bits: r.u32()?,
                        has_secret_key: r.bool()?,
                    }),
                    MsgType::ExportPublic => Response::ExportPublic(PublicMaterial {
                        crypto_context: r.bytes(max)?.to_vec(),
                        public_key: r.bytes(max)?.to_vec(),
                    }),
                    MsgType::Encrypt => {
                        Response::Encrypt(r.list(MAX_BATCH, |r| Ok(r.bytes(max)?.to_vec()))?)
                    }
                    MsgType::ScoreBatch => Response::ScoreBatch(r.list(MAX_BATCH, |r| r.f64())?),
                    MsgType::Shutdown => Response::Shutdown,
                };
                r.finish()?;
                Ok(Ok(resp))
            }
            1 => {
                if t != expected as u8 && t != 0 {
                    return Err(ProtocolError::Decode("response type mismatch"));
                }
                let code = r.fixed(2)?;
                r.finish()?;
                Ok(Err(WorkerErrorCode::from_u16(u16::from_be_bytes([
                    code[0], code[1],
                ]))))
            }
            _ => Err(ProtocolError::Decode("invalid response status")),
        }
    }
}

/// Frame-level I/O failure.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame exceeds limit")]
    TooLarge,
    #[error("stream closed")]
    Closed,
    #[error("i/o error")]
    Io(#[from] std::io::Error),
}

/// `u32be(len) || payload`.
pub fn frame(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let len =
        u32::try_from(payload.len()).map_err(|_| ProtocolError::InvalidValue("frame too large"))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    payload: &[u8],
) -> Result<(), FrameError> {
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge)?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. A clean EOF before the header is reported as [`FrameError::Closed`].
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: u32) -> Result<Vec<u8>, FrameError> {
    let mut hdr = [0u8; 4];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(FrameError::Io(e)),
    }
    let len = u32::from_be_bytes(hdr);
    if len > max {
        return Err(FrameError::TooLarge);
    }
    let mut buf = vec![0u8; len as usize];
    match r.read_exact(&mut buf).await {
        Ok(_) => Ok(buf),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(FrameError::Closed),
        Err(e) => Err(FrameError::Io(e)),
    }
}

/// Blocking frame reader for synchronous workers (the scripted test worker).
/// Returns `Ok(None)` on a clean EOF before the header.
pub fn read_frame_blocking<R: std::io::Read>(
    r: &mut R,
    max: u32,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut hdr = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut hdr[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let len = u32::from_be_bytes(hdr);
    if len > max {
        return Err(FrameError::TooLarge);
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            FrameError::Closed
        } else {
            FrameError::Io(e)
        }
    })?;
    Ok(Some(buf))
}

pub fn write_frame_blocking<W: std::io::Write>(
    w: &mut W,
    payload: &[u8],
) -> Result<(), FrameError> {
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge)?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sec_protocol::sha256;

    use super::*;

    const FIXTURES: &str =
        include_str!("../../../workers/openfhe-ckks/testdata/frame-fixtures.txt");

    fn fixtures() -> HashMap<&'static str, Vec<u8>> {
        FIXTURES
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let (name, hex) = l.split_once(' ').expect("fixture line");
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                    .collect();
                (name, bytes)
            })
            .collect()
    }

    fn fixture_plan() -> EvalPlan {
        EvalPlan {
            operation_id: "op-1".into(),
            query_digest: sha256(b"query-ct"),
            context_digest: sha256(b"context"),
            revision: 42,
            metric: Distance::Cosine,
            expected_count: 2,
            result_mask: true,
        }
    }

    fn fixture_context_info() -> WorkerContextInfo {
        WorkerContextInfo {
            context_digest: sha256(b"context"),
            profile_name: "ckks-v2-n8192-d2-s50".into(),
            ring_dim: 8192,
            slots: 4096,
            mult_depth: 2,
            scale_bits: 50,
            security_level_bits: 128,
            has_secret_key: true,
        }
    }

    #[test]
    fn shared_fixtures_requests() {
        let fx = fixtures();
        assert_eq!(fx.len(), 17);
        assert_eq!(sha256(b"").0.to_vec(), fx["sha256_empty"]);
        assert_eq!(sha256(b"abc").0.to_vec(), fx["sha256_abc"]);
        let cases: Vec<(&str, Request<'_>)> = vec![
            (
                "req_hello",
                Request::Hello {
                    protocol_version: 1,
                },
            ),
            ("req_context_info", Request::ContextInfo),
            ("req_export_public", Request::ExportPublic),
            (
                "req_encrypt",
                Request::Encrypt {
                    vectors: vec![vec![1.0, -0.5], vec![0.25]],
                },
            ),
            (
                "req_score_batch",
                Request::ScoreBatch {
                    plan: fixture_plan(),
                    query_ct: b"query-ct",
                    record_cts: vec![b"rec-a", b"rec-bb"],
                },
            ),
            ("req_shutdown", Request::Shutdown),
        ];
        for (name, req) in cases {
            let bytes = req.encode().unwrap();
            assert_eq!(bytes, fx[name], "{name}");
            assert_eq!(Request::decode(&bytes, 4096).unwrap(), req, "{name}");
        }
    }

    #[test]
    fn shared_fixtures_responses() {
        let fx = fixtures();
        let cases = vec![
            (
                "resp_hello",
                Response::Hello(HelloInfo {
                    protocol_version: 1,
                    build_id: "build".into(),
                    openfhe_version: "1.6.1+abc".into(),
                }),
            ),
            (
                "resp_context_info",
                Response::ContextInfo(fixture_context_info()),
            ),
            (
                "resp_export_public",
                Response::ExportPublic(PublicMaterial {
                    crypto_context: b"cc".to_vec(),
                    public_key: b"pk".to_vec(),
                }),
            ),
            (
                "resp_encrypt",
                Response::Encrypt(vec![b"ct0".to_vec(), b"c1".to_vec()]),
            ),
            ("resp_score_batch", Response::ScoreBatch(vec![0.5, -1.25])),
            ("resp_shutdown", Response::Shutdown),
        ];
        for (name, resp) in cases {
            let bytes = resp.encode().unwrap();
            assert_eq!(bytes, fx[name], "{name}");
            assert_eq!(
                Response::decode(&bytes, resp.msg_type()).unwrap(),
                Ok(resp),
                "{name}"
            );
        }
        let err = Response::encode_error(
            MsgType::ScoreBatch as u8,
            WorkerErrorCode::QueryDigestMismatch,
        );
        assert_eq!(err, fx["resp_error"]);
        assert_eq!(
            Response::decode(&err, MsgType::ScoreBatch).unwrap(),
            Err(WorkerErrorCode::QueryDigestMismatch)
        );
        assert_eq!(
            crate::profile::context_digest(
                "ckks-v2-n8192-d2-s50",
                b"context-bytes",
                b"public-key-bytes"
            )
            .0
            .to_vec(),
            fx["context_digest_example"]
        );
    }

    #[test]
    fn decoders_are_strict() {
        let fx = fixtures();
        for name in ["req_hello", "req_encrypt", "req_score_batch"] {
            let ok = &fx[name];
            let mut extra = ok.clone();
            extra.push(0);
            assert!(Request::decode(&extra, 4096).is_err(), "{name} trailing");
            assert!(
                Request::decode(&ok[..ok.len() - 1], 4096).is_err(),
                "{name} truncated"
            );
        }
        // Encrypt vector longer than max_dim.
        assert!(Request::decode(&fx["req_encrypt"], 1).is_err());
        // Unknown message type is reported separately so the worker can echo it.
        let mut w = CanonicalWriter::new(domains::CKKS_WORKER_FRAME);
        w.u8(99);
        assert_eq!(
            Request::decode(&w.finish(), 10),
            Err(DecodedRequestError::UnknownType(99))
        );
        // Response with the wrong echoed type is a desync.
        assert!(Response::decode(&fx["resp_hello"], MsgType::ContextInfo).is_err());
        // Frame-level error (type 0) is accepted for any request.
        let e = Response::encode_error(0, WorkerErrorCode::MalformedFrame);
        assert_eq!(
            Response::decode(&e, MsgType::Encrypt).unwrap(),
            Err(WorkerErrorCode::MalformedFrame)
        );
        // Non-finite scores never decode.
        let mut w = CanonicalWriter::new(domains::CKKS_WORKER_FRAME);
        w.u8(MsgType::ScoreBatch as u8)
            .u8(0)
            .u32(1)
            .fixed(&f64::NAN.to_bits().to_be_bytes());
        assert!(Response::decode(&w.finish(), MsgType::ScoreBatch).is_err());
        // Invalid status.
        let mut w = CanonicalWriter::new(domains::CKKS_WORKER_FRAME);
        w.u8(1).u8(7);
        assert!(Response::decode(&w.finish(), MsgType::Hello).is_err());
        // Wrong domain.
        let mut w = CanonicalWriter::new(domains::CKKS_CONTEXT);
        w.u8(1).u8(0);
        assert!(Response::decode(&w.finish(), MsgType::Hello).is_err());
    }

    #[test]
    fn encoder_rejects_non_finite_and_long_ids() {
        let req = Request::Encrypt {
            vectors: vec![vec![f64::INFINITY]],
        };
        assert!(req.encode().is_err());
        let mut plan = fixture_plan();
        plan.operation_id = "x".repeat(MAX_OPERATION_ID_BYTES + 1);
        let req = Request::ScoreBatch {
            plan,
            query_ct: b"q",
            record_cts: vec![],
        };
        assert!(req.encode().is_err());
        assert!(Response::ScoreBatch(vec![f64::NAN]).encode().is_err());
    }

    #[test]
    fn error_codes_roundtrip_and_map() {
        for c in 1..=15u16 {
            let code = WorkerErrorCode::from_u16(c);
            assert!(!matches!(code, WorkerErrorCode::Unknown(_)));
            assert_eq!(code.to_u16(), c);
            let e = code.to_sec_error();
            assert!(!e.message.is_empty());
        }
        assert_eq!(
            WorkerErrorCode::from_u16(999),
            WorkerErrorCode::Unknown(999)
        );
        assert_eq!(
            WorkerErrorCode::ContextMismatch.to_sec_error().code,
            ErrorCode::ContextMismatch
        );
        assert_eq!(
            WorkerErrorCode::NotPermitted.to_sec_error().code,
            ErrorCode::PermissionDenied
        );
        assert!(WorkerErrorCode::MalformedFrame.poisons_worker());
        assert!(!WorkerErrorCode::CountMismatch.poisons_worker());
    }

    #[test]
    fn debug_redacts_payloads() {
        let req = Request::Encrypt {
            vectors: vec![vec![0.123456789]],
        };
        assert!(!format!("{req:?}").contains("0.123456789"));
        let resp = Response::ScoreBatch(vec![0.987654321]);
        assert!(!format!("{resp:?}").contains("0.987654321"));
        let req = Request::ScoreBatch {
            plan: fixture_plan(),
            query_ct: b"SECRET-QUERY",
            record_cts: vec![b"SECRET-REC"],
        };
        let s = format!("{req:?}");
        assert!(!s.contains("SECRET"));
    }

    #[tokio::test]
    async fn frame_io_roundtrip_and_limits() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_frame(&mut a, b"hello").await.unwrap();
        assert_eq!(read_frame(&mut b, 16).await.unwrap(), b"hello");
        write_frame(&mut a, &[0u8; 32]).await.unwrap();
        assert!(matches!(
            read_frame(&mut b, 16).await,
            Err(FrameError::TooLarge)
        ));
        drop(a);
        let mut rest = Vec::new();
        b.read_to_end(&mut rest).await.unwrap();
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        assert!(matches!(
            read_frame(&mut b, 16).await,
            Err(FrameError::Closed)
        ));

        let mut buf = Vec::new();
        write_frame_blocking(&mut buf, b"xyz").unwrap();
        assert_eq!(buf, frame(b"xyz").unwrap());
        let mut cur = std::io::Cursor::new(buf);
        assert_eq!(
            read_frame_blocking(&mut cur, 16).unwrap(),
            Some(b"xyz".to_vec())
        );
        assert_eq!(read_frame_blocking(&mut cur, 16).unwrap(), None);
        let mut cur = std::io::Cursor::new(vec![0, 0, 0, 5, 1]);
        assert!(matches!(
            read_frame_blocking(&mut cur, 16),
            Err(FrameError::Closed)
        ));
    }
}
