// CKKS worker frame protocol v1 (design doc §13). Pure codec, no OpenFHE dependency, so the
// shared fixtures in testdata/frame-fixtures.txt can be checked without a crypto context.
//
// frame    := u32be(len) || payload               (len <= --max-frame-bytes)
// request  := canonical(CKKS_WORKER_FRAME; u8 msg_type, fields...)
// response := canonical(CKKS_WORKER_FRAME; u8 msg_type (echo), u8 status,
//                        status 0: fields... | status 1: u16be error_code)
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "canonical.hpp"
#include "sha256.hpp"

namespace qsec {

static const char* const kFrameDomain     = "qdrant-sec/v2/ckks-worker-frame";
static const char* const kContextDomain   = "qdrant-sec/v2/ckks-context";
static const uint32_t kProtocolVersion    = 1;
static const uint32_t kDefaultMaxFrame    = 64u * 1024u * 1024u;
static const uint32_t kMaxBatch           = 4096;  // vectors per Encrypt / records per ScoreBatch
static const size_t kMaxOperationIdBytes  = 256;
static const double kMaxVectorNorm        = 16.0;  // |score| <= 256 keeps CKKS decoding in range

enum MsgType : uint8_t {
    kHello        = 1,
    kContextInfo  = 2,
    kExportPublic = 3,
    kEncrypt      = 4,
    kScoreBatch   = 5,
    kShutdown     = 6,
};

// Stable numeric error codes; mirrored by `sec_ckks::protocol::WorkerErrorCode`.
enum ErrCode : uint16_t {
    kErrMalformedFrame       = 1,
    kErrUnsupportedMessage   = 2,
    kErrProtocolVersion      = 3,
    kErrFrameTooLarge        = 4,
    kErrContextMismatch      = 5,
    kErrQueryDigestMismatch  = 6,
    kErrCountMismatch        = 7,
    kErrInvalidVector        = 8,
    kErrInvalidCiphertext    = 9,
    kErrNotPermitted         = 10,
    kErrEvalFailed           = 11,
    kErrNonFiniteResult      = 12,
    kErrLimitExceeded        = 13,
    kErrInternal             = 14,
    kErrUnsupportedMetric    = 15,
};

struct EvalPlan {
    std::string operation_id;
    Digest32 query_digest{};
    Digest32 context_digest{};
    uint64_t revision = 0;
    uint8_t metric    = 0;  // sec_protocol::profile::Distance tag: 1 = dot, 2 = cosine
    uint32_t expected_count = 0;
    bool result_mask        = false;
};

struct Request {
    uint8_t type = 0;
    uint32_t protocol_version = 0;              // Hello
    std::vector<std::vector<double>> vectors;   // Encrypt
    EvalPlan plan;                              // ScoreBatch
    std::string query_ct;                       // ScoreBatch
    std::vector<std::string> record_cts;        // ScoreBatch
};

struct ContextInfoResp {
    Digest32 context_digest{};
    std::string profile_name;
    uint32_t ring_dim            = 0;
    uint32_t slots               = 0;
    uint32_t mult_depth          = 0;
    uint32_t scale_bits          = 0;
    uint32_t security_level_bits = 0;
    bool has_secret_key          = false;
};

// Throws DecodeError on any malformed input. `max_dim` bounds each Encrypt vector; bytes
// fields are bounded by the frame itself (already capped by --max-frame-bytes).
inline Request decode_request(const std::string& payload, uint32_t max_dim) {
    CanonicalReader r(payload, kFrameDomain);
    Request req;
    req.type = r.u8();
    switch (req.type) {
        case kHello:
            req.protocol_version = r.u32();
            break;
        case kContextInfo:
        case kExportPublic:
        case kShutdown:
            break;
        case kEncrypt: {
            uint32_t n = r.list_count(kMaxBatch, 4);
            req.vectors.reserve(n);
            for (uint32_t i = 0; i < n; i++) {
                uint32_t d = r.list_count(max_dim, 8);
                std::vector<double> v;
                v.reserve(d);
                for (uint32_t j = 0; j < d; j++)
                    v.push_back(r.f64());
                req.vectors.push_back(std::move(v));
            }
            break;
        }
        case kScoreBatch: {
            req.plan.operation_id   = r.str(kMaxOperationIdBytes);
            req.plan.query_digest   = r.digest();
            req.plan.context_digest = r.digest();
            req.plan.revision       = r.u64();
            req.plan.metric         = r.u8();
            req.plan.expected_count = r.u32();
            req.plan.result_mask    = r.boolean();
            req.query_ct            = r.bytes(payload.size());
            uint32_t n              = r.list_count(kMaxBatch, 4);
            req.record_cts.reserve(n);
            for (uint32_t i = 0; i < n; i++)
                req.record_cts.push_back(r.bytes(payload.size()));
            break;
        }
        default:
            // Unknown types are reported by the caller with kErrUnsupportedMessage; nothing
            // after the type byte is interpreted.
            return req;
    }
    r.finish();
    return req;
}

inline CanonicalWriter ok_header(uint8_t type) {
    CanonicalWriter w(kFrameDomain);
    w.u8(type).u8(0);
    return w;
}

inline std::string encode_error(uint8_t type, uint16_t code) {
    CanonicalWriter w(kFrameDomain);
    w.u8(type).u8(1).u16(code);
    return w.take();
}

inline std::string encode_hello(uint32_t version, const std::string& build_id, const std::string& openfhe_version) {
    CanonicalWriter w = ok_header(kHello);
    w.u32(version).str(build_id).str(openfhe_version);
    return w.take();
}

inline std::string encode_context_info(const ContextInfoResp& c) {
    CanonicalWriter w = ok_header(kContextInfo);
    w.digest(c.context_digest)
        .str(c.profile_name)
        .u32(c.ring_dim)
        .u32(c.slots)
        .u32(c.mult_depth)
        .u32(c.scale_bits)
        .u32(c.security_level_bits)
        .boolean(c.has_secret_key);
    return w.take();
}

inline std::string encode_export_public(const std::string& crypto_context, const std::string& public_key) {
    CanonicalWriter w = ok_header(kExportPublic);
    w.bytes(crypto_context).bytes(public_key);
    return w.take();
}

inline std::string encode_ciphertexts(const std::vector<std::string>& cts) {
    CanonicalWriter w = ok_header(kEncrypt);
    w.u32(static_cast<uint32_t>(cts.size()));
    for (const auto& c : cts)
        w.bytes(c);
    return w.take();
}

inline std::string encode_scores(const std::vector<double>& scores) {
    CanonicalWriter w = ok_header(kScoreBatch);
    w.u32(static_cast<uint32_t>(scores.size()));
    for (double s : scores)
        w.f64(s);
    return w.take();
}

inline std::string encode_shutdown() {
    return ok_header(kShutdown).take();
}

// context_digest = SHA256(canonical(CKKS_CONTEXT; str profile_name,
//                                   digest32 SHA256(crypto_context), digest32 SHA256(public_key)))
inline Digest32 context_digest(const std::string& profile_name, const std::string& crypto_context,
                               const std::string& public_key) {
    CanonicalWriter w(kContextDomain);
    w.str(profile_name).digest(Sha256::digest(crypto_context)).digest(Sha256::digest(public_key));
    return Sha256::digest(w.data());
}

}  // namespace qsec
