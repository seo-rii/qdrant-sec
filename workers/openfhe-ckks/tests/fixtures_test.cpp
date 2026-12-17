// Checks the C++ codec against testdata/frame-fixtures.txt (shared with the Rust crate).
//
// Fixture inputs:
//   req_encrypt           vectors [[1.0, -0.5], [0.25]]
//   req_score_batch       operation_id "op-1", query_digest SHA256("query-ct"),
//                         context_digest SHA256("context"), revision 42, metric 2 (cosine),
//                         expected_count 2, result_mask true, query_ct "query-ct",
//                         record_cts ["rec-a", "rec-bb"]
//   resp_hello            version 1, build_id "build", openfhe_version "1.6.1+abc"
//   resp_context_info     SHA256("context"), "ckks-v2-n8192-d2-s50", 8192, 4096, 2, 50, 128, true
//   resp_export_public    ("cc", "pk");  resp_encrypt ["ct0", "c1"];  resp_score_batch [0.5, -1.25]
//   resp_error            type 5 (ScoreBatch), code 6 (query digest mismatch)
//   context_digest_example context_digest("ckks-v2-n8192-d2-s50", "context-bytes", "public-key-bytes")
#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>
#include <string>

#include "protocol.hpp"
#include "sha256.hpp"

using namespace qsec;

static int failures = 0;

#define CHECK(cond)                                                       \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                   \
        }                                                                 \
    } while (0)

static std::string unhex(const std::string& h) {
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

static std::string hex(const std::string& s) {
    return to_hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

static std::string dhex(const Digest32& d) {
    return to_hex(d.data(), d.size());
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: fixtures_test <frame-fixtures.txt>\n");
        return 2;
    }
    std::ifstream in(argv[1]);
    std::map<std::string, std::string> fx;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#')
            continue;
        std::istringstream ls(line);
        std::string name, value;
        ls >> name >> value;
        fx[name] = value;
    }
    CHECK(fx.size() == 17);

    CHECK(dhex(Sha256::digest(std::string())) == fx["sha256_empty"]);
    CHECK(dhex(Sha256::digest(std::string("abc"))) == fx["sha256_abc"]);
    CHECK(dhex(Sha256::digest(std::string("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))) ==
          fx["sha256_two_blocks"]);

    Request r = decode_request(unhex(fx["req_hello"]), 4096);
    CHECK(r.type == kHello && r.protocol_version == 1);
    CHECK(decode_request(unhex(fx["req_context_info"]), 4096).type == kContextInfo);
    CHECK(decode_request(unhex(fx["req_export_public"]), 4096).type == kExportPublic);
    CHECK(decode_request(unhex(fx["req_shutdown"]), 4096).type == kShutdown);

    r = decode_request(unhex(fx["req_encrypt"]), 4096);
    CHECK(r.type == kEncrypt && r.vectors.size() == 2);
    CHECK(r.vectors[0].size() == 2 && r.vectors[0][0] == 1.0 && r.vectors[0][1] == -0.5);
    CHECK(r.vectors[1].size() == 1 && r.vectors[1][0] == 0.25);
    // A vector longer than the slot count is rejected by the decoder.
    bool threw = false;
    try {
        decode_request(unhex(fx["req_encrypt"]), 1);
    }
    catch (const DecodeError&) {
        threw = true;
    }
    CHECK(threw);

    r = decode_request(unhex(fx["req_score_batch"]), 4096);
    CHECK(r.type == kScoreBatch);
    CHECK(r.plan.operation_id == "op-1");
    CHECK(r.plan.query_digest == Sha256::digest(std::string("query-ct")));
    CHECK(r.plan.context_digest == Sha256::digest(std::string("context")));
    CHECK(r.plan.revision == 42 && r.plan.metric == 2 && r.plan.expected_count == 2 && r.plan.result_mask);
    CHECK(r.query_ct == "query-ct");
    CHECK(r.record_cts.size() == 2 && r.record_cts[0] == "rec-a" && r.record_cts[1] == "rec-bb");

    // Strictness: trailing byte, truncation, wrong domain, bad bool.
    for (const char* name : {"req_hello", "req_score_batch", "req_encrypt"}) {
        std::string ok = unhex(fx[name]);
        std::string extra = ok + std::string(1, '\0');
        threw             = false;
        try {
            decode_request(extra, 4096);
        }
        catch (const DecodeError&) {
            threw = true;
        }
        CHECK(threw);
        threw = false;
        try {
            decode_request(ok.substr(0, ok.size() - 1), 4096);
        }
        catch (const DecodeError&) {
            threw = true;
        }
        CHECK(threw);
    }
    {
        std::string bad = unhex(fx["req_hello"]);
        bad[5]          = 'Q';
        threw           = false;
        try {
            decode_request(bad, 4096);
        }
        catch (const DecodeError&) {
            threw = true;
        }
        CHECK(threw);
    }

    CHECK(hex(encode_hello(1, "build", "1.6.1+abc")) == fx["resp_hello"]);
    ContextInfoResp ci;
    ci.context_digest      = Sha256::digest(std::string("context"));
    ci.profile_name        = "ckks-v2-n8192-d2-s50";
    ci.ring_dim            = 8192;
    ci.slots               = 4096;
    ci.mult_depth          = 2;
    ci.scale_bits          = 50;
    ci.security_level_bits = 128;
    ci.has_secret_key      = true;
    CHECK(hex(encode_context_info(ci)) == fx["resp_context_info"]);
    CHECK(hex(encode_export_public("cc", "pk")) == fx["resp_export_public"]);
    CHECK(hex(encode_ciphertexts({"ct0", "c1"})) == fx["resp_encrypt"]);
    CHECK(hex(encode_scores({0.5, -1.25})) == fx["resp_score_batch"]);
    CHECK(hex(encode_shutdown()) == fx["resp_shutdown"]);
    CHECK(hex(encode_error(kScoreBatch, kErrQueryDigestMismatch)) == fx["resp_error"]);
    CHECK(dhex(context_digest("ckks-v2-n8192-d2-s50", "context-bytes", "public-key-bytes")) ==
          fx["context_digest_example"]);

    if (failures == 0)
        std::printf("fixtures_test: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
