// OpenFHE-backed CKKS engine of the qdrant-sec worker.
#pragma once

#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "openfhe.h"
#include "protocol.hpp"

namespace qsec {

struct ProfileSpec {
    const char* name;
    uint32_t ring_dim;
    uint32_t mult_depth;
    uint32_t scale_bits;
    uint32_t first_mod_bits;
    lbcrypto::KeySwitchTechnique key_switch;
};

// The only profiles the worker accepts. Mirrored by `sec_ckks::profile::PROFILES`.
//
// n8192 uses BV key switching: with HYBRID the auxiliary modulus P raises log2(QP) to ~280
// bits, above the 218-bit HEStd_128_classic bound for N=8192, and OpenFHE itself rejects it.
const ProfileSpec* find_profile(const std::string& name);

// Error with a stable wire code. `what()` is a static, public-safe message (never key material,
// plaintext or raw OpenFHE text).
struct WorkerError : public std::runtime_error {
    WorkerError(uint16_t c, const char* msg) : std::runtime_error(msg), code(c) {}
    uint16_t code;
};

// Fatal start-up / keygen error; message is printed to stderr and must be public-safe.
struct EngineError : public std::runtime_error {
    explicit EngineError(const std::string& msg) : std::runtime_error(msg) {}
};

class Engine {
  public:
    // Generates a fresh key set for `profile` into `key_dir` (created 0700 if missing; existing
    // key files are never overwritten). Returns the context digest.
    static Digest32 keygen(const ProfileSpec& profile, const std::string& key_dir);

    // Loads and verifies the key directory. With `public_only` the secret key and evaluation
    // keys are not read and ScoreBatch is refused.
    void load(const std::string& key_dir, bool public_only);

    const ContextInfoResp& info() const { return info_; }
    const std::string& crypto_context_bytes() const { return cc_bytes_; }
    const std::string& public_key_bytes() const { return pk_bytes_; }
    bool public_only() const { return public_only_; }

    std::vector<std::string> encrypt(const std::vector<std::vector<double>>& vectors);
    std::vector<double> score(const Request& req);

  private:
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> parse_ciphertext(const std::string& bytes) const;
    const lbcrypto::Plaintext& mask_plaintext(uint32_t slots, uint32_t level);
    void self_test();

    const ProfileSpec* profile_ = nullptr;
    bool public_only_           = true;
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc_;
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> pk_;
    lbcrypto::PrivateKey<lbcrypto::DCRTPoly> sk_;
    std::string cc_bytes_;
    std::string pk_bytes_;
    ContextInfoResp info_;
    double fresh_scaling_factor_ = 0.0;
    std::map<std::pair<uint32_t, uint32_t>, lbcrypto::Plaintext> masks_;
};

// Verifies that a (deserialized) context really is the profile: scheme, ring dimension,
// HEStd_128_classic, FLEXIBLEAUTO, tower count/bit sizes, batch size, key switching and an
// independent check of log2(Q[P]) against OpenFHE's HE-standard table. Throws EngineError.
void verify_context(const lbcrypto::CryptoContext<lbcrypto::DCRTPoly>& cc, const ProfileSpec& profile);

uint32_t slots_for_dimension(size_t dim);

double modulus_log2(const lbcrypto::NativeInteger& q);

}  // namespace qsec
