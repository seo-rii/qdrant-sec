#include "engine.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cmath>
#include <sstream>

#include "ciphertext-ser.h"
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "scheme/ckksrns/ckksrns-ser.h"

using namespace lbcrypto;

namespace qsec {

namespace {

const ProfileSpec kProfiles[] = {
    {"ckks-v2-n16384-d2-s50", 16384, 2, 50, 60, HYBRID},
    {"ckks-v2-n8192-d2-s50", 8192, 2, 50, 60, BV},
};

const char* const kFileProfile   = "profile.txt";
const char* const kFileContext   = "crypto_context.bin";
const char* const kFilePublic    = "public_key.bin";
const char* const kFileSecret    = "secret_key.bin";
const char* const kFileEvalMult  = "eval_mult_key.bin";
const char* const kFileEvalSum   = "eval_sum_key.bin";

const size_t kMaxProfileFile  = 4096;
const size_t kMaxContextFile  = 1u << 20;
const size_t kMaxPublicFile   = 32u << 20;
const size_t kMaxSecretFile   = 32u << 20;
const size_t kMaxEvalMultFile = 64u << 20;
const size_t kMaxEvalSumFile  = 512u << 20;

void secure_wipe(std::string& s) {
    volatile char* p = s.empty() ? nullptr : &s[0];
    for (size_t i = 0; i < s.size(); i++)
        p[i] = 0;
    s.clear();
    s.shrink_to_fit();
}

std::string join(const std::string& dir, const char* name) {
    return dir + "/" + name;
}

// Owned by the worker's effective user or by root.
bool trusted_owner(const struct stat& st) {
    return st.st_uid == ::geteuid() || st.st_uid == 0;
}

// The key directory, opened once (no symlink) and checked on the descriptor: a directory owned
// by the worker's user (or root), not writable by group/other, and not accessible by group/other
// at all when it holds the secret key. Files are then opened relative to this descriptor, so a
// rename of a path component cannot redirect them.
class KeyDir {
  public:
    KeyDir(const std::string& path, bool secret) {
        fd_ = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd_ < 0)
            throw EngineError("cannot open key directory");
        struct stat st;
        if (::fstat(fd_, &st) != 0 || !S_ISDIR(st.st_mode)) {
            ::close(fd_);
            throw EngineError("key directory is not a directory");
        }
        if (!trusted_owner(st)) {
            ::close(fd_);
            throw EngineError("key directory must be owned by the worker user or root");
        }
        if ((st.st_mode & (secret ? 077 : 022)) != 0) {
            ::close(fd_);
            throw EngineError(secret ? "key directory must not be accessible by group/other (chmod 700)"
                                     : "key directory must not be writable by group/other");
        }
    }
    ~KeyDir() { ::close(fd_); }
    KeyDir(const KeyDir&)            = delete;
    KeyDir& operator=(const KeyDir&) = delete;
    int fd() const { return fd_; }

  private:
    int fd_ = -1;
};

// Reads a whole regular file (no symlinks) of at most `cap` bytes, owned by the worker's user or
// root. When `private_file`, the file must not be readable or writable by group/other.
std::string read_file(const KeyDir& dir, const char* name, size_t cap, bool private_file) {
    int fd = ::openat(dir.fd(), name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        throw EngineError("cannot open key file");
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        throw EngineError("key file is not a regular file");
    }
    if (!trusted_owner(st)) {
        ::close(fd);
        throw EngineError("key file must be owned by the worker user or root");
    }
    if (private_file && (st.st_mode & 077) != 0) {
        ::close(fd);
        throw EngineError("secret key file must not be accessible by group/other (chmod 600)");
    }
    if (static_cast<uint64_t>(st.st_size) > cap) {
        ::close(fd);
        throw EngineError("key file exceeds size limit");
    }
    std::string out(static_cast<size_t>(st.st_size), '\0');
    size_t got = 0;
    while (got < out.size()) {
        ssize_t n = ::read(fd, &out[got], out.size() - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            ::close(fd);
            secure_wipe(out);
            throw EngineError("short read on key file");
        }
        got += static_cast<size_t>(n);
    }
    char extra;
    ssize_t n = ::read(fd, &extra, 1);
    ::close(fd);
    if (n != 0) {
        secure_wipe(out);
        throw EngineError("key file changed while reading");
    }
    return out;
}

void write_new_file(const std::string& path, const std::string& data) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        throw EngineError("cannot create key file (it may already exist)");
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            ::close(fd);
            throw EngineError("cannot write key file");
        }
        off += static_cast<size_t>(n);
    }
    if (::fchmod(fd, 0600) != 0 || ::fsync(fd) != 0) {
        ::close(fd);
        throw EngineError("cannot sync key file");
    }
    if (::close(fd) != 0)
        throw EngineError("cannot close key file");
}

void fsync_dir(const std::string& dir) {
    int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        throw EngineError("cannot open key directory");
    int rc = ::fsync(fd);
    ::close(fd);
    if (rc != 0)
        throw EngineError("cannot sync key directory");
}

template <typename T>
std::string serialize_binary(const T& obj) {
    std::ostringstream os;
    Serial::Serialize(obj, os, SerType::BINARY);
    return os.str();
}

void reset_openfhe_state() {
    CryptoContextImpl<DCRTPoly>::ClearEvalMultKeys();
    CryptoContextImpl<DCRTPoly>::ClearEvalSumKeys();
    CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys();
    CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

std::string parse_profile_file(const std::string& text) {
    // Strict format: "profile=<name>\n" followed by informational "key=value\n" lines.
    std::istringstream is(text);
    std::string line;
    if (!std::getline(is, line) || line.rfind("profile=", 0) != 0)
        throw EngineError("profile.txt must start with profile=<name>");
    return line.substr(8);
}

}  // namespace

double modulus_log2(const NativeInteger& q) {
    return std::log2(q.ConvertToDouble());
}

const ProfileSpec* find_profile(const std::string& name) {
    for (const auto& p : kProfiles) {
        if (name == p.name)
            return &p;
    }
    return nullptr;
}

uint32_t slots_for_dimension(size_t dim) {
    // Sparse packing: the vector occupies slots [0, dim) of a power-of-two slot count, which
    // OpenFHE replicates across the ring. EvalSum over `slots` then puts the full inner product
    // into slot 0. Minimum 2 keeps OpenFHE's complex packing well-defined.
    uint32_t s = 2;
    while (s < dim)
        s <<= 1;
    return s;
}

void verify_context(const CryptoContext<DCRTPoly>& cc, const ProfileSpec& profile) {
    if (!cc)
        throw EngineError("crypto context missing");
    auto cp = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(cc->GetCryptoParameters());
    if (!cp || !isCKKS(cc->getSchemeId()))
        throw EngineError("crypto context is not CKKS-RNS");
    if (cc->GetRingDimension() != profile.ring_dim)
        throw EngineError("ring dimension does not match profile");
    if (cp->GetStdLevel() != HEStd_128_classic)
        throw EngineError("security level is not HEStd_128_classic");
    if (cp->GetScalingTechnique() != FLEXIBLEAUTO)
        throw EngineError("scaling technique is not FLEXIBLEAUTO");
    if (cp->GetKeySwitchTechnique() != profile.key_switch)
        throw EngineError("key switching technique does not match profile");
    if (cp->GetSecretKeyDist() != UNIFORM_TERNARY)
        throw EngineError("secret key distribution is not uniform ternary");
    if (cp->GetEncodingParams()->GetBatchSize() != profile.ring_dim / 2)
        throw EngineError("batch size does not match profile");
    const auto& towers = cc->GetElementParams()->GetParams();
    if (towers.size() != profile.mult_depth + 1)
        throw EngineError("modulus chain length does not match profile");
    // Scaling primes alternate around 2^scale_bits (some have MSB scale_bits+1), so compare
    // log2 with a small tolerance instead of the MSB.
    if (std::fabs(modulus_log2(towers[0]->GetModulus()) - profile.first_mod_bits) > 0.05)
        throw EngineError("first modulus size does not match profile");
    for (size_t i = 1; i < towers.size(); i++) {
        if (std::fabs(modulus_log2(towers[i]->GetModulus()) - profile.scale_bits) > 0.05)
            throw EngineError("scaling modulus size does not match profile");
    }
    // Independent HE-standard check on the deserialized moduli (do not trust the stored level).
    uint32_t log_q = 0;
    if (profile.key_switch == HYBRID) {
        if (!cp->GetParamsQP())
            throw EngineError("missing QP parameters");
        log_q = cp->GetParamsQP()->GetModulus().GetMSB();
    }
    else {
        log_q = cc->GetElementParams()->GetModulus().GetMSB();
    }
    uint32_t max_q = StdLatticeParm::FindMaxQ(HEStd_ternary, HEStd_128_classic, profile.ring_dim);
    if (max_q == 0 || log_q > max_q)
        throw EngineError("modulus exceeds the HE-standard bound for 128-bit security");
}

Digest32 Engine::keygen(const ProfileSpec& profile, const std::string& key_dir) {
    if (::mkdir(key_dir.c_str(), 0700) != 0 && errno != EEXIST)
        throw EngineError("cannot create key directory");
    {
        // An existing directory (e.g. one made with the default umask) must be ours; it is then
        // tightened to 0700, the mode `load` requires of a directory holding a secret key. A
        // directory owned by someone else is refused rather than changed.
        int dfd = ::open(key_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (dfd < 0)
            throw EngineError("cannot open key directory");
        struct stat st;
        if (::fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
            ::close(dfd);
            throw EngineError("key directory is not a directory");
        }
        if (st.st_uid != ::geteuid()) {
            ::close(dfd);
            throw EngineError("key directory must be owned by the worker user");
        }
        if ((st.st_mode & 077) != 0 && ::fchmod(dfd, 0700) != 0) {
            ::close(dfd);
            throw EngineError("cannot restrict key directory to 0700");
        }
        ::close(dfd);
    }

    reset_openfhe_state();
    CCParams<CryptoContextCKKSRNS> params;
    params.SetSecurityLevel(HEStd_128_classic);
    params.SetMultiplicativeDepth(profile.mult_depth);
    params.SetScalingModSize(profile.scale_bits);
    params.SetFirstModSize(profile.first_mod_bits);
    params.SetScalingTechnique(FLEXIBLEAUTO);
    params.SetKeySwitchTechnique(profile.key_switch);
    params.SetRingDim(profile.ring_dim);
    params.SetBatchSize(profile.ring_dim / 2);

    CryptoContext<DCRTPoly> cc = GenCryptoContext(params);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    verify_context(cc, profile);

    KeyPair<DCRTPoly> kp = cc->KeyGen();
    if (!kp.good())
        throw EngineError("key generation failed");
    cc->EvalMultKeyGen(kp.secretKey);
    cc->EvalSumKeyGen(kp.secretKey);

    std::string cc_bytes = serialize_binary(cc);
    std::string pk_bytes = serialize_binary(kp.publicKey);
    std::string sk_bytes = serialize_binary(kp.secretKey);
    std::ostringstream mult_os, sum_os;
    if (!CryptoContextImpl<DCRTPoly>::SerializeEvalMultKey(mult_os, SerType::BINARY, cc) ||
        !CryptoContextImpl<DCRTPoly>::SerializeEvalSumKey(sum_os, SerType::BINARY, cc)) {
        secure_wipe(sk_bytes);
        throw EngineError("cannot serialize evaluation keys");
    }

    std::ostringstream prof;
    prof << "profile=" << profile.name << "\n"
         << "ring_dim=" << profile.ring_dim << "\n"
         << "slots=" << profile.ring_dim / 2 << "\n"
         << "mult_depth=" << profile.mult_depth << "\n"
         << "scale_bits=" << profile.scale_bits << "\n"
         << "first_mod_bits=" << profile.first_mod_bits << "\n"
         << "key_switch=" << (profile.key_switch == HYBRID ? "HYBRID" : "BV") << "\n"
         << "security=HEStd_128_classic\n"
         << "openfhe_version=" << GetOPENFHEVersion() << "\n";

    try {
        write_new_file(join(key_dir, kFileSecret), sk_bytes);
        secure_wipe(sk_bytes);
        write_new_file(join(key_dir, kFileContext), cc_bytes);
        write_new_file(join(key_dir, kFilePublic), pk_bytes);
        write_new_file(join(key_dir, kFileEvalMult), mult_os.str());
        write_new_file(join(key_dir, kFileEvalSum), sum_os.str());
        write_new_file(join(key_dir, kFileProfile), prof.str());
        fsync_dir(key_dir);
    }
    catch (...) {
        secure_wipe(sk_bytes);
        throw;
    }
    return context_digest(profile.name, cc_bytes, pk_bytes);
}

void Engine::load(const std::string& key_dir, bool public_only) {
    reset_openfhe_state();
    masks_.clear();
    public_only_ = public_only;

    const KeyDir dir(key_dir, !public_only);
    std::string profile_name = parse_profile_file(read_file(dir, kFileProfile, kMaxProfileFile, false));
    profile_ = find_profile(profile_name);
    if (!profile_)
        throw EngineError("unknown CKKS profile in profile.txt");

    cc_bytes_ = read_file(dir, kFileContext, kMaxContextFile, false);
    pk_bytes_ = read_file(dir, kFilePublic, kMaxPublicFile, false);
    try {
        std::istringstream is(cc_bytes_);
        Serial::Deserialize(cc_, is, SerType::BINARY);
    }
    catch (...) {
        throw EngineError("cannot deserialize crypto context");
    }
    verify_context(cc_, *profile_);
    try {
        std::istringstream is(pk_bytes_);
        Serial::Deserialize(pk_, is, SerType::BINARY);
    }
    catch (...) {
        throw EngineError("cannot deserialize public key");
    }
    if (!pk_ || pk_->GetCryptoContext() != cc_)
        throw EngineError("public key does not belong to the crypto context");

    if (!public_only) {
        std::string sk_bytes = read_file(dir, kFileSecret, kMaxSecretFile, true);
        try {
            std::istringstream is(sk_bytes);
            Serial::Deserialize(sk_, is, SerType::BINARY);
        }
        catch (...) {
            secure_wipe(sk_bytes);
            throw EngineError("cannot deserialize secret key");
        }
        secure_wipe(sk_bytes);
        if (!sk_ || sk_->GetCryptoContext() != cc_ || sk_->GetKeyTag() != pk_->GetKeyTag())
            throw EngineError("secret key does not match the public key");
        try {
            std::string mult = read_file(dir, kFileEvalMult, kMaxEvalMultFile, true);
            std::istringstream mis(mult);
            if (!CryptoContextImpl<DCRTPoly>::DeserializeEvalMultKey(mis, SerType::BINARY))
                throw EngineError("cannot deserialize eval mult key");
            std::string sum = read_file(dir, kFileEvalSum, kMaxEvalSumFile, true);
            std::istringstream sis(sum);
            if (!CryptoContextImpl<DCRTPoly>::DeserializeEvalSumKey(sis, SerType::BINARY))
                throw EngineError("cannot deserialize eval sum key");
        }
        catch (const EngineError&) {
            throw;
        }
        catch (...) {
            throw EngineError("cannot deserialize evaluation keys");
        }
    }

    auto cp               = std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(cc_->GetCryptoParameters());
    fresh_scaling_factor_ = cp->GetScalingFactorReal(0);

    info_.context_digest      = context_digest(profile_->name, cc_bytes_, pk_bytes_);
    info_.profile_name        = profile_->name;
    info_.ring_dim            = cc_->GetRingDimension();
    info_.slots               = cp->GetEncodingParams()->GetBatchSize();
    info_.mult_depth          = static_cast<uint32_t>(cc_->GetElementParams()->GetParams().size() - 1);
    info_.scale_bits =
        static_cast<uint32_t>(std::lround(modulus_log2(cc_->GetElementParams()->GetParams()[1]->GetModulus())));
    info_.security_level_bits = 128;  // only reached when verify_context() passed
    info_.has_secret_key      = !public_only;

    if (!public_only)
        self_test();
}

void Engine::self_test() {
    // Proves that the secret key matches the public key and that the evaluation keys work
    // for the exact circuit used by ScoreBatch, before any request is served.
    std::vector<double> v = {0.5, -0.25, 0.125};
    Request req;
    auto cts = encrypt({v});
    req.type                = kScoreBatch;
    req.query_ct            = cts[0];
    req.record_cts          = {cts[0]};
    req.plan.context_digest = info_.context_digest;
    req.plan.query_digest   = Sha256::digest(cts[0]);
    req.plan.expected_count = 1;
    req.plan.metric         = 1;
    req.plan.result_mask    = true;
    std::vector<double> s;
    try {
        s = score(req);
    }
    catch (...) {
        throw EngineError("start-up self test failed (keys do not match)");
    }
    const double expected = 0.25 + 0.0625 + 0.015625;
    if (s.size() != 1 || std::fabs(s[0] - expected) > 1e-6)
        throw EngineError("start-up self test failed (keys do not match)");
}

std::vector<std::string> Engine::encrypt(const std::vector<std::vector<double>>& vectors) {
    if (vectors.empty() || vectors.size() > kMaxBatch)
        throw WorkerError(kErrLimitExceeded, "vector count out of range");
    std::vector<std::string> out;
    out.reserve(vectors.size());
    for (const auto& v : vectors) {
        if (v.empty() || v.size() > info_.slots)
            throw WorkerError(kErrInvalidVector, "vector dimension out of range");
        double norm2 = 0.0;
        for (double x : v) {
            if (!std::isfinite(x))
                throw WorkerError(kErrInvalidVector, "non-finite vector value");
            norm2 += x * x;
        }
        if (!(std::sqrt(norm2) <= kMaxVectorNorm))
            throw WorkerError(kErrInvalidVector, "vector norm out of range");
        uint32_t slots = slots_for_dimension(v.size());
        try {
            Plaintext pt = cc_->MakeCKKSPackedPlaintext(v, 1, 0, nullptr, slots);
            auto ct      = cc_->Encrypt(pk_, pt);
            out.push_back(serialize_binary(ct));
        }
        catch (...) {
            throw WorkerError(kErrEvalFailed, "encryption failed");
        }
    }
    return out;
}

Ciphertext<DCRTPoly> Engine::parse_ciphertext(const std::string& bytes) const {
    Ciphertext<DCRTPoly> ct;
    try {
        std::istringstream is(bytes);
        Serial::Deserialize(ct, is, SerType::BINARY);
        if (is.peek() != std::char_traits<char>::eof())
            throw WorkerError(kErrInvalidCiphertext, "trailing bytes after ciphertext");
    }
    catch (const WorkerError&) {
        throw;
    }
    catch (...) {
        throw WorkerError(kErrInvalidCiphertext, "cannot deserialize ciphertext");
    }
    if (!ct || ct->GetCryptoContext() != cc_ || ct->GetKeyTag() != pk_->GetKeyTag())
        throw WorkerError(kErrInvalidCiphertext, "ciphertext belongs to another context or key");
    if (ct->GetEncodingType() != CKKS_PACKED_ENCODING || ct->NumberCiphertextElements() != 2 ||
        ct->GetLevel() != 0 || ct->GetNoiseScaleDeg() != 1 || ct->GetScalingFactor() != fresh_scaling_factor_)
        throw WorkerError(kErrInvalidCiphertext, "ciphertext is not a fresh CKKS encryption");
    uint32_t slots = ct->GetSlots();
    if (slots < 2 || slots > info_.slots || (slots & (slots - 1)) != 0)
        throw WorkerError(kErrInvalidCiphertext, "ciphertext slot count out of range");
    // Structural checks of the polynomials themselves (all fields above come from the
    // serialized object). They reject malformed input before evaluation; they do not make the
    // decryption oracle safe (SECURITY_MODEL §2.6: chosen ciphertexts can still be scored).
    const auto& ctx_params = cc_->GetElementParams();
    const auto& towers     = ctx_params->GetParams();
    for (const auto& e : ct->GetElements()) {
        if (e.GetRingDimension() != info_.ring_dim || e.GetNumOfElements() != towers.size())
            throw WorkerError(kErrInvalidCiphertext, "ciphertext shape does not match context");
        if (e.GetFormat() != Format::EVALUATION || !e.GetParams() ||
            e.GetParams()->GetCyclotomicOrder() != ctx_params->GetCyclotomicOrder())
            throw WorkerError(kErrInvalidCiphertext, "ciphertext element parameters do not match context");
        const auto& polys = e.GetAllElements();
        for (size_t i = 0; i < polys.size(); i++) {
            const auto& p = polys[i];
            const auto& q = towers[i]->GetModulus();
            if (p.GetFormat() != Format::EVALUATION || !p.GetParams() || p.GetParams()->GetModulus() != q ||
                p.GetParams()->GetRootOfUnity() != towers[i]->GetRootOfUnity() ||
                p.GetParams()->GetCyclotomicOrder() != towers[i]->GetCyclotomicOrder())
                throw WorkerError(kErrInvalidCiphertext, "ciphertext tower parameters do not match context");
            const auto& v = p.GetValues();
            if (v.GetLength() != info_.ring_dim || v.GetModulus() != q)
                throw WorkerError(kErrInvalidCiphertext, "ciphertext tower shape does not match context");
            for (size_t j = 0; j < v.GetLength(); j++) {
                if (v[j] >= q)
                    throw WorkerError(kErrInvalidCiphertext, "ciphertext coefficient is not reduced");
            }
        }
    }
    return ct;
}

const Plaintext& Engine::mask_plaintext(uint32_t slots, uint32_t level) {
    auto key = std::make_pair(slots, level);
    auto it  = masks_.find(key);
    if (it != masks_.end())
        return it->second;
    std::vector<double> mask(slots, 0.0);
    mask[0]       = 1.0;
    Plaintext pt  = cc_->MakeCKKSPackedPlaintext(mask, 1, level, nullptr, slots);
    auto inserted = masks_.emplace(key, pt);
    return inserted.first->second;
}

std::vector<double> Engine::score(const Request& req) {
    if (public_only_ || !sk_)
        throw WorkerError(kErrNotPermitted, "worker has no decryption authority");
    const EvalPlan& plan = req.plan;
    if (plan.metric != 1 && plan.metric != 2)
        throw WorkerError(kErrUnsupportedMetric, "unsupported metric");
    if (plan.context_digest != info_.context_digest)
        throw WorkerError(kErrContextMismatch, "plan is bound to another context");
    if (Sha256::digest(req.query_ct) != plan.query_digest)
        throw WorkerError(kErrQueryDigestMismatch, "query ciphertext does not match plan");
    if (plan.expected_count == 0 || plan.expected_count > kMaxBatch)
        throw WorkerError(kErrLimitExceeded, "batch size out of range");
    if (req.record_cts.size() != plan.expected_count)
        throw WorkerError(kErrCountMismatch, "record count does not match plan");

    auto query           = parse_ciphertext(req.query_ct);
    const uint32_t slots = query->GetSlots();
    std::vector<Ciphertext<DCRTPoly>> records;
    records.reserve(req.record_cts.size());
    for (const auto& bytes : req.record_cts) {
        auto ct = parse_ciphertext(bytes);
        if (ct->GetSlots() != slots)
            throw WorkerError(kErrInvalidCiphertext, "record and query packing differ");
        records.push_back(std::move(ct));
    }

    std::vector<double> scores;
    scores.reserve(records.size());
    for (const auto& rec : records) {
        double value = 0.0;
        try {
            auto ip = cc_->EvalInnerProduct(query, rec, slots);
            if (plan.result_mask) {
                const Plaintext& mask = mask_plaintext(slots, ip->GetLevel());
                ip                    = cc_->EvalMult(ip, mask);
            }
            Plaintext out;
            DecryptResult res = cc_->Decrypt(sk_, ip, &out);
            if (!res.isValid)
                throw WorkerError(kErrEvalFailed, "decryption failed");
            out->SetLength(1);
            value = out->GetRealPackedValue().at(0);
        }
        catch (const WorkerError&) {
            throw;
        }
        catch (...) {
            throw WorkerError(kErrEvalFailed, "evaluation failed");
        }
        if (!std::isfinite(value))
            throw WorkerError(kErrNonFiniteResult, "non-finite score");
        scores.push_back(value);
    }
    return scores;
}

}  // namespace qsec
