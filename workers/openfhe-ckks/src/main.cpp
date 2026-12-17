// qdrant-sec OpenFHE CKKS worker.
//
//   openfhe-ckks-worker keygen --profile <name> --key-dir <dir>
//   openfhe-ckks-worker serve  --key-dir <dir> [--public-only] [--max-frame-bytes N]
//   openfhe-ckks-worker digest --key-dir <dir>
//   openfhe-ckks-worker confinement-selftest
//
// `serve` speaks the framed protocol of design doc §13 on stdin/stdout and writes nothing else
// to stdout (the original stdout is moved to a private descriptor and fd 1 is redirected to
// stderr so that stray library output can never corrupt a frame). Diagnostics on stderr are
// short static strings: never key material, plaintext, ciphertext or raw OpenFHE errors.
//
// After the key directory is loaded, `serve` confines itself (confine.hpp): no filesystem,
// network, exec or cross-process access for the rest of its life.
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <new>
#include <string>
#include <vector>

#include "confine.hpp"
#include "engine.hpp"
#include "protocol.hpp"

#ifndef QSEC_WORKER_VERSION
#define QSEC_WORKER_VERSION "1.0.0"
#endif
#ifndef QSEC_OPENFHE_COMMIT
#define QSEC_OPENFHE_COMMIT "unknown"
#endif

namespace {

using namespace qsec;

const int kExitUsage = 64;
const int kExitFatal = 2;

void usage() {
    std::fputs(
        "usage:\n"
        "  openfhe-ckks-worker keygen --profile <name> --key-dir <dir>\n"
        "  openfhe-ckks-worker serve --key-dir <dir> [--public-only] [--max-frame-bytes N]\n"
        "  openfhe-ckks-worker digest --key-dir <dir>\n"
        "  openfhe-ckks-worker confinement-selftest\n"
        "profiles: ckks-v2-n16384-d2-s50, ckks-v2-n8192-d2-s50\n",
        stderr);
}

void fatal(const char* what) {
    std::fprintf(stderr, "openfhe-ckks-worker: %s\n", what);
}

enum class ReadResult { kOk, kEof, kError };

ReadResult read_exact(int fd, char* buf, size_t n, bool allow_eof_at_start) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::read(fd, buf + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r == 0)
            return (got == 0 && allow_eof_at_start) ? ReadResult::kEof : ReadResult::kError;
        if (r < 0)
            return ReadResult::kError;
        got += static_cast<size_t>(r);
    }
    return ReadResult::kOk;
}

bool write_all(int fd, const char* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = ::write(fd, buf + off, n - off);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return false;
        off += static_cast<size_t>(w);
    }
    return true;
}

bool write_frame(int fd, const std::string& payload) {
    uint32_t len = static_cast<uint32_t>(payload.size());
    char hdr[4]  = {static_cast<char>(len >> 24), static_cast<char>(len >> 16), static_cast<char>(len >> 8),
                    static_cast<char>(len)};
    return write_all(fd, hdr, 4) && write_all(fd, payload.data(), payload.size());
}

std::string build_id() {
    return std::string("qdrant-sec-openfhe-ckks-worker/") + QSEC_WORKER_VERSION;
}

std::string openfhe_version() {
    return GetOPENFHEVersion() + "+" + QSEC_OPENFHE_COMMIT;
}

std::string handle(Engine& engine, const std::string& payload, bool& shutdown) {
    uint8_t type = 0;
    Request req;
    try {
        req  = decode_request(payload, engine.info().slots);
        type = req.type;
    }
    catch (const DecodeError&) {
        // Echo the type byte when it could be read so the client can correlate the error.
        if (payload.size() > 4 + std::strlen(kFrameDomain))
            type = static_cast<uint8_t>(payload[4 + std::strlen(kFrameDomain)]);
        return encode_error(type, kErrMalformedFrame);
    }
    catch (const std::bad_alloc&) {
        return encode_error(type, kErrLimitExceeded);
    }
    catch (...) {
        return encode_error(type, kErrMalformedFrame);
    }
    try {
        switch (req.type) {
            case kHello:
                if (req.protocol_version != kProtocolVersion)
                    return encode_error(kHello, kErrProtocolVersion);
                return encode_hello(kProtocolVersion, build_id(), openfhe_version());
            case kContextInfo:
                return encode_context_info(engine.info());
            case kExportPublic:
                return encode_export_public(engine.crypto_context_bytes(), engine.public_key_bytes());
            case kEncrypt:
                return encode_ciphertexts(engine.encrypt(req.vectors));
            case kScoreBatch:
                return encode_scores(engine.score(req));
            case kShutdown:
                shutdown = true;
                return encode_shutdown();
            default:
                return encode_error(req.type, kErrUnsupportedMessage);
        }
    }
    catch (const WorkerError& e) {
        return encode_error(type, e.code);
    }
    catch (const std::bad_alloc&) {
        return encode_error(type, kErrLimitExceeded);
    }
    catch (...) {
        return encode_error(type, kErrInternal);
    }
}

int serve(const std::string& key_dir, bool public_only, uint32_t max_frame) {
    // Move the protocol stream off fd 1, then point fd 1 at stderr.
    int out_fd = ::fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (out_fd < 0 || ::dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        fatal("cannot set up protocol stream");
        return kExitFatal;
    }
    std::ios::sync_with_stdio(true);

    Engine engine;
    try {
        engine.load(key_dir, public_only);
    }
    catch (const EngineError& e) {
        fatal(e.what());
        return kExitFatal;
    }
    catch (...) {
        fatal("cannot load key directory");
        return kExitFatal;
    }
    // Everything the worker needs from the filesystem is in memory now.
    fatal(describe(confine_after_load()).c_str());

    std::string payload;
    for (;;) {
        char hdr[4];
        ReadResult r = read_exact(STDIN_FILENO, hdr, 4, true);
        if (r == ReadResult::kEof)
            return 0;
        if (r == ReadResult::kError) {
            fatal("truncated frame header");
            return 1;
        }
        uint32_t len = (static_cast<uint32_t>(static_cast<uint8_t>(hdr[0])) << 24) |
                       (static_cast<uint32_t>(static_cast<uint8_t>(hdr[1])) << 16) |
                       (static_cast<uint32_t>(static_cast<uint8_t>(hdr[2])) << 8) |
                       static_cast<uint32_t>(static_cast<uint8_t>(hdr[3]));
        if (len > max_frame) {
            // The stream cannot be resynchronised without reading the oversized payload.
            write_frame(out_fd, encode_error(0, kErrFrameTooLarge));
            fatal("frame exceeds --max-frame-bytes");
            return 1;
        }
        try {
            payload.assign(len, '\0');
        }
        catch (const std::bad_alloc&) {
            write_frame(out_fd, encode_error(0, kErrLimitExceeded));
            return 1;
        }
        if (len > 0 && read_exact(STDIN_FILENO, &payload[0], len, false) != ReadResult::kOk) {
            fatal("truncated frame payload");
            return 1;
        }
        bool shutdown        = false;
        std::string response = handle(engine, payload, shutdown);
        if (response.size() > max_frame)
            response = encode_error(static_cast<uint8_t>(response[4 + std::strlen(kFrameDomain)]), kErrLimitExceeded);
        if (!write_frame(out_fd, response))
            return 1;
        if (shutdown)
            return 0;
    }
}

bool parse_u32(const char* s, uint32_t& out) {
    if (!s || !*s)
        return false;
    char* end   = nullptr;
    errno       = 0;
    unsigned long long v = std::strtoull(s, &end, 10);
    if (errno != 0 || *end != '\0' || v > 0xFFFFFFFFull)
        return false;
    out = static_cast<uint32_t>(v);
    return true;
}

}  // namespace

// Apply the serving confinement, then try what it must prevent. Prints one line per probe
// (`<probe>=denied|allowed`), the layers and `signal_self=ok|failed` (the worker may still signal
// itself, e.g. abort); exit status 0 only when every probe was denied and self-signals work.
int confinement_selftest() {
    // Targets made before confinement: an unlinked file of our own (re-permissioning probes) and a
    // child process (signal probes) that exits when the pipe closes.
    char tmpl[] = "/tmp/qsec-confine-XXXXXX";
    int file    = ::mkstemp(tmpl);
    if (file >= 0)
        ::unlink(tmpl);
    const std::string file_path = "/proc/self/fd/" + std::to_string(file);
    int pipefd[2]               = {-1, -1};
    pid_t child                 = -1;
    if (::pipe2(pipefd, O_CLOEXEC) == 0) {
        std::fflush(stdout);
        child = ::fork();
        if (child == 0) {
            ::close(pipefd[1]);
            char c;
            while (::read(pipefd[0], &c, 1) < 0 && errno == EINTR) {
            }
            ::_exit(0);
        }
        ::close(pipefd[0]);
    }
    if (file < 0 || child < 0) {
        std::printf("cannot prepare probe targets\n");
        return 1;
    }

    ConfinementStatus cs = confine_after_load();
    std::printf("%s\n", describe(cs).c_str());
    bool all_denied = true;
    auto report     = [&](const char* probe, bool denied) {
        std::printf("%s=%s\n", probe, denied ? "denied" : "allowed");
        all_denied = all_denied && denied;
    };
    // fchmodat2 (Linux 6.6, same number on x86_64 and aarch64); ENOSYS on older kernels.
    report("chmod", ::syscall(452, AT_FDCWD, file_path.c_str(), 0644, 0) != 0);
    report("setxattr", ::setxattr(file_path.c_str(), "user.qsec-probe", "1", 1, 0) != 0);
    report("fsetxattr", ::fsetxattr(file, "user.qsec-probe", "1", 1, 0) != 0);
    report("signal_other", ::kill(child, 0) != 0);
    report("tgkill_other", ::syscall(SYS_tgkill, child, child, 0) != 0);
    report("fcntl_setown", ::fcntl(file, F_SETOWN, child) != 0);
    bool self_ok = ::kill(::getpid(), 0) == 0 &&
                   ::syscall(SYS_tgkill, ::getpid(), ::syscall(SYS_gettid), 0) == 0;
    std::printf("signal_self=%s\n", self_ok ? "ok" : "failed");
    ::close(pipefd[1]);
    int status = 0;
    while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }
    ::close(file);
    int fd = ::open("/etc/hostname", O_RDONLY | O_CLOEXEC);
    report("open", fd < 0);
    if (fd >= 0)
        ::close(fd);
    int dirfd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    report("opendir", dirfd < 0);
    if (dirfd >= 0)
        ::close(dirfd);
    int sock = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    report("socket", sock < 0);
    if (sock >= 0)
        ::close(sock);
    int unix_sock = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    report("unix_socket", unix_sock < 0);
    if (unix_sock >= 0)
        ::close(unix_sock);
    char* const args[] = {const_cast<char*>("/bin/true"), nullptr};
    char* const env[]  = {nullptr};
    ::execve("/bin/true", args, env);  // returns only on failure
    report("exec", true);
    std::fflush(stdout);
    return all_denied && self_ok ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return kExitUsage;
    }
    const std::string cmd = argv[1];
    if (cmd == "confinement-selftest" && argc == 2)
        return confinement_selftest();
    std::string key_dir, profile;
    bool public_only   = false;
    uint32_t max_frame = kDefaultMaxFrame;
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--key-dir" && i + 1 < argc) {
            key_dir = argv[++i];
        }
        else if (a == "--profile" && i + 1 < argc && cmd == "keygen") {
            profile = argv[++i];
        }
        else if (a == "--public-only" && cmd == "serve") {
            public_only = true;
        }
        else if (a == "--max-frame-bytes" && i + 1 < argc && cmd == "serve") {
            if (!parse_u32(argv[++i], max_frame) || max_frame < 1024 || max_frame > (1u << 30)) {
                fatal("--max-frame-bytes must be in [1024, 1073741824]");
                return kExitUsage;
            }
        }
        else {
            usage();
            return kExitUsage;
        }
    }
    if (key_dir.empty()) {
        usage();
        return kExitUsage;
    }

    if (cmd == "serve")
        return serve(key_dir, public_only, max_frame);

    if (cmd == "keygen") {
        const ProfileSpec* spec = find_profile(profile);
        if (!spec) {
            fatal("unknown or missing --profile");
            return kExitUsage;
        }
        try {
            Digest32 d = Engine::keygen(*spec, key_dir);
            // Re-load from disk exactly as `serve` will, including the start-up self test.
            Engine check;
            check.load(key_dir, false);
            if (check.info().context_digest != d) {
                fatal("generated key directory does not verify");
                return kExitFatal;
            }
            std::printf("%s\n", b64url_nopad(d.data(), d.size()).c_str());
            return 0;
        }
        catch (const EngineError& e) {
            fatal(e.what());
            return kExitFatal;
        }
        catch (...) {
            fatal("key generation failed");
            return kExitFatal;
        }
    }

    if (cmd == "digest") {
        try {
            Engine engine;
            engine.load(key_dir, true);
            const Digest32& d = engine.info().context_digest;
            std::printf("%s\n", b64url_nopad(d.data(), d.size()).c_str());
            return 0;
        }
        catch (const EngineError& e) {
            fatal(e.what());
            return kExitFatal;
        }
        catch (...) {
            fatal("cannot load key directory");
            return kExitFatal;
        }
    }

    usage();
    return kExitUsage;
}
