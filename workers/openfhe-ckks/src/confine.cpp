#include "confine.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace qsec {

#if defined(__linux__)
namespace {

// Number of threads in the process (0 when /proc is unreadable). Read before confinement, which
// denies the open.
int count_threads() {
    int fd = ::open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    char buf[4096];
    size_t len = 0;
    for (;;) {
        ssize_t n = ::read(fd, buf + len, sizeof(buf) - 1 - len);
        if (n <= 0)
            break;
        len += static_cast<size_t>(n);
        if (len == sizeof(buf) - 1)
            break;
    }
    ::close(fd);
    buf[len] = '\0';
    const char* p = std::strstr(buf, "\nThreads:");
    if (!p)
        return 0;
    long n = std::strtol(p + std::strlen("\nThreads:"), nullptr, 10);
    return n > 0 && n < 1000000 ? static_cast<int>(n) : 0;
}

// ---- Landlock ---------------------------------------------------------------------------------

// Defined locally so the worker builds against older kernel headers; the kernel reports which
// ABI it supports and only rights of that ABI are requested.
struct RulesetAttr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

const uint32_t kLandlockCreateRulesetVersion = 1u << 0;

int apply_landlock() {
#if defined(SYS_landlock_create_ruleset) && defined(SYS_landlock_restrict_self)
    long abi = ::syscall(SYS_landlock_create_ruleset, nullptr, 0, kLandlockCreateRulesetVersion);
    if (abi < 1)
        return 0;
    RulesetAttr attr{};
    // ABI 1: EXECUTE .. MAKE_SYM (bits 0-12); 2: REFER (13); 3: TRUNCATE (14); 5: IOCTL_DEV (15).
    attr.handled_access_fs = (1ull << 13) - 1;
    if (abi >= 2)
        attr.handled_access_fs |= 1ull << 13;
    if (abi >= 3)
        attr.handled_access_fs |= 1ull << 14;
    if (abi >= 5)
        attr.handled_access_fs |= 1ull << 15;
    size_t size = sizeof(uint64_t);
    if (abi >= 4) {
        attr.handled_access_net = (1ull << 0) | (1ull << 1);  // BIND_TCP | CONNECT_TCP
        size                    = 2 * sizeof(uint64_t);
    }
    if (abi >= 6) {
        attr.scoped = (1ull << 0) | (1ull << 1);  // ABSTRACT_UNIX_SOCKET | SIGNAL
        size        = sizeof(RulesetAttr);
    }
    long fd = ::syscall(SYS_landlock_create_ruleset, &attr, size, 0u);
    if (fd < 0)
        return 0;
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        ::close(static_cast<int>(fd));
        return 0;
    }
    long rc = ::syscall(SYS_landlock_restrict_self, static_cast<int>(fd), 0u);
    ::close(static_cast<int>(fd));
    return rc == 0 ? static_cast<int>(abi) : 0;
#else
    return 0;
#endif
}

// ---- seccomp ----------------------------------------------------------------------------------

#if defined(__x86_64__)
const uint32_t kAuditArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
const uint32_t kAuditArch = AUDIT_ARCH_AARCH64;
#else
const uint32_t kAuditArch = 0;
#endif

// Syscalls of the common table (identical on x86_64 and aarch64) that older headers lack.
const long kNrFchmodat2     = 452;  // Linux 6.6
const long kNrSetxattrat    = 463;  // Linux 6.13
const long kNrRemovexattrat = 466;  // Linux 6.13

std::vector<long> denied_syscalls() {
    std::vector<long> v;
#define QSEC_DENY(name) v.push_back(SYS_##name)
    // Network.
#ifdef SYS_socket
    QSEC_DENY(socket);
#endif
#ifdef SYS_socketpair
    QSEC_DENY(socketpair);
#endif
#ifdef SYS_connect
    QSEC_DENY(connect);
#endif
#ifdef SYS_bind
    QSEC_DENY(bind);
#endif
#ifdef SYS_listen
    QSEC_DENY(listen);
#endif
#ifdef SYS_accept
    QSEC_DENY(accept);
#endif
#ifdef SYS_accept4
    QSEC_DENY(accept4);
#endif
    // Programs, debugging, other processes' memory and descriptors.
#ifdef SYS_execve
    QSEC_DENY(execve);
#endif
#ifdef SYS_execveat
    QSEC_DENY(execveat);
#endif
#ifdef SYS_ptrace
    QSEC_DENY(ptrace);
#endif
#ifdef SYS_process_vm_readv
    QSEC_DENY(process_vm_readv);
#endif
#ifdef SYS_process_vm_writev
    QSEC_DENY(process_vm_writev);
#endif
#ifdef SYS_pidfd_open
    QSEC_DENY(pidfd_open);
#endif
#ifdef SYS_pidfd_getfd
    QSEC_DENY(pidfd_getfd);
#endif
#ifdef SYS_kcmp
    QSEC_DENY(kcmp);
#endif
    // Signals to other processes. kill, tgkill and the sigqueueinfo calls are allowed only towards
    // the worker itself (signal_self_only below); these two have no such use.
#ifdef SYS_tkill
    QSEC_DENY(tkill);
#endif
#ifdef SYS_pidfd_send_signal
    QSEC_DENY(pidfd_send_signal);
#endif
    // Filesystem: nothing is opened, created, removed, renamed or re-permissioned after load.
#ifdef SYS_open
    QSEC_DENY(open);
#endif
#ifdef SYS_openat
    QSEC_DENY(openat);
#endif
#ifdef SYS_openat2
    QSEC_DENY(openat2);
#endif
#ifdef SYS_creat
    QSEC_DENY(creat);
#endif
#ifdef SYS_open_by_handle_at
    QSEC_DENY(open_by_handle_at);
#endif
#ifdef SYS_name_to_handle_at
    QSEC_DENY(name_to_handle_at);
#endif
#ifdef SYS_unlink
    QSEC_DENY(unlink);
#endif
#ifdef SYS_unlinkat
    QSEC_DENY(unlinkat);
#endif
#ifdef SYS_rename
    QSEC_DENY(rename);
#endif
#ifdef SYS_renameat
    QSEC_DENY(renameat);
#endif
#ifdef SYS_renameat2
    QSEC_DENY(renameat2);
#endif
#ifdef SYS_link
    QSEC_DENY(link);
#endif
#ifdef SYS_linkat
    QSEC_DENY(linkat);
#endif
#ifdef SYS_symlink
    QSEC_DENY(symlink);
#endif
#ifdef SYS_symlinkat
    QSEC_DENY(symlinkat);
#endif
#ifdef SYS_mkdir
    QSEC_DENY(mkdir);
#endif
#ifdef SYS_mkdirat
    QSEC_DENY(mkdirat);
#endif
#ifdef SYS_rmdir
    QSEC_DENY(rmdir);
#endif
#ifdef SYS_mknod
    QSEC_DENY(mknod);
#endif
#ifdef SYS_mknodat
    QSEC_DENY(mknodat);
#endif
#ifdef SYS_chmod
    QSEC_DENY(chmod);
#endif
#ifdef SYS_fchmod
    QSEC_DENY(fchmod);
#endif
#ifdef SYS_fchmodat
    QSEC_DENY(fchmodat);
#endif
#ifdef SYS_chown
    QSEC_DENY(chown);
#endif
#ifdef SYS_fchown
    QSEC_DENY(fchown);
#endif
#ifdef SYS_lchown
    QSEC_DENY(lchown);
#endif
#ifdef SYS_fchownat
    QSEC_DENY(fchownat);
#endif
    // Landlock has no right for permission or extended-attribute changes, and the worker runs as
    // the owner of the service's files: a POSIX ACL (`system.posix_acl_access`) re-permissions a
    // file as well as chmod does.
#ifdef SYS_setxattr
    QSEC_DENY(setxattr);
#endif
#ifdef SYS_lsetxattr
    QSEC_DENY(lsetxattr);
#endif
#ifdef SYS_fsetxattr
    QSEC_DENY(fsetxattr);
#endif
#ifdef SYS_removexattr
    QSEC_DENY(removexattr);
#endif
#ifdef SYS_lremovexattr
    QSEC_DENY(lremovexattr);
#endif
#ifdef SYS_fremovexattr
    QSEC_DENY(fremovexattr);
#endif
    // Newer than some kernel headers; numbers of the common syscall table (x86_64 and aarch64).
    v.push_back(kNrFchmodat2);
    v.push_back(kNrSetxattrat);
    v.push_back(kNrRemovexattrat);
#ifdef SYS_truncate
    QSEC_DENY(truncate);
#endif
#ifdef SYS_memfd_create
    QSEC_DENY(memfd_create);
#endif
    // System state.
#ifdef SYS_mount
    QSEC_DENY(mount);
#endif
#ifdef SYS_umount2
    QSEC_DENY(umount2);
#endif
#ifdef SYS_pivot_root
    QSEC_DENY(pivot_root);
#endif
#ifdef SYS_chroot
    QSEC_DENY(chroot);
#endif
#ifdef SYS_unshare
    QSEC_DENY(unshare);
#endif
#ifdef SYS_setns
    QSEC_DENY(setns);
#endif
#ifdef SYS_keyctl
    QSEC_DENY(keyctl);
#endif
#ifdef SYS_add_key
    QSEC_DENY(add_key);
#endif
#ifdef SYS_request_key
    QSEC_DENY(request_key);
#endif
#ifdef SYS_bpf
    QSEC_DENY(bpf);
#endif
#ifdef SYS_perf_event_open
    QSEC_DENY(perf_event_open);
#endif
#ifdef SYS_userfaultfd
    QSEC_DENY(userfaultfd);
#endif
#ifdef SYS_io_uring_setup
    QSEC_DENY(io_uring_setup);
#endif
#ifdef SYS_io_uring_enter
    QSEC_DENY(io_uring_enter);
#endif
#ifdef SYS_io_uring_register
    QSEC_DENY(io_uring_register);
#endif
#ifdef SYS_personality
    QSEC_DENY(personality);
#endif
#undef QSEC_DENY
    return v;
}

std::vector<long> signal_self_only() {
    std::vector<long> v;
#ifdef SYS_kill
    v.push_back(SYS_kill);
#endif
#ifdef SYS_tgkill
    v.push_back(SYS_tgkill);
#endif
#ifdef SYS_rt_sigqueueinfo
    v.push_back(SYS_rt_sigqueueinfo);
#endif
#ifdef SYS_rt_tgsigqueueinfo
    v.push_back(SYS_rt_tgsigqueueinfo);
#endif
    return v;
}

// Offset of the low 32 bits of syscall argument `i` in struct seccomp_data.
uint32_t arg_low(unsigned i) {
    uint32_t off = static_cast<uint32_t>(offsetof(struct seccomp_data, args) + i * sizeof(uint64_t));
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    off += sizeof(uint32_t);
#endif
    return off;
}

bool apply_seccomp(int threads) {
    if (kAuditArch == 0)
        return false;
    const std::vector<long> deny = denied_syscalls();
    std::vector<sock_filter> f;
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kAuditArch, 1, 0));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
#if defined(__x86_64__)
    // x32 syscall numbers (bit 30) would bypass the table below.
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
#endif
    const uint32_t kDeny = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
    for (long nr : deny) {
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 1));
        f.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
    }
    // Signals: kill, tgkill and rt_(tg)sigqueueinfo take the target thread group as their first
    // argument; only the worker's own (abort, raise) is allowed. The kernel reads pid_t from the
    // low 32 bits of the register. Every block leaves the syscall number in the accumulator when
    // the syscall does not match.
    const uint32_t self = static_cast<uint32_t>(::getpid());
    for (long nr : signal_self_only()) {
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 4));
        f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_low(0)));
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self, 0, 1));
        f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        f.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
    }
    // A descriptor owner receives SIGIO/SIGURG from the kernel: setting it would signal another
    // process. fcntl and ioctl are otherwise allowed.
#if defined(SYS_fcntl) && defined(SYS_ioctl)
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(SYS_fcntl), 0, 5));
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_low(1)));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_SETOWN, 2, 0));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_SETOWN_EX, 1, 0));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(SYS_ioctl), 0, 5));
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_low(1)));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FIOSETOWN, 2, 0));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIOCSPGRP, 1, 0));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
#endif
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    sock_fprog prog{};
    prog.len    = static_cast<unsigned short>(f.size());
    prog.filter = f.data();
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return false;
#ifdef SYS_seccomp
    long rc = ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (rc == 0)
        return true;
    // A thread that could not be synchronised (rc > 0) or a rejected filter: report the layer as
    // unavailable rather than confine only the calling thread.
    if (rc > 0 || errno != ENOSYS)
        return false;
#endif
    // Kernels before 3.17 have neither seccomp(2) nor TSYNC: this covers the calling thread only.
    if (threads != 1)
        return false;
    return ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) == 0;
}

}  // namespace

ConfinementStatus confine_after_load() {
    ConfinementStatus s;
    s.threads      = count_threads();
    s.landlock_abi = apply_landlock();
    s.seccomp      = apply_seccomp(s.threads);
    return s;
}

#else

ConfinementStatus confine_after_load() {
    return ConfinementStatus{};
}

#endif

std::string describe(const ConfinementStatus& s) {
    std::string out = "confinement: landlock=";
    out += s.landlock_abi > 0 ? "abi-" + std::to_string(s.landlock_abi) : std::string("unavailable");
    out += " seccomp=";
    out += s.seccomp ? "on" : "unavailable";
    // Landlock covers the calling thread and threads it creates later, not threads that already
    // existed (an OpenMP build): then only seccomp (TSYNC) is process-wide.
    out += " threads=";
    out += s.threads > 0 ? std::to_string(s.threads) : std::string("unknown");
    return out;
}

}  // namespace qsec
