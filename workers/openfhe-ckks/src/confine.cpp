#include "confine.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <vector>

#if defined(__linux__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace qsec {

#if defined(__linux__)
namespace {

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

bool apply_seccomp() {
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
    for (long nr : deny) {
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 1));
        f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)));
    }
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    sock_fprog prog{};
    prog.len    = static_cast<unsigned short>(f.size());
    prog.filter = f.data();
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return false;
#ifdef SYS_seccomp
    if (::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) == 0)
        return true;
#endif
    return ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) == 0;
}

}  // namespace

ConfinementStatus confine_after_load() {
    ConfinementStatus s;
    s.landlock_abi = apply_landlock();
    s.seccomp      = apply_seccomp();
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
    return out;
}

}  // namespace qsec
