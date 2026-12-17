// Post-load confinement of the serving worker (SECURITY_MODEL §4, §7).
//
// After the key directory is loaded the worker needs no filesystem, network or process
// operations: it only reads frames from stdin, computes, and writes frames to stdout. The
// worker then drops those abilities, so a memory-safety bug reachable through ciphertext
// deserialization cannot read the service's files, reach the network or start programs:
//
// - Landlock (Linux >= 5.13 with the LSM enabled): a ruleset that handles every filesystem
//   right of the running ABI (and TCP bind/connect from ABI 4, abstract-socket/signal scoping
//   from ABI 6) with no rule, so no path can be opened, created, removed or executed.
//   Landlock applies to the calling thread and the threads it creates afterwards; the status line
//   reports the thread count at confinement (1 in the locked single-threaded build).
// - seccomp-bpf (always on Linux with seccomp, all threads via TSYNC): network sockets, exec,
//   ptrace and cross-process memory/fd access, every open/create/remove/rename/link/chmod/chown
//   and extended-attribute (ACL) change, signals to other processes (kill/tgkill/sigqueueinfo
//   only towards the worker itself, no tkill/pidfd_send_signal, no F_SETOWN/FIOSETOWN), mounts,
//   namespaces, io_uring, bpf, perf and kernel keyrings fail with EPERM. Foreign syscall ABIs
//   (x32, i386 on x86_64) are killed.
//
// Each layer degrades independently: an unavailable layer is reported on stderr (static text)
// and the worker keeps serving with the other layers and its rlimits.
#pragma once

#include <string>

namespace qsec {

struct ConfinementStatus {
    // ABI version of the applied Landlock ruleset, 0 when unavailable.
    int landlock_abi = 0;
    bool seccomp     = false;
    // Threads in the process when confinement was applied, 0 when unknown.
    int threads = 0;
};

// Apply both layers to the calling process (all threads for seccomp). Never throws.
ConfinementStatus confine_after_load();

// One-line static description for stderr.
std::string describe(const ConfinementStatus& s);

}  // namespace qsec
