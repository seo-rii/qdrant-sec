//! Child-side hardening applied between `fork` and `exec` of a CKKS worker.
//!
//! This module is the **only** place in the workspace where `unsafe` is allowed (design doc
//! §0): `Command::pre_exec` is an unsafe API, and the hardening itself consists of raw libc
//! calls. Everything here runs in the forked child, so it must stay async-signal-safe: no
//! allocation, no locks, no logging — only syscalls on captured `Copy` values.
#![allow(unsafe_code)]

#[cfg(not(target_os = "linux"))]
use sec_protocol::ErrorCode;
use sec_protocol::SecError;

use crate::pool::ResourceLimits;

/// Installs the `pre_exec` hook. On non-Linux targets spawning is refused (fail closed).
#[cfg(target_os = "linux")]
pub(crate) fn install(
    cmd: &mut tokio::process::Command,
    limits: &ResourceLimits,
) -> Result<(), SecError> {
    let limits = *limits;
    // SAFETY: the closure runs in the child after `fork` and before `exec`. It only calls
    // async-signal-safe syscalls (prctl, setsid, close_range/fcntl, setrlimit, umask), performs
    // no heap allocation (`io::Error::last_os_error` stores the errno inline), takes no locks and
    // reads only the captured `Copy` value `limits`.
    unsafe {
        cmd.pre_exec(move || apply(&limits));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn install(
    _cmd: &mut tokio::process::Command,
    _limits: &ResourceLimits,
) -> Result<(), SecError> {
    Err(SecError::new(
        ErrorCode::Unavailable,
        "ckks worker sandbox is only implemented on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn apply(limits: &ResourceLimits) -> std::io::Result<()> {
    // SAFETY (all calls below): plain syscalls with integer arguments or a pointer to a
    // stack-allocated `rlimit`; see `install`.
    unsafe {
        // No privilege gain through setuid/file capabilities after exec.
        if libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // Own session/process group: terminal signals aimed at the service do not reach the
        // worker mid-request; the pool alone decides when it dies.
        if libc::setsid() < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Inherited descriptors beyond stdio never survive exec. The executable itself is
        // passed as /proc/self/fd/N, which the kernel opens before closing CLOEXEC fds.
        if libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        ) != 0
        {
            for fd in 3..4096 {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        set_limit(libc::RLIMIT_CORE, 0, 0)?;
        set_limit(libc::RLIMIT_FSIZE, 0, 0)?;
        set_limit(libc::RLIMIT_NOFILE, limits.open_files, limits.open_files)?;
        if let Some(bytes) = limits.address_space_bytes {
            set_limit(libc::RLIMIT_AS, bytes, bytes)?;
        }
        if let Some(secs) = limits.cpu_seconds {
            // Soft limit -> SIGXCPU, hard limit one second later -> SIGKILL.
            set_limit(libc::RLIMIT_CPU, secs, secs.saturating_add(1))?;
        }
        libc::umask(0o077);
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type Resource = libc::__rlimit_resource_t;
#[cfg(all(target_os = "linux", not(target_env = "gnu")))]
type Resource = libc::c_int;

#[cfg(target_os = "linux")]
unsafe fn set_limit(resource: Resource, soft: u64, hard: u64) -> std::io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: soft as libc::rlim_t,
        rlim_max: hard as libc::rlim_t,
    };
    // SAFETY: `lim` is a valid, initialized rlimit on the stack.
    if unsafe { libc::setrlimit(resource, &lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
