//! Error helpers. Every public error is a [`SecError`] with a stable code and a static,
//! generic message: never plaintext, ciphertext, keys, bucket ids, leaves, roots or the text
//! of a lower-level error (spec §11, §17).

use sec_protocol::{ErrorCode, SecError};

pub type Result<T> = std::result::Result<T, SecError>;

pub(crate) fn integrity(message: &'static str) -> SecError {
    SecError::new(ErrorCode::IntegrityViolation, message)
}

pub(crate) fn invalid(message: &'static str) -> SecError {
    SecError::new(ErrorCode::InvalidArgument, message)
}

pub(crate) fn internal(message: &'static str) -> SecError {
    SecError::new(ErrorCode::Internal, message)
}

/// The journaled operation cannot be replayed by this client: the deterministic replay
/// disagrees with the journal (for example a journal written by a client version whose planner
/// chose other leaves) or the journal does not belong to the checkpoint. Every retry fails the
/// same way, so this is `RECOVERY_REQUIRED` rather than `INTERNAL` (which
/// [`crate::client::recovery_transient`] treats as a local storage or service failure); the
/// owner resolves it with `abandon_unresolved` (RECOVERY §7).
pub(crate) fn unreplayable(message: &'static str) -> SecError {
    SecError::new(ErrorCode::RecoveryRequired, message)
}

pub(crate) fn code(code: ErrorCode, message: &'static str) -> SecError {
    SecError::new(code, message)
}

/// Local file I/O failure of the state directory (`role`: which file and step). The OS
/// error text (which may contain paths) is dropped; its kind is kept as a fixed label so a full
/// disk, a permission problem and a missing file can be told apart (and so can a retry from a
/// recovery). The code stays `INTERNAL`.
pub(crate) fn io_at(role: &'static str) -> impl Fn(std::io::Error) -> SecError {
    move |e| {
        SecError::new(
            ErrorCode::Internal,
            format!(
                "local state storage failed ({role}: {})",
                io_kind_label(e.kind())
            ),
        )
    }
}

/// Fixed label of an I/O error kind (never the OS text).
pub fn io_kind_label(kind: std::io::ErrorKind) -> &'static str {
    use std::io::ErrorKind as K;
    match kind {
        K::NotFound => "not found",
        K::PermissionDenied => "permission denied",
        K::AlreadyExists => "already exists",
        K::StorageFull => "storage full",
        K::ReadOnlyFilesystem => "read-only file system",
        K::QuotaExceeded => "quota exceeded",
        K::WouldBlock => "would block",
        K::Interrupted => "interrupted",
        K::UnexpectedEof => "unexpected end of file",
        K::InvalidInput | K::InvalidData => "invalid data",
        K::IsADirectory => "is a directory",
        K::NotADirectory => "not a directory",
        K::DirectoryNotEmpty => "directory not empty",
        K::Unsupported => "unsupported",
        K::OutOfMemory => "out of memory",
        K::TimedOut => "timed out",
        _ => "other I/O error",
    }
}
