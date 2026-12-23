//! The JSON state file behind a client-held freshness anchor: owned by one user (`0600`),
//! replaced atomically, updated under a process mutex and a lock file, and refused when it
//! disappeared after use (starting again from nothing would silently accept a rollback).

use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use sec_protocol::ErrorCode;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{Result, err, internal, io};
use crate::keys::{read_private_file, write_private_file};

const MAX_FILE: u64 = 256 << 20;

/// Content of an anchor file.
pub(crate) trait Anchor: Serialize + DeserializeOwned {
    const FORMAT: &'static str;
    /// Messages of the refusals (`INTEGRITY_VIOLATION`).
    const MISSING: &'static str;
    const MALFORMED: &'static str;
    const UNSUPPORTED: &'static str;

    fn empty() -> Self;
    fn format(&self) -> &str;
}

#[derive(Debug)]
pub(crate) struct AnchorFile<T> {
    path: PathBuf,
    lock_path: PathBuf,
    guard: Mutex<()>,
    content: PhantomData<fn() -> T>,
}

impl<T: Anchor> AnchorFile<T> {
    pub(crate) fn at(path: PathBuf) -> Self {
        let mut l = path.as_os_str().to_owned();
        l.push(".lock");
        AnchorFile {
            path,
            lock_path: PathBuf::from(l),
            guard: Mutex::new(()),
            content: PhantomData,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn enter(&self) -> Result<MutexGuard<'_, ()>> {
        self.guard
            .lock()
            .map_err(|_| internal("freshness lock poisoned"))
    }

    fn load(&self) -> Result<T> {
        if fs_err::symlink_metadata(&self.path).is_err() {
            // A lock file without the anchor file means the anchor was lost.
            if fs_err::symlink_metadata(&self.lock_path).is_ok() {
                return Err(err(ErrorCode::IntegrityViolation, T::MISSING));
            }
            return Ok(T::empty());
        }
        let bytes = read_private_file(&self.path, MAX_FILE)?;
        let f: T = serde_json::from_slice(&bytes)
            .map_err(|_| err(ErrorCode::IntegrityViolation, T::MALFORMED))?;
        if f.format() != T::FORMAT {
            return Err(err(ErrorCode::IntegrityViolation, T::UNSUPPORTED));
        }
        Ok(f)
    }

    /// The current content (the file is replaced atomically, so no file lock is needed).
    pub(crate) fn read(&self) -> Result<T> {
        let _g = self.enter()?;
        self.load()
    }

    /// Run `f` on the loaded content under the process and file locks; persist when it returns
    /// `Ok(true)`.
    pub(crate) fn update(&self, f: impl FnOnce(&mut T) -> Result<bool>) -> Result<()> {
        let _g = self.enter()?;
        if fs_err::symlink_metadata(&self.lock_path).is_err()
            && fs_err::symlink_metadata(&self.path).is_err()
        {
            let text =
                serde_json::to_vec(&T::empty()).map_err(|_| internal("cannot encode freshness"))?;
            if let Err(e) = write_private_file(&self.path, &text, false)
                && e.code != ErrorCode::AlreadyExists
            {
                return Err(e);
            }
        }
        let mut opts = fs_err::OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use fs_err::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock = opts.open(&self.lock_path).map_err(io)?;
        lock.file().lock().map_err(io)?;
        let res = (|| {
            let mut content = self.load()?;
            if f(&mut content)? {
                let bytes = serde_json::to_vec(&content)
                    .map_err(|_| internal("cannot encode freshness"))?;
                write_private_file(&self.path, &bytes, true)?;
            }
            Ok(())
        })();
        let _ = lock.file().unlock();
        res
    }
}
