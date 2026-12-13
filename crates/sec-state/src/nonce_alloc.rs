//! Durable [`NonceAllocator`] backed by a [`StateStore`] (design §3, §14; spec §17).
//!
//! Each allocator instance is one *writer*: on its first allocation for a key it registers a
//! new writer epoch in the store (strictly increasing, durable), and every lease it hands out
//! is a range reserved in the store before use. A restarted process builds a new allocator and
//! therefore a new writer epoch, so no `(writer_epoch, counter)` pair is ever reused, and the
//! per-key usage limit is enforced durably across all writers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sec_crypto::nonce::{NonceAllocator, NonceLease};
use sec_protocol::SecError;
use sec_protocol::ids::{KeyEpoch, KeyId};
use tokio::runtime::{Handle, RuntimeFlavor};

use crate::StateStore;

/// Synchronous adapter over the async store. `allocate` blocks the calling thread while the
/// reservation transaction runs, so it must be called either outside any Tokio runtime or from
/// a multi-threaded runtime (it uses `block_in_place`); calling it from a current-thread
/// runtime fails with `Internal` instead of deadlocking.
pub struct DurableNonceAllocator {
    store: Arc<dyn StateStore>,
    handle: Handle,
    writers: Mutex<HashMap<(KeyId, KeyEpoch), u32>>,
}

impl std::fmt::Debug for DurableNonceAllocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DurableNonceAllocator")
            .finish_non_exhaustive()
    }
}

impl DurableNonceAllocator {
    /// `handle` drives the store's I/O when `allocate` is called outside a runtime.
    pub fn new(store: Arc<dyn StateStore>, handle: Handle) -> Self {
        DurableNonceAllocator {
            store,
            handle,
            writers: Mutex::new(HashMap::new()),
        }
    }

    /// Async allocation (preferred inside async code).
    pub async fn allocate_async(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        count: u64,
    ) -> Result<NonceLease, SecError> {
        let known = self
            .writers
            .lock()
            .map_err(|_| SecError::internal())?
            .get(&(key_id.clone(), key_epoch))
            .copied();
        let writer = match known {
            Some(w) => w,
            None => {
                let w = self.store.register_writer(key_id, key_epoch).await?;
                self.writers
                    .lock()
                    .map_err(|_| SecError::internal())?
                    .insert((key_id.clone(), key_epoch), w);
                w
            }
        };
        self.store
            .reserve_nonces(key_id, key_epoch, writer, count)
            .await
    }

    /// Writer epoch this instance registered for a key, if any.
    pub fn writer_epoch(&self, key_id: &KeyId, key_epoch: KeyEpoch) -> Option<u32> {
        self.writers
            .lock()
            .ok()?
            .get(&(key_id.clone(), key_epoch))
            .copied()
    }
}

impl NonceAllocator for DurableNonceAllocator {
    fn allocate(
        &self,
        key_id: &KeyId,
        key_epoch: KeyEpoch,
        count: u64,
    ) -> Result<NonceLease, SecError> {
        let fut = self.allocate_async(key_id, key_epoch, count);
        match Handle::try_current() {
            Ok(h) if h.runtime_flavor() == RuntimeFlavor::CurrentThread => {
                tracing::error!("durable nonce allocation needs a multi-threaded runtime");
                Err(SecError::internal())
            }
            Ok(h) => tokio::task::block_in_place(|| h.block_on(fut)),
            Err(_) => self.handle.block_on(fut),
        }
    }
}
