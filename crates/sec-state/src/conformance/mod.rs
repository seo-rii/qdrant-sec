//! Shared conformance suite for [`StateStore`] implementations (design §5, §12.5).
//!
//! Every case runs against a fresh, empty [`Backend`]. A backend can open several store
//! handles over the same data ([`Backend::open`]), which is how cases simulate a process
//! restart. [`MemStore`] always runs the suite; [`crate::PgStore`] runs it when
//! `SEC_TEST_DATABASE_URL` is set (see [`pg_env`]), each case in its own temporary database.
//!
//! Other crates reuse the suite with [`sec_state_conformance_tests!`](crate::sec_state_conformance_tests),
//! which expands to one `#[test]` per case:
//!
//! ```text
//! sec_state::sec_state_conformance_tests!(sec_state::conformance::mem_factory);
//! ```
//!
//! Cases panic on the first violated invariant; the runner always cleans the backend up and
//! then re-raises the failure.

pub mod cases;
pub mod fixtures;
pub mod pg_env;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;

use crate::{MemStore, StateStore, StoreConfig, StoreResult};

/// Boxed `Send` future.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One empty database under test.
#[async_trait]
pub trait Backend: Send + Sync {
    /// Open a store handle. Calling it again opens a new, independent handle over the same data
    /// (a restarted process).
    async fn open(&self, cfg: StoreConfig) -> StoreResult<Arc<dyn StateStore>>;

    /// Release the backend's resources (e.g. drop the temporary database).
    async fn cleanup(&self) -> Result<(), String>;

    /// Name used in test output.
    fn name(&self) -> &'static str;
}

/// Creates fresh backends, one per case.
#[async_trait]
pub trait BackendFactory: Send + Sync {
    async fn create(&self) -> Result<Arc<dyn Backend>, String>;
}

/// A suite case.
pub type CaseFn = fn(Arc<dyn Backend>) -> BoxFut<'static, ()>;

/// Produces the factory a test runs against, or `None` to skip (after printing the reason).
pub type FactoryFn = fn() -> BoxFut<'static, Option<Arc<dyn BackendFactory>>>;

// ---------------------------------------------------------------------------------------------
// In-memory backend
// ---------------------------------------------------------------------------------------------

/// In-memory backend: every `open` is a new handle over one shared [`MemStore`] state.
pub struct MemBackend {
    store: MemStore,
}

#[async_trait]
impl Backend for MemBackend {
    async fn open(&self, cfg: StoreConfig) -> StoreResult<Arc<dyn StateStore>> {
        Ok(Arc::new(self.store.reopen_with(cfg)))
    }

    async fn cleanup(&self) -> Result<(), String> {
        Ok(())
    }

    fn name(&self) -> &'static str {
        "mem"
    }
}

pub struct MemFactory;

#[async_trait]
impl BackendFactory for MemFactory {
    async fn create(&self) -> Result<Arc<dyn Backend>, String> {
        Ok(Arc::new(MemBackend {
            store: MemStore::default(),
        }))
    }
}

/// [`FactoryFn`] for the in-memory store.
pub fn mem_factory() -> BoxFut<'static, Option<Arc<dyn BackendFactory>>> {
    Box::pin(async { Some(Arc::new(MemFactory) as Arc<dyn BackendFactory>) })
}

// ---------------------------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------------------------

/// Run one case on a fresh backend inside a new multi-threaded runtime. Panics (failing the
/// calling test) if the case fails; always cleans the backend up first.
pub fn run_case_blocking(factory: FactoryFn, name: &str, case: CaseFn) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(run_case(factory, name, case));
}

/// Async form of [`run_case_blocking`] (needs a multi-threaded runtime).
pub async fn run_case(factory: FactoryFn, name: &str, case: CaseFn) {
    let Some(factory) = factory().await else {
        return;
    };
    let backend = factory
        .create()
        .await
        .unwrap_or_else(|e| panic!("{name}: cannot create backend: {e}"));
    let outcome = tokio::spawn(case(Arc::clone(&backend))).await;
    let cleaned = backend.cleanup().await;
    match outcome {
        Ok(()) => {}
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => panic!("{name} [{}]: case task failed: {e}", backend.name()),
    }
    if let Err(e) = cleaned {
        panic!("{name} [{}]: cleanup failed: {e}", backend.name());
    }
}

/// Run every case; returns the number of passed cases or panics listing the failed ones.
pub async fn run_all(factory: FactoryFn) -> usize {
    let mut failed = Vec::new();
    for (name, case) in CASES {
        let r = tokio::spawn(run_case(factory, name, *case)).await;
        if r.is_err() {
            failed.push(*name);
        }
    }
    assert!(failed.is_empty(), "failed conformance cases: {failed:?}");
    CASES.len()
}

/// Every case of the suite, in a fixed order. Expanded from the single case list in
/// [`__sec_state_cases!`](crate::__sec_state_cases).
#[doc(hidden)]
#[macro_export]
macro_rules! __sec_state_case_table {
    ($($case:ident),* $(,)?) => {
        pub const CASES: &[(&str, $crate::conformance::CaseFn)] = &[
            $((stringify!($case), |b| Box::pin($crate::conformance::cases::$case(b))),)*
        ];
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sec_state_case_tests {
    ($factory:path; $($case:ident),* $(,)?) => {
        $(
            #[test]
            fn $case() {
                $crate::conformance::run_case_blocking(
                    $factory,
                    stringify!($case),
                    |b| Box::pin($crate::conformance::cases::$case(b)),
                );
            }
        )*
    };
}

/// The one list of conformance cases.
#[doc(hidden)]
#[macro_export]
macro_rules! __sec_state_cases {
    ($callback:ident ! ( $($args:tt)* )) => {
        $crate::$callback! {
            $($args)*
            collection_lifecycle,
            find_collections_by_name_is_tenant_scoped,
            write_idempotency_and_replay,
            stale_revision_cas,
            batch_validation,
            scans_pinned_to_generation,
            lease_protected_record_gc,
            read_lease_lifecycle,
            nonce_ranges_survive_restart,
            nonce_budget_exhaustion,
            writer_epoch_above_floor,
            durable_nonce_allocator,
            outbox_claims,
            projection_generations,
            delete_lifecycle_and_purge,
            losing_builds_are_droppable,
            genesis_via_staged_chunks,
            genesis_inline_and_retry,
            one_active_session_and_fences,
            abort_rules,
            window_idempotency_and_shape,
            reads_renew_the_session_lease,
            load_window_verifies_against_head,
            search_commit_and_retry,
            commit_validations_leave_no_partial_state,
            staging_rules,
            expired_session_requires_recovery,
            recovery_commit_completes_original,
            expired_session_without_reads_aborts,
            ack_rules_and_bucket_gc,
            exports_pin_and_freeze,
            managed_export_pins_generation,
            export_retries_are_idempotent,
            private_export_retry_needs_the_same_head,
            write_nonces_are_single_use,
            query_reservations,
            tenant_quotas,
            concurrent_commits_one_wins,
            concurrent_writes_no_duplicates,
            collection_ids_are_global,
            recovery_of_windowless_original,
            open_is_idempotent_per_request,
            reopen_after_renewal_keeps_the_grant,
            owner_version_marks_survive_delete_and_gc,
            abandon_unresolved_groups,
            owner_requests_are_single_use,
            history_is_collected_after_retention,
            history_gc_pages_through_a_backlog,
            frozen_collection_stays_frozen_on_expiry,
            stale_export_freeze_is_lifted,
            rotate_manifest_raises_key_epoch,
            gc_listing_pages,
        }
    };
}

crate::__sec_state_cases!(__sec_state_case_table!());

/// Generate one `#[test]` per conformance case against `$factory` (a [`FactoryFn`] path).
#[macro_export]
macro_rules! sec_state_conformance_tests {
    ($factory:path) => {
        $crate::__sec_state_cases!(__sec_state_case_tests!($factory;));
    };
}
