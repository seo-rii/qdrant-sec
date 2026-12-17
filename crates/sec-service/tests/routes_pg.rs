//! The route suite on PostgreSQL (`SEC_TEST_DATABASE_URL`; `SEC_REQUIRE_PG=1` makes a missing
//! database a failure). Each run uses a fresh database that is dropped afterwards.

mod common;

use std::sync::Arc;

use common::suite::fake_backend;
use common::*;
use sec_ckks::CkksBackend;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_on_postgres() {
    let fake = fake_backend();
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        ckks_backends: vec![fake.clone() as Arc<dyn CkksBackend>],
        ..Options::default()
    })
    .await
    else {
        return;
    };
    common::suite::run(&h, &fake).await;
    h.finish().await;
}
