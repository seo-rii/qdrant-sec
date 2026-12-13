//! Private ANN end to end through the SDK (HttpPrivateTransport over the service's private
//! routes): create, bulk build, searches with payloads, reopen from the state directory,
//! head checks. MemStore always; PgStore when configured.

mod common;

use common::private::*;
use common::*;
use sec_client::ErrorCode;
use sec_client::private::PrivateRecovery;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_ids_visible_mem() {
    let h = Harness::start(Options::default()).await.expect("harness");
    private_flow(&h, false).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_ids_hidden_mem() {
    let h = Harness::start(Options::default()).await.expect("harness");
    private_flow(&h, true).await;
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_ids_visible_pg() {
    let Some(h) = Harness::start(Options {
        store: StoreChoice::Pg,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    private_flow(&h, false).await;
    h.finish().await;
}

async fn private_flow(h: &Harness, ids_hidden: bool) {
    let f = PrivateFixture::new(ids_hidden);
    let client = h.client();
    let mut pc = f.create_and_build(client.clone(), 60_000).await;
    assert!(!pc.recovery_pending());
    assert_eq!(pc.access_revision(), Some(1));
    assert_eq!(server_revision(&client, &f.collection_id).await, 1);
    pc.check_head(None).await.expect("head matches");

    // Bulk build happens once.
    let e = pc.bulk_build(f.records()).await.expect_err("second build");
    assert_eq!(e.code, ErrorCode::AlreadyExists);

    // A stored vector finds itself first; payloads decrypt to the stored plaintext.
    for (n, i) in [0usize, 7, 13, 23].into_iter().enumerate() {
        let hits = pc.search(&f.vector(i), 3).await.expect("search");
        assert_eq!(hits.len(), 3);
        let id = &f.data[i].0;
        assert_eq!(hits[0].logical_id.as_str(), id);
        assert!((hits[0].score - 1.0).abs() < 1e-4, "{}", hits[0].score);
        assert_eq!(hits[0].payload.as_deref(), Some(payload_of(id).as_slice()));
        for hit in &hits {
            assert_eq!(
                hit.payload.as_deref(),
                Some(payload_of(hit.logical_id.as_str()).as_slice())
            );
        }
        // Every search is one committed access.
        assert_eq!(pc.access_revision(), Some(2 + n as u64));
    }
    assert_eq!(server_revision(&client, &f.collection_id).await, 5);
    // Search quality on an unseen query: the top hit is the brute-force best.
    let q = vectors(1, DIM as usize, 4242).remove(0);
    let hits = pc.search(&q, 5).await.expect("search");
    let truth = brute_top_k(&f.data, &q, 5);
    assert_eq!(hits[0].logical_id.as_str(), truth[0]);
    let overlap = hits
        .iter()
        .filter(|h| truth.contains(&h.logical_id.to_string()))
        .count();
    assert!(overlap >= 4, "recall@5 {overlap}/5");
    assert_eq!(
        pc.search(&q, 0).await.expect_err("k=0").code,
        ErrorCode::InvalidArgument
    );
    drop(pc);

    // A new instance on the same directory resumes cleanly and keeps searching.
    let dir = f.state_dir("main");
    let mut pc = f
        .open(h, &h.base, Default::default(), &dir, 60_000)
        .await
        .expect("reopen");
    assert_eq!(pc.take_recovered(), None);
    assert_eq!(pc.access_revision(), Some(6));
    let hits = pc
        .search(&f.vector(5), 1)
        .await
        .expect("search after reopen");
    assert_eq!(hits[0].logical_id.as_str(), f.data[5].0);
    assert!(matches!(pc.recover().await, Ok(PrivateRecovery::Clean)));

    // Another owner key cannot open the collection.
    let other = PrivateFixture::new(ids_hidden);
    let e = sec_client::PrivateCollection::open(
        h.client(),
        other.keys.clone(),
        f.collection_id,
        f.config(&f.state_dir("other"), 60_000),
    )
    .await
    .expect_err("foreign owner");
    assert!(
        matches!(
            e.code,
            ErrorCode::SignatureInvalid | ErrorCode::PermissionDenied
        ),
        "{e:?}"
    );

    client
        .delete_collection(
            &f.collection_id,
            &sec_client::new_request_id("drop").expect("rid"),
        )
        .await
        .expect("drop");
}
