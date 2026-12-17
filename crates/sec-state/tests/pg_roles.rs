//! Least-privilege database role (RECOVERY.md §11.4): once the schema is migrated by its
//! owner, the service runs with a role that has only DML rights on the tables.
//!
//! Needs `SEC_TEST_DATABASE_URL`; prints `skipped: <reason>` without it, and fails instead when
//! `SEC_REQUIRE_PG=1`.

use std::sync::Arc;

use sec_state::conformance::fixtures::*;
use sec_state::conformance::pg_env::{PgBackend, admin_config};
use sec_state::{PgStore, StateStore, StoreConfig};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_runs_with_a_dml_only_role() {
    let Some(admin) = admin_config().await else {
        return;
    };
    let backend = Arc::new(PgBackend::create(admin).await.expect("create database"));
    let role = format!("sec_state_rt_{}", uuid::Uuid::new_v4().simple());
    let outcome = tokio::spawn({
        let backend = Arc::clone(&backend);
        let role = role.clone();
        async move {
            // The owner (the admin connection) applies the schema.
            drop(
                backend
                    .open_pg(StoreConfig::default())
                    .await
                    .expect("migrate"),
            );
            let c = backend.client().await.expect("client");
            let db = backend.database_name();
            c.batch_execute(&format!(
                "CREATE ROLE \"{role}\" LOGIN;
                 REVOKE CREATE ON SCHEMA public FROM PUBLIC;
                 GRANT CONNECT ON DATABASE \"{db}\" TO \"{role}\";
                 GRANT USAGE ON SCHEMA public TO \"{role}\";
                 GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
                 GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
            ))
            .await
            .expect("grant");

            let mut cfg = backend.config();
            cfg.user(&role);
            let store = PgStore::connect_config(cfg.clone(), StoreConfig::default(), 4)
                .await
                .expect("a DML-only role starts on a migrated schema");
            assert_eq!(store.migrate().await.expect("nothing pending"), 0);
            let fx = ManagedFixture::create(&store).await;
            ok(
                store
                    .write_records(fx.put("w1", None, &[("a", "en")], T0 + 1), &fx.signer)
                    .await,
                "write",
            );

            // The role really is least-privileged: it cannot change the schema.
            let (rt, conn) = cfg
                .connect(tokio_postgres::NoTls)
                .await
                .expect("connect as role");
            tokio::spawn(conn);
            assert!(
                rt.batch_execute("CREATE TABLE probe (x int)")
                    .await
                    .is_err(),
                "a DML-only role must not create tables"
            );
        }
    })
    .await;
    sec_state::conformance::Backend::cleanup(&*backend)
        .await
        .expect("drop database");
    let c = backend_admin_client().await;
    c.batch_execute(&format!("DROP ROLE IF EXISTS \"{role}\""))
        .await
        .expect("drop role");
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

async fn backend_admin_client() -> tokio_postgres::Client {
    let admin = admin_config().await.expect("admin config");
    let (c, conn) = admin
        .connect(tokio_postgres::NoTls)
        .await
        .expect("admin connect");
    tokio::spawn(conn);
    c
}
