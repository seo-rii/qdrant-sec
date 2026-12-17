//! PostgreSQL backend for the conformance suite.
//!
//! `SEC_TEST_DATABASE_URL` names an administrative connection (a role allowed to create
//! databases). Every case gets its own database `sec_state_test_<random>`, created before and
//! dropped (`WITH (FORCE)`) after the case. Without the variable, or when the server cannot be
//! reached, PostgreSQL tests print `skipped: <reason>` and pass, unless `SEC_REQUIRE_PG=1`,
//! in which case they fail. The URL itself is never printed (it may carry a password).

use std::sync::Arc;

use async_trait::async_trait;
use tokio_postgres::{Client, Config, NoTls};

use super::{Backend, BackendFactory, BoxFut};
use crate::{PgStore, StateStore, StoreConfig, StoreResult};

pub const URL_ENV: &str = "SEC_TEST_DATABASE_URL";
pub const REQUIRE_ENV: &str = "SEC_REQUIRE_PG";

fn required() -> bool {
    std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1")
}

fn skip<T>(reason: &str) -> Option<T> {
    if required() {
        panic!("{REQUIRE_ENV}=1 but PostgreSQL is not usable: {reason}");
    }
    println!("skipped: {reason}");
    None
}

async fn connect(cfg: &Config) -> Result<Client, String> {
    let (client, conn) = cfg
        .connect(NoTls)
        .await
        .map_err(|e| format!("cannot connect ({})", e.code().map_or("io", |c| c.code())))?;
    tokio::spawn(async move {
        // Connection errors surface on the client side.
        let _ = conn.await;
    });
    Ok(client)
}

/// Administrative configuration from the environment, verified by a round trip. `None` means
/// skipped (the reason was printed); panics if PostgreSQL is required but unusable.
pub async fn admin_config() -> Option<Config> {
    let url = match std::env::var(URL_ENV) {
        Ok(u) if !u.trim().is_empty() => u,
        _ => return skip(&format!("{URL_ENV} is not set")),
    };
    let cfg: Config = match url.parse() {
        Ok(c) => c,
        Err(_) => return skip(&format!("{URL_ENV} is not a valid PostgreSQL URL")),
    };
    match connect(&cfg).await {
        Ok(client) => match client.simple_query("SELECT 1").await {
            Ok(_) => Some(cfg),
            Err(_) => skip("PostgreSQL did not answer a query"),
        },
        Err(e) => skip(&e),
    }
}

/// [`super::FactoryFn`] for PostgreSQL.
pub fn pg_factory() -> BoxFut<'static, Option<Arc<dyn BackendFactory>>> {
    Box::pin(async {
        admin_config()
            .await
            .map(|admin| Arc::new(PgFactory { admin }) as Arc<dyn BackendFactory>)
    })
}

pub struct PgFactory {
    admin: Config,
}

#[async_trait]
impl BackendFactory for PgFactory {
    async fn create(&self) -> Result<Arc<dyn Backend>, String> {
        Ok(Arc::new(PgBackend::create(self.admin.clone()).await?))
    }
}

/// One temporary database.
pub struct PgBackend {
    admin: Config,
    db: Config,
    name: String,
}

impl PgBackend {
    pub async fn create(admin: Config) -> Result<PgBackend, String> {
        let name = format!("sec_state_test_{}", uuid::Uuid::new_v4().simple());
        let client = connect(&admin).await?;
        client
            .simple_query(&format!("CREATE DATABASE \"{name}\""))
            .await
            .map_err(|e| format!("cannot create test database ({e})"))?;
        let mut db = admin.clone();
        db.dbname(&name);
        Ok(PgBackend { admin, db, name })
    }

    /// Concrete store over this database (migrations applied).
    pub async fn open_pg(&self, cfg: StoreConfig) -> StoreResult<PgStore> {
        PgStore::connect_config(self.db.clone(), cfg, 16).await
    }

    /// Driver configuration of this database (stores with other options or pool sizes).
    pub fn config(&self) -> Config {
        self.db.clone()
    }

    /// A direct client to this database (for row-level assertions).
    pub async fn client(&self) -> Result<Client, String> {
        connect(&self.db).await
    }

    /// Terminate every other connection to this database (simulated crash).
    pub async fn kill_connections(&self) -> Result<u64, String> {
        let client = connect(&self.admin).await?;
        let rows = client
            .query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
                &[&self.name],
            )
            .await
            .map_err(|e| format!("terminate failed ({e})"))?;
        Ok(rows.len() as u64)
    }

    pub fn database_name(&self) -> &str {
        &self.name
    }
}

#[async_trait]
impl Backend for PgBackend {
    async fn open(&self, cfg: StoreConfig) -> StoreResult<Arc<dyn StateStore>> {
        Ok(Arc::new(self.open_pg(cfg).await?))
    }

    async fn cleanup(&self) -> Result<(), String> {
        let client = connect(&self.admin).await?;
        client
            .simple_query(&format!(
                "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
                self.name
            ))
            .await
            .map_err(|e| format!("cannot drop test database ({e})"))?;
        Ok(())
    }

    fn name(&self) -> &'static str {
        "postgres"
    }
}
