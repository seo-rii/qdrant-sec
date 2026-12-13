//! Embedded schema migrator: applies `migrations/*.sql` in one transaction, serialized by an
//! advisory lock, recorded in `schema_migrations` with a checksum. Idempotent.

use sec_protocol::{SecError, sha256};
use tokio_postgres::Client;

/// `(version, name, sql)` in application order.
pub const MIGRATIONS: &[(i32, &str, &str)] = &[
    (
        1,
        "0001_init",
        include_str!("../../migrations/0001_init.sql"),
    ),
    (
        2,
        "0002_hardening",
        include_str!("../../migrations/0002_hardening.sql"),
    ),
    (
        3,
        "0003_retention",
        include_str!("../../migrations/0003_retention.sql"),
    ),
];

/// Arbitrary constant naming the migration advisory lock.
const MIGRATION_LOCK: i64 = 0x5345_4353_5441_5445; // "SECSTATE"

/// Apply every pending migration. Returns the number newly applied.
pub async fn migrate(client: &mut Client) -> Result<usize, SecError> {
    let tx = client.transaction().await.map_err(super::db_error)?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
        .await
        .map_err(super::db_error)?;
    tx.batch_execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version     integer PRIMARY KEY,
            name        text NOT NULL,
            checksum    bytea NOT NULL,
            applied_at  timestamptz NOT NULL DEFAULT now()
        )",
    )
    .await
    .map_err(super::db_error)?;
    let mut applied = 0;
    for (version, name, sql) in MIGRATIONS {
        let checksum = sha256(sql.as_bytes()).0.to_vec();
        let row = tx
            .query_opt(
                "SELECT checksum FROM schema_migrations WHERE version = $1",
                &[version],
            )
            .await
            .map_err(super::db_error)?;
        match row {
            Some(r) => {
                let stored: Vec<u8> = r.get(0);
                if stored != checksum {
                    tracing::error!(version, "schema migration checksum mismatch");
                    return Err(SecError::internal());
                }
            }
            None => {
                tx.batch_execute(sql).await.map_err(super::db_error)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)",
                    &[version, name, &checksum],
                )
                .await
                .map_err(super::db_error)?;
                applied += 1;
            }
        }
    }
    tx.commit().await.map_err(super::db_error)?;
    Ok(applied)
}
