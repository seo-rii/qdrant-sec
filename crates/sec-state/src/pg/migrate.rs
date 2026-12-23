//! Embedded schema migrator: applies `migrations/*.sql` in one transaction, serialized by an
//! advisory lock, recorded in `schema_migrations` with a checksum. Idempotent.
//!
//! Shipped migration files are immutable: a changed file (even whitespace) fails every start
//! with a checksum error naming the migration. A database that already holds a migration this
//! binary does not know (a newer release migrated it; the binary was rolled back) is refused:
//! the older code must not write under a newer schema's assumptions.

use sec_protocol::{ErrorCode, SecError, sha256};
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
    (
        4,
        "0004_lifecycle",
        include_str!("../../migrations/0004_lifecycle.sql"),
    ),
    (
        5,
        "0005_grant_expiry_owner_marks",
        include_str!("../../migrations/0005_grant_expiry_owner_marks.sql"),
    ),
    (
        6,
        "0006_quotas_single_use_exports",
        include_str!("../../migrations/0006_quotas_single_use_exports.sql"),
    ),
];

/// Newest schema version this binary knows.
pub fn latest_version() -> i32 {
    MIGRATIONS.iter().map(|(v, _, _)| *v).max().unwrap_or(0)
}

/// Startup error with the server's explanation (SQLSTATE and message). Only migration and
/// connection setup use it: the text is for the operator starting the service, never part of
/// a request's response.
pub(crate) fn startup_error(what: &str, e: &tokio_postgres::Error) -> SecError {
    let detail = match e.as_db_error() {
        Some(d) => format!("{} (SQLSTATE {})", d.message(), d.code().code()),
        None => e.to_string(),
    };
    tracing::error!(%detail, "{what}");
    // Contention and deadlines (another instance migrating, lock_timeout) and connection
    // failures may pass on a retry; anything else needs the operator.
    let code = match e.code() {
        Some(c) => super::classify_db_error(Some(c), None).code,
        None => ErrorCode::Unavailable,
    };
    SecError::new(code, format!("{what}: {detail}"))
}

/// Arbitrary constant naming the migration advisory lock.
const MIGRATION_LOCK: i64 = 0x5345_4353_5441_5445; // "SECSTATE"

/// Apply every pending migration. Returns the number newly applied.
pub async fn migrate(client: &mut Client) -> Result<usize, SecError> {
    let fail = |e: tokio_postgres::Error| startup_error("schema migration failed", &e);
    let tx = client.transaction().await.map_err(fail)?;
    // A pending migration may build indexes on large tables: no statement deadline for it
    // (the session's lock_timeout still bounds waiting behind running transactions).
    tx.batch_execute("SET LOCAL statement_timeout = 0")
        .await
        .map_err(fail)?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
        .await
        .map_err(fail)?;
    // `CREATE TABLE IF NOT EXISTS` needs CREATE on the schema even when the table exists, so
    // a least-privilege runtime role (DML only, RECOVERY.md §11.4) could not start: create the
    // table only when it is missing.
    let tracked: bool = tx
        .query_one("SELECT to_regclass('schema_migrations') IS NOT NULL", &[])
        .await
        .map_err(fail)?
        .get(0);
    if !tracked {
        tx.batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version     integer PRIMARY KEY,
                name        text NOT NULL,
                checksum    bytea NOT NULL,
                applied_at  timestamptz NOT NULL DEFAULT now()
            )",
        )
        .await
        .map_err(fail)?;
    }
    let newest: Option<i32> = tx
        .query_one("SELECT max(version) FROM schema_migrations", &[])
        .await
        .map_err(fail)?
        .get(0);
    if let Some(v) = newest
        && v > latest_version()
    {
        let msg = format!(
            "database schema version {v} is newer than this binary supports ({}); \
             run the release that migrated it",
            latest_version()
        );
        tracing::error!("{msg}");
        return Err(SecError::new(ErrorCode::Internal, msg));
    }
    let mut applied = 0;
    for (version, name, sql) in MIGRATIONS {
        let checksum = sha256(sql.as_bytes()).0.to_vec();
        let row = tx
            .query_opt(
                "SELECT checksum FROM schema_migrations WHERE version = $1",
                &[version],
            )
            .await
            .map_err(fail)?;
        match row {
            Some(r) => {
                let stored: Vec<u8> = r.get(0);
                if stored != checksum {
                    let msg = format!(
                        "schema migration {name} differs from the one applied to this \
                         database (checksum mismatch); shipped migrations must not change"
                    );
                    tracing::error!(version, "{msg}");
                    return Err(SecError::new(ErrorCode::Internal, msg));
                }
            }
            None => {
                tx.batch_execute(sql).await.map_err(fail)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)",
                    &[version, name, &checksum],
                )
                .await
                .map_err(fail)?;
                applied += 1;
            }
        }
    }
    tx.commit().await.map_err(fail)?;
    Ok(applied)
}
