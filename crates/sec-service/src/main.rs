//! `qdrant-sec` binary.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use sec_protocol::ids::{CollectionId, ExportId, KeyId, TenantId};
use sec_protocol::wire::CollectionStatus;
use sec_service::config::{Config, DatabaseBackend};
use sec_service::{ServiceBuilder, admin, telemetry};

#[derive(Parser)]
#[command(name = "qdrant-sec", version, about = "qdrant-sec v2 security service")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the REST API, projector and CKKS workers.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Database maintenance.
    Db {
        #[command(subcommand)]
        command: DbCmd,
    },
    /// Key generation and recovery.
    Admin {
        #[command(subcommand)]
        command: AdminCmd,
    },
    /// Print the capability table.
    Capabilities {
        /// Markdown table (as in docs/SPEC.md) instead of JSON rows.
        #[arg(long)]
        markdown: bool,
    },
}

#[derive(Subcommand)]
enum DbCmd {
    /// Apply pending PostgreSQL migrations.
    Migrate {
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Generate an Ed25519 service authority key file (mode 0600) and print its public key.
    GenAuthorityKey {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "authority-1")]
        key_id: String,
    },
    /// Generate a managed AEAD master key file (mode 0600).
    GenManagedKey {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the SHA-256 (hex) of a bearer token read from stdin, for `auth.tokens`.
    TokenHash,
    /// After a database restore: create a new incarnation of a managed collection (design
    /// §14). Client-keyed collections are refused (their owner must re-import).
    Reincarnate {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        collection: String,
    },
    /// Show the managed nonce floor state of every configured key; with
    /// `--acknowledge-suspension`, lift a suspension (restore, foreign writer, lost floor) for
    /// all incarnations of the key (RECOVERY.md §8). Uses the service's `nonce_floor_path`.
    NonceAnchor {
        #[arg(long)]
        config: PathBuf,
        /// Accept the suspended state and resume managed writes under every incarnation.
        #[arg(long)]
        acknowledge_suspension: bool,
    },
    /// Abort a producing export whose producer died or hangs, lifting the freeze it holds
    /// (RECOVERY.md). Idempotent.
    ExportAbort {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        collection: String,
        #[arg(long)]
        export: String,
    },
    /// Administrative status change: `active` (unfreeze) or `frozen`. Unfreezing while an
    /// unresolved private session exists leaves the collection `recovery_required` (the
    /// owner then recovers or abandons the session, RECOVERY.md §3); the output shows the
    /// resulting status.
    SetStatus {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        collection: String,
        #[arg(long)]
        status: String,
    },
    /// Run one GC pass over a collection (record/bucket versions and history past the
    /// retention) and over completed outbox rows.
    Gc {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        collection: String,
    },
}

/// Parse the common `--tenant/--collection/--config` triple and build a service state
/// without the projector or background tasks.
async fn admin_state(
    config: &std::path::Path,
    tenant: String,
    collection: String,
) -> Result<(Arc<sec_service::AppState>, TenantId, CollectionId), ExitCode> {
    telemetry::init_stderr();
    let Ok(tenant) = TenantId::new(tenant) else {
        return Err(fail("invalid tenant id"));
    };
    let Ok(collection) = collection.parse::<CollectionId>() else {
        return Err(fail("invalid collection id"));
    };
    let cfg = Config::load(config).map_err(fail)?;
    // These commands never seal: no nonce floor, no writer epoch.
    let state = ServiceBuilder::new(cfg)
        .without_projector()
        .without_managed_writes()
        .build()
        .await
        .map_err(fail)?;
    Ok((state, tenant, collection))
}

fn print_json<T: serde::Serialize>(r: Result<T, sec_protocol::error::SecError>) -> ExitCode {
    match r {
        Ok(v) => match serde_json::to_string_pretty(&v) {
            Ok(s) => {
                println!("{s}");
                ExitCode::SUCCESS
            }
            Err(_) => fail("cannot encode the report"),
        },
        Err(e) => fail(format!("{}: {}", e.code, e.message)),
    }
}

/// Wait for SIGINT or SIGTERM (what systemd, Docker and Kubernetes send on stop).
async fn shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            let _ = tokio::signal::ctrl_c().await;
            return "SIGINT";
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = term.recv() => "SIGTERM",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("qdrant-sec: {msg}");
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    telemetry::install_panic_hook();
    let cli = Cli::parse();
    match cli.command {
        Cmd::Capabilities { markdown } => {
            if markdown {
                print!("{}", sec_protocol::capability::markdown_table());
            } else {
                match serde_json::to_string_pretty(&sec_protocol::capability::all_rows()) {
                    Ok(s) => println!("{s}"),
                    Err(_) => return fail("cannot encode the capability table"),
                }
            }
            ExitCode::SUCCESS
        }
        Cmd::Admin { command } => admin_cmd(command).await,
        Cmd::Db {
            command: DbCmd::Migrate { config },
        } => {
            telemetry::init_stderr();
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            if cfg.database.backend != DatabaseBackend::Postgres {
                return fail("db migrate needs database.backend = \"postgres\"");
            }
            // Migrations may run long statements on large tables: no session statement or
            // lock deadline for this one-off command (the TLS settings still apply).
            let mut cfg = cfg;
            cfg.database.statement_timeout_ms = 0;
            cfg.database.lock_timeout_ms = 0;
            let pg = match cfg.database_config() {
                Ok(p) => p,
                Err(e) => return fail(e),
            };
            let mut options = match cfg.database_connect_options(&pg) {
                Ok(o) => o,
                Err(e) => return fail(e),
            };
            options.pool_size = 1;
            match sec_state::PgStore::connect_with_options(
                pg,
                sec_state::StoreConfig::default(),
                options,
            )
            .await
            {
                Ok(_) => {
                    println!("migrations applied");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!(
                    "migration failed ({}): {}",
                    e.code.as_str(),
                    e.message
                )),
            }
        }
        Cmd::Serve { config } => {
            telemetry::init_stderr();
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let addr = cfg.listen.rest;
            let grpc_addr = cfg.listen.grpc;
            let metrics_addr = cfg.listen.metrics;
            let grace = std::time::Duration::from_millis(cfg.listen.shutdown_grace_ms);
            let state = match ServiceBuilder::new(cfg).build().await {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            // One shutdown signal for all listeners; a listener that fails stops the others.
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let stop_tx = Arc::new(stop_tx);
            let on_signal = stop_tx.clone();
            tokio::spawn(async move {
                let name = shutdown_signal().await;
                tracing::info!(
                    signal = name,
                    "shutdown requested; draining in-flight requests"
                );
                let _ = on_signal.send(true);
            });
            let wait = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
                let _ = rx.wait_for(|v| *v).await;
            };
            let rest_stop = stop_tx.clone();
            let rest_state = state.clone();
            let rest_rx = stop_rx.clone();
            let stop_rx_for_drain = stop_rx.clone();
            let rest = async move {
                let r = sec_service::rest::serve(rest_state, addr, wait(rest_rx)).await;
                let _ = rest_stop.send(true);
                r.map_err(|_| "cannot serve the REST listener")
            };
            let metrics_state = state.clone();
            let metrics_rx = stop_rx.clone();
            let metrics_stop = stop_tx.clone();
            let metrics = async move {
                let Some(m) = metrics_addr else {
                    return Ok(());
                };
                let r = sec_service::metrics::serve(metrics_state, m, wait(metrics_rx)).await;
                let _ = metrics_stop.send(true);
                r.map_err(|_| "cannot serve the metrics listener")
            };
            let grpc_state = state.clone();
            let grpc = async move {
                let Some(g) = grpc_addr else {
                    return Ok(());
                };
                let r = sec_service::grpc::serve(grpc_state, g, wait(stop_rx)).await;
                let _ = stop_tx.send(true);
                r.map_err(|_| "cannot serve the gRPC listener")
            };
            // After a stop request the listeners drain in-flight requests for at most
            // `listen.shutdown_grace_ms`; whatever is still running then is abandoned.
            let mut drain_rx = stop_rx_for_drain;
            let both = async { tokio::join!(rest, grpc, metrics) };
            let deadline = async move {
                let _ = drain_rx.wait_for(|v| *v).await;
                tokio::time::sleep(grace).await;
            };
            let result = tokio::select! {
                (a, b, c) = both => a.and(b).and(c),
                () = deadline => {
                    tracing::warn!("drain deadline passed; abandoning in-flight requests");
                    Ok(())
                }
            };
            // Not `shutdown()`: connection tasks abandoned at the deadline keep running until
            // the runtime drops them, and the audit records of those requests are written then.
            // The audit log is flushed and closed when the last `AppState` reference goes.
            state.stop_background();
            tracing::info!("stopped");
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(m) => fail(m),
            }
        }
    }
}

async fn admin_cmd(command: AdminCmd) -> ExitCode {
    match command {
        AdminCmd::GenAuthorityKey { out, key_id } => {
            let Ok(key_id) = KeyId::new(key_id) else {
                return fail("invalid key id");
            };
            match admin::gen_authority_key(&out, key_id) {
                Ok(r) => match serde_json::to_string(&r) {
                    Ok(s) => {
                        println!("{s}");
                        ExitCode::SUCCESS
                    }
                    Err(_) => fail("cannot encode the public key"),
                },
                Err(e) => fail(e),
            }
        }
        AdminCmd::GenManagedKey { out } => match admin::gen_managed_key(&out) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        },
        AdminCmd::TokenHash => {
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_err() {
                return fail("cannot read the token from stdin");
            }
            println!(
                "{}",
                sec_service::auth::token_hash_hex(line.trim_end_matches(['\n', '\r']))
            );
            ExitCode::SUCCESS
        }
        AdminCmd::Reincarnate {
            config,
            tenant,
            collection,
        } => {
            telemetry::init_stderr();
            let Ok(tenant) = TenantId::new(tenant) else {
                return fail("invalid tenant id");
            };
            let Ok(collection) = collection.parse::<CollectionId>() else {
                return fail("invalid collection id");
            };
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let state = match ServiceBuilder::new(cfg).without_projector().build().await {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            let r = admin::reincarnate(&state, &tenant, &collection).await;
            state.shutdown();
            match r {
                Ok(report) => match serde_json::to_string_pretty(&report) {
                    Ok(s) => {
                        println!("{s}");
                        ExitCode::SUCCESS
                    }
                    Err(_) => fail("cannot encode the report"),
                },
                Err(e) => fail(format!("{}: {}", e.code, e.message)),
            }
        }
        AdminCmd::NonceAnchor {
            config,
            acknowledge_suspension,
        } => {
            telemetry::init_stderr();
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let state = match ServiceBuilder::new(cfg).without_projector().build().await {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            let r = admin::nonce_anchor(&state, acknowledge_suspension).await;
            state.shutdown();
            print_json(r)
        }
        AdminCmd::ExportAbort {
            config,
            tenant,
            collection,
            export,
        } => {
            let Ok(export) = export.parse::<ExportId>() else {
                return fail("invalid export id");
            };
            let (state, tenant, collection) = match admin_state(&config, tenant, collection).await {
                Ok(v) => v,
                Err(c) => return c,
            };
            let r = admin::export_abort(&state, &tenant, &collection, &export).await;
            state.shutdown();
            print_json(r.map(|p| {
                serde_json::json!({
                    "export_id": p.export_id.to_string(),
                    "status": format!("{:?}", p.status).to_lowercase(),
                })
            }))
        }
        AdminCmd::SetStatus {
            config,
            tenant,
            collection,
            status,
        } => {
            let status = match status.as_str() {
                "active" => CollectionStatus::Active,
                "frozen" => CollectionStatus::Frozen,
                _ => return fail("status must be `active` or `frozen`"),
            };
            let (state, tenant, collection) = match admin_state(&config, tenant, collection).await {
                Ok(v) => v,
                Err(c) => return c,
            };
            let r = admin::set_status(&state, &tenant, &collection, status).await;
            state.shutdown();
            print_json(r)
        }
        AdminCmd::Gc {
            config,
            tenant,
            collection,
        } => {
            let (state, tenant, collection) = match admin_state(&config, tenant, collection).await {
                Ok(v) => v,
                Err(c) => return c,
            };
            let r = admin::gc(&state, &tenant, &collection).await;
            state.shutdown();
            print_json(r)
        }
    }
}
