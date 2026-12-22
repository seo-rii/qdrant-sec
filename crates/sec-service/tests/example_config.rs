//! `deploy/qdrant-sec.example.toml` must stay a valid, complete configuration.
//!
//! The example is parsed with the production loader (`deny_unknown_fields` everywhere) and
//! passes `Config::validate`, which needs no file access. Startup checks that read the
//! referenced files (key files, password file, worker binary, CKKS key directories) are not
//! exercised here: those paths are placeholders.

use sec_protocol::profile::Permission;
use sec_service::config::{Config, DatabaseBackend};

const EXAMPLE: &str = include_str!("../../../deploy/qdrant-sec.example.toml");

#[test]
fn example_config_parses_and_validates() {
    let c = Config::from_toml_str(EXAMPLE).expect("example config must parse and validate");

    assert!(!c.dev_mode, "the example is a production configuration");
    assert!(c.nonce_floor_path.is_some());
    assert!(c.listen.grpc.is_some());
    assert!(c.listen.metrics.is_some_and(|a| a.ip().is_loopback()));

    assert_eq!(c.database.backend, DatabaseBackend::Postgres);
    assert!(c.database.password_file.is_some());

    let q = c.qdrant.as_ref().expect("[qdrant]");
    assert!(q.enabled && q.api_key_file.is_some());

    assert_eq!(c.managed_keys.len(), 2);

    let ckks = c.ckks.as_ref().expect("[ckks]");
    assert!(!ckks.allow_fake);
    assert_eq!(ckks.contexts.len(), 2);
    for ctx in &ckks.contexts {
        let scope = ctx
            .tenant_scope()
            .unwrap()
            .expect("contexts are tenant-scoped");
        assert_eq!(scope.len(), 1);
    }

    assert_eq!(c.auth.tokens.len(), 2);
    let all: std::collections::BTreeSet<Permission> = c
        .auth
        .tokens
        .iter()
        .flat_map(|t| t.permissions.iter().copied())
        .collect();
    assert_eq!(
        all.len(),
        Permission::ALL.len(),
        "every permission is shown"
    );

    assert!(c.audit.path.is_some());
    assert!(c.compat.enabled && !c.compat.passthrough);
    assert!(c.sessions.sweeper_enabled && c.sessions.gc_enabled);
}

/// Every setting of `config.rs` is spelled out, so the example documents all of them. A new
/// field must be added here and to the example.
#[test]
fn example_config_lists_every_setting() {
    let v: toml::Table = toml::from_str(EXAMPLE).unwrap();
    let keys = |path: &[&str]| -> Vec<String> {
        let mut t = &v;
        for p in path {
            t = t[*p].as_table().unwrap_or_else(|| panic!("[{p}] missing"));
        }
        t.keys().cloned().collect()
    };
    let first = |name: &str| -> Vec<String> {
        v[name].as_array().unwrap()[0]
            .as_table()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    let sorted = |mut k: Vec<&str>| {
        k.sort_unstable();
        k.into_iter().map(String::from).collect::<Vec<_>>()
    };
    let mut top: Vec<String> = v.keys().cloned().collect();
    top.sort();
    assert_eq!(
        top,
        sorted(vec![
            "dev_mode",
            "nonce_floor_path",
            "listen",
            "database",
            "qdrant",
            "authority",
            "managed_keys",
            "ckks",
            "auth",
            "limits",
            "quotas",
            "audit",
            "policy",
            "projector",
            "sessions",
            "compat",
        ])
    );
    let check = |path: &[&str], want: Vec<&str>| {
        let mut got = keys(path);
        got.sort();
        assert_eq!(got, sorted(want), "{path:?}");
    };
    check(
        &["listen"],
        vec!["rest", "grpc", "metrics", "shutdown_grace_ms"],
    );
    check(
        &["database"],
        vec![
            "backend",
            "url",
            "password_file",
            "pool_size",
            "tls",
            "ca_file",
            "connect_timeout_ms",
            "pool_wait_timeout_ms",
            "statement_timeout_ms",
            "lock_timeout_ms",
            "idle_in_transaction_timeout_ms",
        ],
    );
    check(
        &["qdrant"],
        vec![
            "enabled",
            "url",
            "api_key_file",
            "request_timeout_ms",
            "ca_file",
            "allow_insecure_http",
        ],
    );
    check(
        &["authority"],
        vec![
            "key_id",
            "signing_key_file",
            "retired",
            "trusted_export_authorities",
        ],
    );
    let mut mk = first("managed_keys");
    mk.sort();
    assert_eq!(mk, sorted(vec!["key_id", "key_epoch", "file"]));
    check(
        &["ckks"],
        vec![
            "worker_path",
            "worker_sha256",
            "workers",
            "queue_capacity",
            "request_timeout_ms",
            "startup_timeout_ms",
            "max_frame_bytes",
            "address_space_bytes",
            "cpu_seconds",
            "open_files",
            "allow_fake",
            "scan_lease_ttl_ms",
            "query_budget",
            "contexts",
        ],
    );
    check(&["ckks", "query_budget"], vec!["max_queries", "window_ms"]);
    let mut ctx: Vec<String> = v["ckks"]["contexts"].as_array().unwrap()[0]
        .as_table()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    ctx.sort();
    assert_eq!(ctx, sorted(vec!["key_dir", "tenants"]));
    let mut tok: Vec<String> = v["auth"]["tokens"].as_array().unwrap()[0]
        .as_table()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    tok.sort();
    assert_eq!(
        tok,
        sorted(vec!["token_sha256", "tenant_id", "subject", "permissions"])
    );
    check(
        &["limits"],
        vec![
            "max_request_bytes",
            "small_request_bytes",
            "global_concurrency",
            "nonce_lease_size",
            "export_ttl_ms",
            "max_replay_entries",
            "max_replay_entries_per_tenant",
            "tenant_concurrency",
            "body_read_timeout_ms",
            "request_timeout_ms",
            "grpc_max_concurrent_streams",
        ],
    );
    check(
        &["quotas"],
        vec![
            "max_collections_per_tenant",
            "max_retained_operations_per_tenant",
            "max_concurrent_exports_per_tenant",
        ],
    );
    check(&["audit"], vec!["path", "on_failure"]);
    check(
        &["policy"],
        vec![
            "max_clock_skew_ms",
            "max_request_ttl_ms",
            "min_session_ttl_ms",
            "max_session_ttl_ms",
        ],
    );
    check(
        &["projector"],
        vec!["enabled", "poll_interval_ms", "claim_ttl_ms", "claim_batch"],
    );
    check(
        &["sessions"],
        vec![
            "sweeper_enabled",
            "sweep_interval_ms",
            "gc_enabled",
            "gc_interval_ms",
            "history_retention_ms",
            "outbox_retention_ms",
        ],
    );
    check(&["compat"], vec!["enabled", "passthrough"]);
}
