//! The deployment examples (`deploy/compose`, `deploy/systemd`, `deploy/docker`) stay
//! consistent with the configuration loader and with each other.
//!
//! Pinned images and toolchains are checked against `deploy/lock.toml` by `tools/lock.py check`
//! (`tools/tests/test_tools.py`); this file checks what needs the Rust configuration types.

use sec_service::config::{Config, DatabaseBackend};

const COMPOSE_CONFIG: &str = include_str!("../../../deploy/compose/qdrant-sec.toml");
const COMPOSE: &str = include_str!("../../../deploy/compose/compose.yaml");
const UNIT: &str = include_str!("../../../deploy/systemd/qdrant-sec.service");
const DOCKERFILE: &str = include_str!("../../../deploy/docker/Dockerfile");

/// The compose template with the token placeholder filled in as init-secrets.sh does.
fn compose_config() -> Config {
    assert!(COMPOSE_CONFIG.contains("@TOKEN_SHA256@"));
    let text = COMPOSE_CONFIG.replace("@TOKEN_SHA256@", &"ab".repeat(32));
    Config::from_toml_str(&text).expect("compose config must parse and validate")
}

#[test]
fn compose_config_is_a_production_configuration() {
    let c = compose_config();
    assert!(!c.dev_mode);
    assert_eq!(c.database.backend, DatabaseBackend::Postgres);
    assert!(c.database.password_file.is_some());
    assert!(c.qdrant.as_ref().is_some_and(|q| q.api_key_file.is_some()));
    assert_eq!(c.auth.tokens.len(), 1);
    // The floor is on its own volume, not next to the database or the service state.
    let floor = c.nonce_floor_path.as_ref().expect("nonce floor");
    assert!(floor.starts_with("/var/lib/qdrant-sec-floor"));
    assert!(COMPOSE.contains("qsec-floor:/var/lib/qdrant-sec-floor"));
    assert!(DOCKERFILE.contains("/var/lib/qdrant-sec-floor"));
}

#[test]
fn every_file_the_compose_config_names_is_mounted() {
    let c = compose_config();
    let mut files = vec![
        c.authority.signing_key_file.clone(),
        c.database.password_file.clone().expect("password file"),
        c.qdrant
            .as_ref()
            .and_then(|q| q.api_key_file.clone())
            .expect("api key file"),
    ];
    files.push(c.audit.path.clone().expect("audit path"));
    for f in files {
        let dir = f.parent().expect("parent").to_str().expect("utf-8");
        assert!(
            COMPOSE.contains(&format!(":{dir}")),
            "{} is not under a compose mount",
            f.display()
        );
    }
}

#[test]
fn published_ports_are_loopback_only_and_stop_grace_covers_the_drain() {
    let c = compose_config();
    for line in COMPOSE.lines().map(str::trim) {
        if let Some(p) = line.strip_prefix("- \"").filter(|p| p.contains(":808")) {
            assert!(
                p.starts_with("127.0.0.1:"),
                "published beyond loopback: {line}"
            );
        }
    }
    let grace_s = c.listen.shutdown_grace_ms / 1000;
    let unit_stop: u64 = UNIT
        .lines()
        .find_map(|l| l.strip_prefix("TimeoutStopSec="))
        .expect("TimeoutStopSec")
        .parse()
        .expect("seconds");
    assert!(unit_stop > grace_s, "systemd stops before the drain ends");
    let compose_stop: u64 = COMPOSE
        .lines()
        .find_map(|l| l.trim().strip_prefix("stop_grace_period: "))
        .and_then(|v| v.strip_suffix('s'))
        .expect("stop_grace_period")
        .parse()
        .expect("seconds");
    assert!(
        compose_stop > grace_s,
        "compose kills before the drain ends"
    );
}

#[test]
fn the_image_runs_unprivileged_and_bakes_in_no_secrets() {
    assert!(DOCKERFILE.contains("\nUSER 10001:10001\n"));
    for needle in [".key", "password", "token", "secrets/"] {
        for line in DOCKERFILE.lines().filter(|l| l.starts_with("COPY")) {
            assert!(!line.contains(needle), "image copies a secret: {line}");
        }
    }
}
