//! Logs of the `qdrant-sec serve` binary when stderr is not a terminal: no ANSI escape
//! sequences in text mode, one JSON object per line with `QDRANT_SEC_LOG_FORMAT=json`.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::AsyncReadExt as _;

/// Run `serve` until `/healthz` answers, stop it with SIGTERM and return its stderr.
async fn serve_stderr(format: Option<&str>) -> Vec<u8> {
    let material = Material::new();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let text = config_text(&material, &Options::default())
        .replace(
            "rest = \"127.0.0.1:0\"",
            &format!("rest = \"127.0.0.1:{port}\""),
        )
        .replace("allow_fake = true", "allow_fake = false");
    let cfg_path = material.path("serve.toml");
    std::fs::write(&cfg_path, text).unwrap();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_qdrant-sec"));
    cmd.arg("serve")
        .arg("--config")
        .arg(&cfg_path)
        .env_remove("RUST_LOG")
        .env_remove("NO_COLOR")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    match format {
        Some(f) => cmd.env("QDRANT_SEC_LOG_FORMAT", f),
        None => cmd.env_remove("QDRANT_SEC_LOG_FORMAT"),
    };
    let mut child = cmd.spawn().expect("spawn serve");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut up = false;
    for _ in 0..200 {
        if http
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .await
            .is_ok()
        {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "service did not start");
    let pid = child.id().expect("pid");
    std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .expect("kill");
    tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("exits after SIGTERM")
        .expect("wait");
    let mut stderr = Vec::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_end(&mut stderr)
        .await
        .unwrap();
    stderr
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirected_text_logs_have_no_ansi_escapes() {
    // Regression: logs written to a file or pipe used to carry colour escape sequences.
    let stderr = serve_stderr(None).await;
    assert!(!stderr.is_empty(), "serve logged nothing");
    assert!(
        !stderr.contains(&0x1b),
        "ANSI escape in redirected logs: {}",
        String::from_utf8_lossy(&stderr)
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_log_format_writes_one_object_per_line() {
    let stderr = serve_stderr(Some("json")).await;
    let text = String::from_utf8(stderr).expect("utf-8 logs");
    let mut events = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        // `eprintln!` lines of the CLI itself (not tracing events) start with the binary name.
        if line.starts_with("qdrant-sec:") {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!("not a JSON log line ({e}): {line}");
        });
        assert!(
            v.get("level").is_some() && v.get("fields").is_some(),
            "{line}"
        );
        events += 1;
    }
    assert!(events > 0, "no JSON log events: {text}");
}
