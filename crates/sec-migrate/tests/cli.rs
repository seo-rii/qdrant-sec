//! The `qdrant-sec-migrate` binary: inventory, verify, run (into an in-process sec-service)
//! and check-certificate, with key files that must be `0600`.

mod common;

use std::path::Path;
use std::process::Command;

use common::*;
use sec_crypto::legacy::encoding::b64_encode;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_qdrant-sec-migrate");
const DIM: usize = 8;

fn points(n: usize) -> Vec<Value> {
    vectors(n, DIM, 3)
        .into_iter()
        .enumerate()
        .map(|(i, v)| {
            let id = (i + 1).to_string();
            json!({"id": i + 1, "vector": v, "payload": {
                "body": managed_marker(COLL, &id, "body", &format!("secret body {id}"), 2),
                "lang": "en"
            }})
        })
        .collect()
}

fn write_json(p: &Path, v: &Value) {
    std::fs::write(p, serde_json::to_vec_pretty(v).expect("json")).expect("write");
}

fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut c = Command::new(BIN);
    c.args(args).env_remove("SEC_URL").env_remove("SEC_TOKEN");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().expect("run binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_inventory_verify_run_and_check() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    let files = write_scroll(d, &points(9), 4);
    let descriptor = d.join("descriptor.json");
    write_json(
        &descriptor,
        &json!({
            "format": "qdrant-sec-migrate/legacy-collection/v1",
            "name": "docs",
            "crypto_collection_id": COLL,
            "distance": "cosine",
            "used_apis": ["upsert", "retrieve", "nearest"],
            "source_frozen": true
        }),
    );
    let mut src: Vec<String> = vec!["--descriptor".into(), descriptor.display().to_string()];
    for f in &files {
        src.push("--scroll-file".into());
        src.push(f.display().to_string());
    }
    let src_args: Vec<&str> = src.iter().map(String::as_str).collect();

    // inventory
    let mut args = vec!["inventory"];
    args.extend(&src_args);
    let (code, out, err) = run(&args, &[]);
    assert_eq!(code, 0, "{err}");
    let report: Value = serde_json::from_str(&out).expect("report json");
    assert_eq!(report["collections"][0]["verdict"]["verdict"], "migratable");
    assert_eq!(
        report["collections"][0]["verdict"]["target"],
        "managed_payload"
    );
    assert!(!out.contains("secret body"));

    // verify: needs the trusted worker; its keyring must be private.
    let keyring = d.join("keyring.json");
    let ring = json!({
        "format": "qdrant-sec-legacy-keyring/v1",
        "resource_keys": [{"key_id": RK_KEY_ID, "material_fingerprint": RK_FP, "rk_id": RK_ID,
            "rk_epoch": RK_EPOCH, "key_b64": b64_encode(&RK)}]
    });
    write_secret(&keyring, &serde_json::to_vec(&ring).expect("json"));
    let auth = d.join("worker-auth.json");
    write_json(
        &auth,
        &json!({"crypto_collection_id": COLL, "operator": "ops", "ack": sec_migrate::keys::TRUSTED_WORKER_ACK}),
    );
    let mut args = vec!["verify"];
    args.extend(&src_args);
    let (code, _, _) = run(&args, &[]);
    assert_eq!(
        code, 2,
        "unchecked managed envelopes must fail verification"
    );
    let worker_args = [
        "--keyring",
        keyring.to_str().expect("p"),
        "--worker-auth",
        auth.to_str().expect("p"),
    ];
    args.extend(worker_args);
    let (code, out, err) = run(&args, &[]);
    assert_eq!(code, 0, "{err}");
    let rep: Value = serde_json::from_str(&out).expect("verification json");
    assert_eq!(rep["managed_opened"], 9);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    let (code, _, err) = run(&args, &[]);
    assert_eq!(code, 1);
    assert!(
        err.contains("PERMISSION_DENIED") || err.contains("0600"),
        "{err}"
    );
    std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    // run into an in-process service, then check the certificate online.
    let h = Harness::start(None, None).await;
    let keys_dir = tempfile::tempdir().expect("keys");
    let owner = owner_keys(keys_dir.path());
    let owner_key = d.join("owner-key.json");
    write_json(
        &owner_key,
        &serde_json::to_value(owner.signing_key_ref()).expect("json"),
    );
    let plan = d.join("plan.json");
    write_json(
        &plan,
        &json!({
            "tenant_id": TENANT, "display_name": "docs-cli",
            "public_fields": [{"path": "lang", "kind": "keyword"}],
            "managed_key": {"key_id": MANAGED_KEY, "key_epoch": 1},
            "validation": {"require_search_check": false, "search_wait_ms": 200}
        }),
    );
    let cert = d.join("certificate.json");
    let authority = serde_json::to_string(&h.authority()).expect("json");
    let env = [
        ("SEC_URL", h.base.as_str()),
        ("SEC_TOKEN", TOKEN),
        ("SEC_AUTHORITY_KEY", authority.as_str()),
        ("SEC_NO_PROXY", "1"),
    ];
    let owner_path = keys_dir.path().join("owner.keys");
    let mut args = vec!["run"];
    args.extend(&src_args);
    args.extend(worker_args);
    args.extend([
        "--plan",
        plan.to_str().expect("p"),
        "--owner-keys",
        owner_path.to_str().expect("p"),
        "--certificate-out",
        cert.to_str().expect("p"),
    ]);
    let (code, out, err) = tokio::task::spawn_blocking({
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move || {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            let e: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            run(&a, &e)
        }
    })
    .await
    .expect("join");
    assert_eq!(code, 0, "{err}");
    assert!(!out.contains("secret body"));
    let summary: Value = serde_json::from_str(&out).expect("summary");
    assert_eq!(summary["profile"], "managed_payload");

    let mut args = vec![
        "check-certificate",
        "--certificate",
        cert.to_str().expect("p"),
        "--owner-key",
        owner_key.to_str().expect("p"),
        "--online",
    ];
    args.extend(&src_args);
    let check = |args: Vec<String>| {
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        tokio::task::spawn_blocking(move || {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            let e: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            run(&a, &e)
        })
    };
    let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (code, out, err) = check(owned(&args)).await.expect("join");
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("certificate valid"));
    // Against another legacy source state: refused.
    let other = tempfile::tempdir().expect("dir");
    let other_files = write_scroll(other.path(), &points(9), 4);
    let mut bad = owned(&args[..6]);
    bad.extend(["--descriptor".into(), descriptor.display().to_string()]);
    for f in &other_files {
        bad.extend(["--scroll-file".into(), f.display().to_string()]);
    }
    let (code, _, err) = check(bad).await.expect("join");
    assert_eq!(code, 2, "{err}");

    let cid = summary["destination_collection_id"]
        .as_str()
        .expect("cid")
        .parse()
        .expect("collection id");
    h.client()
        .delete_collection(&cid, &sec_client::new_request_id("cleanup").expect("rid"))
        .await
        .expect("delete");
    h.stop();
}
