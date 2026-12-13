//! Scripted, plaintext test worker for `WorkerPool` tests (feature `testing`).
//!
//! NOT A CKKS WORKER: it speaks the worker protocol with the FAKE plaintext "ciphertexts" of
//! `sec_ckks::fake`, reports the FAKE profile, and exists only to exercise the pool's
//! sandboxing, timeouts, cancellation, restarts and limits. Behaviour is scripted by
//! `<key-dir>/scenario.txt` (`key=value` lines):
//!
//! - `digest_seed=<text>`: context digest seed (default `test`); `digest_per_process=1` mixes
//!   in the pid so every process reports a different context.
//! - `score_sleep_ms=<n>`, `score_hang=1`, `score_spin=1`, `score_crash=1`,
//!   `score_garbage=1`, `score_write_file=<path>`: ScoreBatch behaviour.
//! - `stderr_bytes=<n>`: bytes written to stderr for every request.
//! - `alloc_mb=<n>`: Hello tries to reserve this much memory and reports the outcome.
//!
//! Hello's `build_id` carries a probe of the sandbox as seen from inside the process.

use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;

use sec_ckks::fake::{
    FAKE_PROFILE_NAME, encode_fake_ciphertext, fake_context_digest, fake_inner_product,
};
use sec_ckks::profile::query_digest;
use sec_ckks::protocol::{
    DecodedRequestError, HelloInfo, MsgType, PublicMaterial, Request, Response, WorkerContextInfo,
    WorkerErrorCode, read_frame_blocking, write_frame_blocking,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut key_dir = None;
    let mut public_only = false;
    let mut max_frame: u32 = 1 << 20;
    let mut i = 1;
    if args.get(1).map(String::as_str) != Some("serve") {
        std::process::exit(64);
    }
    i += 1;
    while i < args.len() {
        match args[i].as_str() {
            "--key-dir" => {
                key_dir = args.get(i + 1).cloned();
                i += 2;
            }
            "--max-frame-bytes" => {
                max_frame = args
                    .get(i + 1)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(max_frame);
                i += 2;
            }
            "--public-only" => {
                public_only = true;
                i += 1;
            }
            _ => std::process::exit(64),
        }
    }
    let Some(key_dir) = key_dir else {
        std::process::exit(64)
    };
    let scenario: HashMap<String, String> =
        std::fs::read_to_string(format!("{key_dir}/scenario.txt"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                l.split_once('=')
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            })
            .collect();
    let flag = |k: &str| scenario.get(k).map(String::as_str) == Some("1");
    let num = |k: &str| scenario.get(k).and_then(|v| v.parse::<u64>().ok());

    let mut seed = scenario
        .get("digest_seed")
        .cloned()
        .unwrap_or_else(|| "test".into());
    if flag("digest_per_process") {
        seed.push_str(&format!("-{}", std::process::id()));
    }
    let digest = fake_context_digest(seed.as_bytes());
    let slots = 4096u32;

    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    loop {
        let payload = match read_frame_blocking(&mut input, max_frame) {
            Ok(Some(p)) => p,
            Ok(None) => std::process::exit(0),
            Err(_) => std::process::exit(1),
        };
        if let Some(n) = num("stderr_bytes") {
            let _ = std::io::stderr().write_all(&vec![b'x'; n as usize]);
        }
        let response = match Request::decode(&payload, slots) {
            Err(DecodedRequestError::UnknownType(t)) => {
                Response::encode_error(t, WorkerErrorCode::UnsupportedMessage)
            }
            Err(DecodedRequestError::Malformed(_)) => {
                Response::encode_error(0, WorkerErrorCode::MalformedFrame)
            }
            Ok(Request::Hello { protocol_version }) => {
                if protocol_version != 1 {
                    Response::encode_error(MsgType::Hello as u8, WorkerErrorCode::ProtocolVersion)
                } else {
                    let build_id = probe(num("alloc_mb"));
                    encode(Response::Hello(HelloInfo {
                        protocol_version: 1,
                        build_id,
                        openfhe_version: "FAKE".into(),
                    }))
                }
            }
            Ok(Request::ContextInfo) => encode(Response::ContextInfo(WorkerContextInfo {
                context_digest: digest,
                profile_name: FAKE_PROFILE_NAME.into(),
                ring_dim: 0,
                slots,
                mult_depth: 0,
                scale_bits: 0,
                security_level_bits: 0,
                has_secret_key: !public_only,
            })),
            Ok(Request::ExportPublic) => encode(Response::ExportPublic(PublicMaterial {
                crypto_context: b"FAKE".to_vec(),
                public_key: seed.as_bytes().to_vec(),
            })),
            Ok(Request::Encrypt { vectors }) => encode(Response::Encrypt(
                vectors.iter().map(|v| encode_fake_ciphertext(v)).collect(),
            )),
            Ok(Request::ScoreBatch {
                plan,
                query_ct,
                record_cts,
            }) => {
                if let Some(ms) = num("score_sleep_ms") {
                    std::thread::sleep(Duration::from_millis(ms));
                }
                if flag("score_hang") {
                    std::thread::sleep(Duration::from_secs(3600));
                }
                if flag("score_spin") {
                    let mut x: u64 = 1;
                    loop {
                        x = std::hint::black_box(
                            x.wrapping_mul(6364136223846793005).wrapping_add(1),
                        );
                    }
                }
                if flag("score_crash") {
                    std::process::exit(3);
                }
                if let Some(path) = scenario.get("score_write_file") {
                    let mut f = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .unwrap_or_else(|_| std::process::exit(5));
                    // With RLIMIT_FSIZE=0 the kernel kills the process here (SIGXFSZ).
                    let _ = f.write_all(b"leak");
                    let _ = f.sync_all();
                }
                if flag("score_garbage") {
                    let _ = output.write_all(&[0, 0, 0, 3, 0xde, 0xad, 0xbe]);
                    let _ = output.flush();
                    continue;
                }
                if public_only {
                    Response::encode_error(MsgType::ScoreBatch as u8, WorkerErrorCode::NotPermitted)
                } else if plan.context_digest != digest {
                    Response::encode_error(
                        MsgType::ScoreBatch as u8,
                        WorkerErrorCode::ContextMismatch,
                    )
                } else if query_digest(query_ct) != plan.query_digest {
                    Response::encode_error(
                        MsgType::ScoreBatch as u8,
                        WorkerErrorCode::QueryDigestMismatch,
                    )
                } else if record_cts.len() != plan.expected_count as usize {
                    Response::encode_error(
                        MsgType::ScoreBatch as u8,
                        WorkerErrorCode::CountMismatch,
                    )
                } else {
                    match record_cts
                        .iter()
                        .map(|r| fake_inner_product(query_ct, r))
                        .collect::<Result<Vec<f64>, _>>()
                    {
                        Ok(scores) => encode(Response::ScoreBatch(scores)),
                        Err(_) => Response::encode_error(
                            MsgType::ScoreBatch as u8,
                            WorkerErrorCode::InvalidCiphertext,
                        ),
                    }
                }
            }
            Ok(Request::Shutdown) => {
                let _ = write_frame_blocking(&mut output, &encode(Response::Shutdown));
                std::process::exit(0);
            }
        };
        if write_frame_blocking(&mut output, &response).is_err() {
            std::process::exit(1);
        }
    }
}

fn encode(r: Response) -> Vec<u8> {
    r.encode()
        .unwrap_or_else(|_| Response::encode_error(r.msg_type() as u8, WorkerErrorCode::Internal))
}

/// Sandbox as observed from inside: environment size, cwd, open descriptors, rlimits and
/// whether a large allocation is possible.
fn probe(alloc_mb: Option<u64>) -> String {
    let env = std::env::vars_os().count();
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let fds = std::fs::read_dir("/proc/self/fd")
        .map(|d| d.count())
        .unwrap_or(0);
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    let limit = |name: &str| {
        limits
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l[name.len()..].split_whitespace().next().map(str::to_owned))
            .unwrap_or_default()
    };
    let alloc = alloc_mb.map(|mb| {
        let mut v: Vec<u8> = Vec::new();
        if v.try_reserve_exact((mb as usize) << 20).is_ok() {
            "ok"
        } else {
            "denied"
        }
    });
    format!(
        "probe;env={env};cwd={cwd};fds={fds};as={};cpu={};fsize={};nofile={};core={};alloc={}",
        limit("Max address space"),
        limit("Max cpu time"),
        limit("Max file size"),
        limit("Max open files"),
        limit("Max core file size"),
        alloc.unwrap_or("-"),
    )
}
