//! Spec §22 evaluation grid for trusted CKKS (real OpenFHE worker): `N × d × corpus`, every
//! combination reported as passed, failed or aborted (time or memory limit), with the maximum
//! absolute score error against plaintext, score-based top-10 recall of the full scan, latency
//! p50/p95/p99 per query, throughput, encryption time, ciphertext bytes/point and peak RSS of
//! the test process (the workers are separate processes, limited by the pool's rlimits).
//!
//! ```text
//! SEC_OPENFHE_WORKER=... cargo test --release -p sec-ckks --test quality_grid -- --ignored --nocapture
//! ```
//!
//! Environment (defaults in brackets): `SEC_GRID_N` [1000,10000,100000], `SEC_GRID_D`
//! [128,768,1536], `SEC_GRID_CORPORA` [uniform,clustered,duplicate,near_tie,outlier],
//! `SEC_GRID_QUERIES` [5], `SEC_GRID_CELL_TIMEOUT_S` [300], `SEC_GRID_MEM_BUDGET_MB` [4096],
//! `SEC_GRID_OUT` [`target/quality-grid/trusted-ckks`] (`.json`, `.md`).
//!
//! A cell passes when the maximum absolute error is ≤ 1e-4 (spec §22 "CKKS 오차") and every
//! returned hit's plaintext score reaches the plaintext 10th score minus 2e-4 (near-ties within
//! the error bound are interchangeable; spec §22 "CKKS 순위"). A cell whose ciphertexts would
//! not fit the memory budget, or that runs past its timeout, is reported as aborted.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sec_ckks::OpenFheWorkerBackend;
use sec_ckks::backend::{CkksBackend, ContextInfo};
use sec_ckks::pool::{ResourceLimits, WorkerPool, WorkerPoolConfig};
use sec_ckks::profile::query_digest;
use sec_ckks::protocol::EvalPlan;
use sec_protocol::profile::Distance;
use sec_protocol::sha256;

const PROFILE: &str = "ckks-v2-n8192-d2-s50";
const K: usize = 10;
const MAX_ABS_ERROR: f64 = 1e-4;
const CORPORA: [&str; 5] = ["uniform", "clustered", "duplicate", "near_tie", "outlier"];

fn env_list(name: &str, default: &str) -> Vec<usize> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_owned())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect()
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Deterministic xorshift64*.
struct Rng(u64);

impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        ((v >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    fn sym(&mut self) -> f64 {
        self.unit() * 2.0 - 1.0
    }
    fn gauss(&mut self) -> f64 {
        let (u1, u2) = (self.unit(), self.unit());
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
    fn vector(&mut self, d: usize) -> Vec<f64> {
        (0..d).map(|_| self.sym()).collect()
    }
}

fn normalize(mut v: Vec<f64>) -> Vec<f64> {
    let n = v.iter().map(|x| x * x).sum::<f64>().sqrt();
    v.iter_mut().for_each(|x| *x /= n);
    v
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn clustered(r: &mut Rng, n: usize, d: usize) -> Vec<Vec<f64>> {
    let centres: Vec<Vec<f64>> = (0..(n / 100).max(10)).map(|_| r.vector(d)).collect();
    (0..n)
        .map(|i| {
            centres[i % centres.len()]
                .iter()
                .map(|c| c + 0.3 * r.gauss())
                .collect()
        })
        .collect()
}

/// The five synthetic corpora of spec §22, normalized (cosine).
fn corpus(kind: &str, n: usize, d: usize) -> Vec<Vec<f64>> {
    let mut r = Rng(0x5EC0_u64 ^ ((n as u64) << 20) ^ d as u64);
    let raw = match kind {
        "uniform" => (0..n).map(|_| r.vector(d)).collect(),
        "clustered" => clustered(&mut r, n, d),
        "duplicate" => {
            let values = clustered(&mut r, n / 5, d);
            (0..n).map(|i| values[i % values.len()].clone()).collect()
        }
        "near_tie" => {
            let mut v = clustered(&mut r, n, d);
            for i in (1..n).step_by(4) {
                let prev = v[i - 1].clone();
                v[i] = prev.iter().map(|x| x * (1.0 + 1e-6 * r.gauss())).collect();
            }
            v
        }
        "outlier" => {
            let mut v = clustered(&mut r, n, d);
            for i in (0..n).step_by(20) {
                v[i] = r.vector(d).iter().map(|x| x * 20.0).collect();
            }
            v
        }
        other => panic!("unknown corpus {other}"),
    };
    raw.into_iter().map(normalize).collect()
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

fn plan(info: &ContextInfo, q: &[u8], n: usize) -> EvalPlan {
    EvalPlan {
        operation_id: "quality-grid".into(),
        query_digest: query_digest(q),
        context_digest: info.context_digest,
        revision: 1,
        metric: Distance::Cosine,
        expected_count: n as u32,
        result_mask: true,
    }
}

async fn backend(worker: &Path, keys: &Path) -> OpenFheWorkerBackend {
    let mut c = WorkerPoolConfig::new(worker, sha256(&std::fs::read(worker).unwrap()), keys);
    c.workers = 2;
    c.queue_capacity = 16;
    c.request_timeout = Duration::from_secs(600);
    c.startup_timeout = Duration::from_secs(120);
    c.limits = ResourceLimits {
        address_space_bytes: Some(4 << 30),
        cpu_seconds: None,
        open_files: 32,
    };
    let pool = Arc::new(WorkerPool::start(c).await.unwrap());
    OpenFheWorkerBackend::connect(pool, None).await.unwrap()
}

struct Deadline(Instant, Duration);

impl Deadline {
    fn check(&self) -> Result<(), String> {
        if self.0.elapsed() > self.1 {
            Err(format!("timeout {}s", self.1.as_secs()))
        } else {
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_cell(
    b: &OpenFheWorkerBackend,
    info: &ContextInfo,
    n: usize,
    d: usize,
    kind: &str,
    queries: usize,
    deadline: &Deadline,
    budget: u64,
) -> Result<String, String> {
    let data = corpus(kind, n, d);
    let probe = b.encrypt(&data[..1]).await.map_err(|e| e.message)?;
    let ct_bytes = probe[0].len() as u64;
    let est = ct_bytes * n as u64 + (n * d * 8) as u64;
    if est > budget {
        return Err(format!(
            "memory estimate {} MiB > budget {} MiB",
            est >> 20,
            budget >> 20
        ));
    }
    let t = Instant::now();
    let mut cts = Vec::with_capacity(n);
    for chunk in data.chunks(32) {
        cts.extend(b.encrypt(chunk).await.map_err(|e| e.message)?);
        deadline.check()?;
    }
    let encrypt_ms = t.elapsed().as_millis();
    let mut r = Rng(0xC0DE ^ n as u64);
    let mut lat = Vec::new();
    let mut max_err = 0.0f64;
    let mut ranking_ok = true;
    let started = Instant::now();
    for qi in 0..queries {
        let q = if qi % 2 == 0 {
            let base = &data[(r.unit() * n as f64) as usize % n];
            normalize(base.iter().map(|x| x + 0.05 * r.gauss()).collect())
        } else {
            normalize(r.vector(d))
        };
        let q_ct = b
            .encrypt(std::slice::from_ref(&q))
            .await
            .map_err(|e| e.message)?
            .remove(0);
        let t = Instant::now();
        let mut scores = Vec::with_capacity(n);
        for chunk in cts.chunks(64) {
            let refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
            scores.extend(
                b.score_batch(&plan(info, &q_ct, refs.len()), &q_ct, &refs)
                    .await
                    .map_err(|e| e.message)?,
            );
            deadline.check()?;
        }
        lat.push(t.elapsed().as_secs_f64() * 1e3);
        let plain: Vec<f64> = data.iter().map(|v| dot(&q, v)).collect();
        for (s, p) in scores.iter().zip(&plain) {
            max_err = max_err.max((s - p).abs());
        }
        // Top-k by CKKS score vs the plaintext k-th score.
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| scores[b].total_cmp(&scores[a]).then(a.cmp(&b)));
        let mut sorted_plain = plain.clone();
        sorted_plain.sort_by(|a, b| b.total_cmp(a));
        let kth = sorted_plain[K.min(n) - 1];
        if order[..K.min(n)]
            .iter()
            .any(|&i| plain[i] < kth - 2.0 * MAX_ABS_ERROR)
        {
            ranking_ok = false;
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    lat.sort_by(f64::total_cmp);
    let passed = max_err <= MAX_ABS_ERROR && ranking_ok;
    Ok(format!(
        "{{\"n\":{n},\"d\":{d},\"corpus\":\"{kind}\",\"status\":\"{}\",\"max_abs_error\":{max_err:.3e},\
         \"ranking_ok\":{ranking_ok},\"latency_ms_p50\":{:.1},\"latency_ms_p95\":{:.1},\
         \"latency_ms_p99\":{:.1},\"throughput_qps\":{:.4},\"ciphertext_bytes_per_point\":{ct_bytes},\
         \"encrypt_ms\":{encrypt_ms},\"peak_rss_kib\":{},\"queries\":{queries}}}",
        if passed { "passed" } else { "failed" },
        percentile(&lat, 0.5),
        percentile(&lat, 0.95),
        percentile(&lat, 0.99),
        queries as f64 / elapsed,
        peak_rss_kib(),
    ))
}

/// A reason string safe inside a JSON string literal and a markdown table cell.
fn json_str(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '"' | '\\' | '|' => '\'',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn field<'a>(json: &'a str, key: &str) -> &'a str {
    let pat = format!("\"{key}\":");
    json.find(&pat)
        .map(|i| {
            let rest = &json[i + pat.len()..];
            match rest.strip_prefix('"') {
                // String values never contain quotes (`json_str` replaces them).
                Some(s) => &s[..s.find('"').unwrap_or(s.len())],
                None => &rest[..rest.find([',', '}']).unwrap_or(rest.len())],
            }
        })
        .unwrap_or("")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "spec §22 CKKS evaluation grid (long-running): run with --ignored in release"]
async fn quality_grid() {
    let Some(worker) = std::env::var_os("SEC_OPENFHE_WORKER").map(PathBuf::from) else {
        assert!(
            std::env::var("SEC_REQUIRE_OPENFHE").as_deref() != Ok("1"),
            "SEC_REQUIRE_OPENFHE=1 but SEC_OPENFHE_WORKER is not set"
        );
        println!("skipped: SEC_OPENFHE_WORKER is not set");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let keys = tmp.path().join("keys");
    let out = std::process::Command::new(&worker)
        .args(["keygen", "--profile", PROFILE, "--key-dir"])
        .arg(&keys)
        .output()
        .unwrap();
    assert!(out.status.success(), "keygen failed");
    let b = backend(&worker, &keys).await;
    let info = b.context_info().await.unwrap();
    let ns = env_list("SEC_GRID_N", "1000,10000,100000");
    let ds = env_list("SEC_GRID_D", "128,768,1536");
    let kinds: Vec<String> = std::env::var("SEC_GRID_CORPORA")
        .unwrap_or_else(|_| CORPORA.join(","))
        .split(',')
        .map(str::to_owned)
        .collect();
    let queries = env_u64("SEC_GRID_QUERIES", 5) as usize;
    let timeout = Duration::from_secs(env_u64("SEC_GRID_CELL_TIMEOUT_S", 300));
    let budget = env_u64("SEC_GRID_MEM_BUDGET_MB", 4096) << 20;
    let out = PathBuf::from(std::env::var("SEC_GRID_OUT").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/quality-grid/trusted-ckks"
        )
        .into()
    }));
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let mut rows = Vec::new();
    for &n in &ns {
        for &d in &ds {
            for kind in &kinds {
                assert!(CORPORA.contains(&kind.as_str()), "unknown corpus {kind}");
                let row = if d > info.slots as usize {
                    format!(
                        "{{\"n\":{n},\"d\":{d},\"corpus\":\"{kind}\",\"status\":\"aborted\",\"reason\":\"d > slots\"}}"
                    )
                } else {
                    let deadline = Deadline(Instant::now(), timeout);
                    match run_cell(&b, &info, n, d, kind, queries, &deadline, budget).await {
                        Ok(r) => r,
                        Err(reason) => format!(
                            "{{\"n\":{n},\"d\":{d},\"corpus\":\"{kind}\",\"status\":\"aborted\",\"reason\":\"{}\"}}",
                            json_str(&reason)
                        ),
                    }
                };
                println!("{row}");
                rows.push(row);
            }
        }
    }
    let mut json = std::fs::File::create(out.with_extension("json")).unwrap();
    writeln!(json, "[\n  {}\n]", rows.join(",\n  ")).unwrap();
    let mut md = std::fs::File::create(out.with_extension("md")).unwrap();
    writeln!(
        md,
        "| N | d | corpus | status | max abs error | ranking | p50 / p95 / p99 ms | qps | ct bytes/point | encrypt ms | peak RSS KiB | note |\n\
         | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    )
    .unwrap();
    for r in &rows {
        writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} | {} / {} / {} | {} | {} | {} | {} | {} |",
            field(r, "n"),
            field(r, "d"),
            field(r, "corpus"),
            field(r, "status"),
            field(r, "max_abs_error"),
            field(r, "ranking_ok"),
            field(r, "latency_ms_p50"),
            field(r, "latency_ms_p95"),
            field(r, "latency_ms_p99"),
            field(r, "throughput_qps"),
            field(r, "ciphertext_bytes_per_point"),
            field(r, "encrypt_ms"),
            field(r, "peak_rss_kib"),
            field(r, "reason"),
        )
        .unwrap();
    }
    println!("grid results: {}.{{json,md}}", out.display());
    assert!(
        rows.iter().any(|r| field(r, "status") != "aborted"),
        "every grid cell was aborted"
    );
}
