//! Spec §22 evaluation grid for the private index: `N × d × corpus`, every combination
//! reported as passed, failed or aborted (time or memory limit), with recall@10 against an
//! independent brute-force oracle, latency p50/p95/p99, throughput, peak RSS, bytes/query,
//! build, checkpoint and recovery time.
//!
//! ```text
//! cargo test --release -p sec-private-index --test quality_grid -- --ignored --nocapture
//! ```
//!
//! Each cell runs in a child process (this test binary re-executed with `SEC_GRID_CELL`) under
//! a wall-clock timeout and an address-space limit, so a cell that is too large is reported as
//! aborted instead of hanging or exhausting the machine. Results: `SEC_GRID_OUT` (default
//! `target/quality-grid/private-index`) `.json` and `.md`; CI uploads them as an artifact.
//!
//! Environment (defaults in brackets): `SEC_GRID_N` [1000,10000,100000], `SEC_GRID_D`
//! [128,768,1536], `SEC_GRID_CORPORA` [uniform,clustered,duplicate,near_tie,outlier],
//! `SEC_GRID_QUERIES` [20], `SEC_GRID_CELL_TIMEOUT_S` [180], `SEC_GRID_MEM_BUDGET_MB` [4096],
//! `SEC_GRID_BUDGET_PERCENT` [unset: `tuning::recommended`] (layer-0 fetch budget per search
//! as a percentage of N).
//!
//! A cell passes with mean recall@10 ≥ 0.95 and p10 ≥ 0.90 (spec §22). Recall is score-based:
//! a hit counts when its true score reaches the oracle's 10th score, so tied copies
//! (duplicate, near-tie corpora) are interchangeable. DB WAL bytes are not measured here (the
//! grid runs on `FakeServer`); PostgreSQL WAL is covered by the sec-service leakage test.

mod common;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use sec_private_index::codec::NodeLayout;
use sec_private_index::testing::{FaultAction, FaultPoint, TranscriptEvent};
use sec_private_index::tuning;
use sec_protocol::manifest::OramParams;
use sec_protocol::profile::Distance;

const K: usize = 10;
const CORPORA: [&str; 5] = ["uniform", "clustered", "duplicate", "near_tie", "outlier"];

fn env_list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_owned())
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn round_up(n: u64, to: u64) -> u64 {
    n.div_ceil(to) * to
}

/// Grid parameters of one cell: `sec_private_index::tuning::recommended` within the grid's
/// limits (64 paths per round, the hard maximum; 4096 windows).
/// `SEC_GRID_BUDGET_PERCENT` overrides the layer-0 budget as a percentage of N.
fn cell_params(n: usize, d: u32) -> Params {
    let z = 4u32;
    let leaves = (2 * n as u64).div_ceil(u64::from(z)).max(8);
    let h = 64 - (leaves - 1).leading_zeros();
    let fraction = std::env::var("SEC_GRID_BUDGET_PERCENT")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .map(|p| p / 100.0);
    let rec = tuning::recommended(n as u32, d, fraction, 64, 4096 - 2);
    let hnsw = rec.hnsw.clone();
    let probe = OramParams {
        tree_height: h,
        bucket_size: z,
        block_size_bytes: 1 << 20,
    };
    let block = round_up(
        NodeLayout::new(d, &hnsw, &probe).unwrap().min_block_size(),
        16,
    ) as u32;
    Params {
        n,
        dim: d,
        hnsw,
        hnsw_oram: OramParams {
            tree_height: h,
            bucket_size: z,
            block_size_bytes: block,
        },
        result_oram: OramParams {
            tree_height: h,
            bucket_size: z,
            block_size_bytes: 64,
        },
        budget: rec.budget(2, 5, K as u32),
        max_stash: 96,
        distance: Distance::Cosine,
        ids_hidden: true,
        // Large cells write back more than the 64 MiB default; the grid measures, not limits.
        writeback_bytes: Some(u32::MAX),
    }
}

/// Rough peak memory of a cell: both trees held as plaintext and ciphertext plus the corpus.
fn memory_estimate(p: &Params) -> u64 {
    let tree = |o: &OramParams| {
        ((1u64 << (o.tree_height + 1)) - 1)
            * u64::from(o.bucket_size)
            * u64::from(o.block_size_bytes)
    };
    3 * (tree(&p.hnsw_oram) + tree(&p.result_oram)) + 3 * p.n as u64 * u64::from(p.dim) * 4
}

struct Rng(ChaCha20Rng);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(ChaCha20Rng::seed_from_u64(seed))
    }
    fn unit(&mut self) -> f64 {
        ((self.0.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    fn gauss(&mut self) -> f64 {
        let (u1, u2) = (self.unit(), self.unit());
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
    fn uniform(&mut self, d: usize) -> Vec<f32> {
        (0..d).map(|_| (self.unit() * 2.0 - 1.0) as f32).collect()
    }
}

/// The five synthetic corpora of spec §22.
fn corpus(kind: &str, n: usize, d: usize) -> Vec<Vec<f32>> {
    let mut r = Rng::new(0x5EC0 + n as u64 + d as u64);
    let clusters = (n / 100).max(10);
    match kind {
        "uniform" => (0..n).map(|_| r.uniform(d)).collect(),
        "clustered" => clustered(n, d, clusters, 0.3, 91),
        // n/5 distinct values, five interleaved exact copies each.
        "duplicate" => {
            let values = clustered(n / 5, d, clusters, 0.3, 92);
            (0..n).map(|i| values[i % values.len()].clone()).collect()
        }
        // Every 4th point is a relative 1e-6 perturbation of the previous one.
        "near_tie" => {
            let mut v = clustered(n, d, clusters, 0.3, 93);
            for i in (1..n).step_by(4) {
                let prev = v[i - 1].clone();
                v[i] = prev
                    .iter()
                    .map(|x| (f64::from(*x) * (1.0 + 1e-6 * r.gauss())) as f32)
                    .collect();
            }
            v
        }
        // Clustered with 5 % uniform outliers at 20× the scale (direction matters for cosine).
        "outlier" => {
            let mut v = clustered(n, d, clusters, 0.3, 94);
            for i in (0..n).step_by(20) {
                v[i] = r.uniform(d).iter().map(|x| x * 20.0).collect();
            }
            v
        }
        other => panic!("unknown corpus {other}"),
    }
}

/// Queries: half perturbed corpus points, half fresh uniform directions.
fn queries(data: &[Vec<f32>], count: usize) -> Vec<Vec<f32>> {
    let mut r = Rng::new(0xC0DE + data.len() as u64);
    (0..count)
        .map(|i| {
            if i % 2 == 0 {
                let base = &data[(r.0.next_u64() as usize) % data.len()];
                base.iter()
                    .map(|x| (f64::from(*x) + 0.05 * r.gauss()) as f32)
                    .collect()
            } else {
                r.uniform(data[0].len())
            }
        })
        .collect()
}

fn cosine(q: &[f32], v: &[f32]) -> f64 {
    let dot: f64 = q
        .iter()
        .zip(v)
        .map(|(a, b)| f64::from(*a) * f64::from(*b))
        .sum();
    let n = |x: &[f32]| x.iter().map(|y| f64::from(*y).powi(2)).sum::<f64>().sqrt();
    dot / (n(q) * n(v))
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

fn peak_rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Wire bytes of everything in the transcript (window responses + writeback), and what the
/// same transcript cost before read windows elided buckets already served in the session.
fn transcript_bytes(events: &[TranscriptEvent]) -> (u64, u64) {
    let mut len: BTreeMap<String, u64> = BTreeMap::new();
    for e in events {
        if let TranscriptEvent::Read {
            index,
            ciphertext_lens,
            ..
        } = e
            && let Some(l) = ciphertext_lens.iter().max()
        {
            len.insert(index.clone(), *l as u64);
        }
    }
    let (mut sent, mut unelided) = (0u64, 0u64);
    for e in events {
        match e {
            TranscriptEvent::Read {
                index,
                buckets,
                elided,
                ..
            } => {
                let l = len.get(index).copied().unwrap_or(0);
                sent += *buckets as u64 * l;
                unelided += (*buckets + *elided) as u64 * l;
            }
            TranscriptEvent::Commit {
                writeback,
                ciphertext_lens,
                ..
            } => {
                let w = writeback.iter().map(|(_, b)| *b as u64).sum::<u64>()
                    * ciphertext_lens.iter().max().copied().unwrap_or(0) as u64;
                sent += w;
                unelided += w;
            }
            _ => {}
        }
    }
    (sent, unelided)
}

/// One cell, in the child process. Prints one `GRID-RESULT {json}` line.
fn run_cell(n: usize, d: u32, kind: &str, query_count: usize) -> String {
    let p = cell_params(n, d);
    let data = corpus(kind, n, d as usize);
    let qs = queries(&data, query_count);
    let dir = tempfile::tempdir().unwrap();
    let rt = rt();
    let started = Instant::now();
    let (s, mut c) = loaded(&p, &data, dir.path());
    let build_ms = started.elapsed().as_millis();
    let checkpoint_bytes = std::fs::metadata(dir.path().join("checkpoint.qcp"))
        .map(|m| m.len())
        .unwrap_or(0);
    let mut lat = Vec::with_capacity(qs.len());
    let mut recalls = Vec::with_capacity(qs.len());
    s.clear_transcript();
    let total = Instant::now();
    for q in &qs {
        let t = Instant::now();
        let hits = rt.block_on(c.search(q, K)).unwrap();
        lat.push(t.elapsed().as_secs_f64() * 1e3);
        let mut scores: Vec<f64> = data.iter().map(|v| cosine(q, v)).collect();
        scores.sort_by(|a, b| b.total_cmp(a));
        let kth = scores[K - 1];
        let ok = hits
            .iter()
            .filter(|h| cosine(q, &data[doc_index(&h.logical_id)]) >= kth - 1e-6)
            .count();
        recalls.push(ok as f64 / K as f64);
    }
    let elapsed = total.elapsed().as_secs_f64();
    let (sent, unelided) = transcript_bytes(&s.transcript());
    let bytes_per_query = sent / qs.len() as u64;
    let unelided_bytes_per_query = unelided / qs.len() as u64;
    // Checkpoint: reopen the client from disk.
    drop(c);
    let t = Instant::now();
    let mut c = client(&p, dir.path(), &s);
    let checkpoint_load_ms = t.elapsed().as_millis();
    // Recovery: crash the server before the commit applies, then recover the operation.
    s.inject(FaultPoint::Commit, FaultAction::FailBefore);
    assert!(rt.block_on(c.search(&qs[0], K)).is_err());
    s.clear_faults();
    let t = Instant::now();
    rt.block_on(c.recover()).unwrap();
    let recovery_ms = t.elapsed().as_millis();
    audit(&p, &c, &s);
    recalls.sort_by(f64::total_cmp);
    lat.sort_by(f64::total_cmp);
    let mean = recalls.iter().sum::<f64>() / recalls.len() as f64;
    let p10 = percentile(&recalls, 0.1);
    let passed = mean >= 0.95 && p10 >= 0.90;
    format!(
        "{{\"n\":{n},\"d\":{d},\"corpus\":\"{kind}\",\"status\":\"{}\",\"recall_mean\":{mean:.4},\
         \"recall_p10\":{p10:.4},\"latency_ms_p50\":{:.1},\"latency_ms_p95\":{:.1},\
         \"latency_ms_p99\":{:.1},\"throughput_qps\":{:.3},\"bytes_per_query\":{bytes_per_query},\
         \"unelided_bytes_per_query\":{unelided_bytes_per_query},\"peak_rss_kib\":{},\"build_ms\":{build_ms},\"checkpoint_bytes\":{checkpoint_bytes},\
         \"checkpoint_load_ms\":{checkpoint_load_ms},\"recovery_ms\":{recovery_ms},\
         \"queries\":{},\"db_wal_bytes\":null}}",
        if passed { "passed" } else { "failed" },
        percentile(&lat, 0.5),
        percentile(&lat, 0.95),
        percentile(&lat, 0.99),
        qs.len() as f64 / elapsed,
        peak_rss_kib().unwrap_or(0),
        qs.len(),
    )
}

/// Child entry point: does nothing unless `SEC_GRID_CELL=n,d,corpus` is set.
#[test]
#[ignore = "spec §22 grid cell; driven by quality_grid"]
fn quality_grid_cell() {
    let Ok(cell) = std::env::var("SEC_GRID_CELL") else {
        return;
    };
    let parts: Vec<&str> = cell.split(',').collect();
    let (n, d, kind) = (
        parts[0].parse().unwrap(),
        parts[1].parse().unwrap(),
        parts[2],
    );
    let line = run_cell(n, d, kind, env_u64("SEC_GRID_QUERIES", 20) as usize);
    println!("GRID-RESULT {line}");
}

fn aborted(n: &str, d: &str, kind: &str, reason: &str) -> String {
    format!(
        "{{\"n\":{n},\"d\":{d},\"corpus\":\"{kind}\",\"status\":\"aborted\",\"reason\":\"{}\"}}",
        json_str(reason)
    )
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

/// Run one cell child under `timeout`: `(exit status, None on timeout; stdout; stderr)`.
///
/// Both pipes are drained on threads while the child runs, so a cell that prints more than a
/// pipe buffer does not block and get reported as a timeout. The child gets its own `TMPDIR`
/// inside a directory owned by this process and removed when the child is gone, so a killed
/// cell leaves no temporary files behind.
fn run_child(
    mut cmd: Command,
    timeout: Duration,
) -> (Option<std::process::ExitStatus>, String, String) {
    use std::io::Read as _;
    let cell_tmp = tempfile::tempdir().unwrap();
    let mut child = cmd
        .env("TMPDIR", cell_tmp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |r: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    };
    let out = drain(
        child
            .stdout
            .take()
            .map(|o| Box::new(o) as Box<dyn std::io::Read + Send>),
    );
    let err = drain(
        child
            .stderr
            .take()
            .map(|e| Box::new(e) as Box<dyn std::io::Read + Send>),
    );
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break Some(s);
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    drop(cell_tmp);
    (status, stdout, stderr)
}

#[test]
fn grid_child_output_is_drained_while_it_runs() {
    // Regression: the pipes used to be read only after exit, so a child writing more than the
    // pipe buffer blocked forever and was reported as a timeout.
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg("head -c 1048576 /dev/zero | tr '\\0' x; head -c 262144 /dev/zero >&2; echo; echo GRID-RESULT ok");
    let (status, stdout, stderr) = run_child(cmd, Duration::from_secs(20));
    assert!(status.is_some_and(|s| s.success()), "child did not finish");
    assert!(stdout.len() > 1 << 20 && stdout.contains("GRID-RESULT ok"));
    assert_eq!(stderr.len(), 262144);
}

#[test]
fn killed_grid_child_leaves_no_temp_files() {
    // Regression: a cell killed at the timeout left its tempdir (and checkpoint) behind.
    let mark = tempfile::tempdir().unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg("d=$(mktemp -d) && echo \"$d\" > \"$0\" && exec sleep 30")
        .arg(mark.path().join("dir"));
    let (status, _, _) = run_child(cmd, Duration::from_millis(500));
    assert!(status.is_none(), "child should have been killed");
    let leaked = std::fs::read_to_string(mark.path().join("dir")).unwrap();
    assert!(!leaked.trim().is_empty());
    assert!(
        !std::path::Path::new(leaked.trim()).exists(),
        "tempdir of a killed cell survived: {leaked}"
    );
}

#[test]
#[ignore = "spec §22 evaluation grid (long-running): run with --ignored in release"]
fn quality_grid() {
    if std::env::var("SEC_GRID_CELL").is_ok() {
        return;
    }
    let ns = env_list("SEC_GRID_N", "1000,10000,100000");
    let ds = env_list("SEC_GRID_D", "128,768,1536");
    let kinds = env_list("SEC_GRID_CORPORA", &CORPORA.join(","));
    let timeout = Duration::from_secs(env_u64("SEC_GRID_CELL_TIMEOUT_S", 180));
    let budget_mb = env_u64("SEC_GRID_MEM_BUDGET_MB", 4096);
    let out = PathBuf::from(std::env::var("SEC_GRID_OUT").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/quality-grid/private-index"
        )
        .into()
    }));
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut rows = Vec::new();
    for n in &ns {
        for d in &ds {
            for kind in &kinds {
                assert!(CORPORA.contains(&kind.as_str()), "unknown corpus {kind}");
                let p = cell_params(n.parse().unwrap(), d.parse().unwrap());
                let est_mb = memory_estimate(&p) >> 20;
                let row = if est_mb > budget_mb {
                    aborted(
                        n,
                        d,
                        kind,
                        &format!("memory estimate {est_mb} MiB > budget {budget_mb} MiB"),
                    )
                } else {
                    // ulimit -v bounds the child's address space (KiB): allocation failure aborts it.
                    let mut cmd = Command::new("sh");
                    cmd.arg("-c")
                        .arg(format!(
                            "ulimit -v {}; exec \"$0\" \"$@\"",
                            budget_mb * 2 * 1024
                        ))
                        .arg(&exe)
                        .args([
                            "--exact",
                            "quality_grid_cell",
                            "--ignored",
                            "--nocapture",
                            "--test-threads=1",
                        ])
                        .env("SEC_GRID_CELL", format!("{n},{d},{kind}"));
                    let (status, stdout, stderr) = run_child(cmd, timeout);
                    let line = stdout
                        .lines()
                        .find_map(|l| l.split_once("GRID-RESULT ").map(|(_, r)| r.to_owned()));
                    match (status, line) {
                        (None, _) => {
                            aborted(n, d, kind, &format!("timeout {}s", timeout.as_secs()))
                        }
                        (Some(_), Some(l)) => l,
                        (Some(s), None) => {
                            // The panic message names the error (e.g. a limit) when there is one.
                            let why: String = stderr
                                .lines()
                                .chain(stdout.lines())
                                .find_map(|l| l.split_once("value: ").map(|(_, r)| r.to_owned()))
                                .unwrap_or_else(|| format!("child exited {s} (memory limit?)"))
                                .chars()
                                .filter(|c| *c != '"' && *c != '\\')
                                .take(160)
                                .collect();
                            aborted(n, d, kind, &format!("error: {why}"))
                        }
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
        "| N | d | corpus | status | recall mean / p10 | p50 / p95 / p99 ms | qps | bytes/query | bytes/query without elision | peak RSS KiB | build ms | checkpoint load ms | recovery ms | note |\n\
         | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    )
    .unwrap();
    for r in &rows {
        writeln!(
            md,
            "| {} | {} | {} | {} | {} / {} | {} / {} / {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            field(r, "n"),
            field(r, "d"),
            field(r, "corpus"),
            field(r, "status"),
            field(r, "recall_mean"),
            field(r, "recall_p10"),
            field(r, "latency_ms_p50"),
            field(r, "latency_ms_p95"),
            field(r, "latency_ms_p99"),
            field(r, "throughput_qps"),
            field(r, "bytes_per_query"),
            field(r, "unelided_bytes_per_query"),
            field(r, "peak_rss_kib"),
            field(r, "build_ms"),
            field(r, "checkpoint_load_ms"),
            field(r, "recovery_ms"),
            field(r, "reason"),
        )
        .unwrap();
    }
    println!("grid results: {}.{{json,md}}", out.display());
    // The grid reports; it fails only when no cell ran at all (a broken harness).
    assert!(
        rows.iter().any(|r| field(r, "status") != "aborted"),
        "every grid cell was aborted"
    );
}
