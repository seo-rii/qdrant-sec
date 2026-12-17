//! Real OpenFHE CKKS tests (spec §22 "real CKKS", "CKKS error", "CKKS ranking").
//!
//! Environment (design doc §0):
//! - `SEC_OPENFHE_WORKER`: path of the built `openfhe-ckks-worker` (required to run).
//! - `SEC_OPENFHE_KEY_DIR`: optional existing key directory; otherwise every test runs
//!   `keygen` into its own temporary directory.
//! - `SEC_REQUIRE_OPENFHE=1`: fail instead of skipping when the worker is not configured.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sec_ckks::OpenFheWorkerBackend;
use sec_ckks::backend::{BackendPolicy, CkksBackend, ContextInfo, ensure_backend_allowed};
use sec_ckks::pool::{ResourceLimits, WorkerPool, WorkerPoolConfig};
use sec_ckks::profile::{self, query_digest};
use sec_ckks::protocol::{EvalPlan, MsgType, PublicMaterial, Request, Response};
use sec_ckks::scan::{ScanPlan, SourceRecord, VecSource, full_scan_top_k};
use sec_ckks::topk::{Scored, select_top_k};
use sec_protocol::ids::LogicalId;
use sec_protocol::profile::Distance;
use sec_protocol::{ErrorCode, SecError, sha256};

const N8192: &str = "ckks-v2-n8192-d2-s50";
const N16384: &str = "ckks-v2-n16384-d2-s50";
const MAX_ABS_ERROR: f64 = 1e-4;

fn worker_path() -> Option<PathBuf> {
    match std::env::var_os("SEC_OPENFHE_WORKER") {
        Some(p) => {
            let p = PathBuf::from(p);
            assert!(p.is_file(), "SEC_OPENFHE_WORKER does not point to a file");
            Some(std::fs::canonicalize(p).unwrap())
        }
        None => {
            if std::env::var("SEC_REQUIRE_OPENFHE").as_deref() == Ok("1") {
                panic!("SEC_REQUIRE_OPENFHE=1 but SEC_OPENFHE_WORKER is not set");
            }
            println!("skipped: SEC_OPENFHE_WORKER is not set (real OpenFHE CKKS tests)");
            None
        }
    }
}

/// A key directory: either the configured one or a fresh keygen in a temp dir.
struct Keys {
    _tmp: Option<tempfile::TempDir>,
    dir: PathBuf,
}

fn keygen(worker: &Path, profile_name: &str) -> Keys {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("keys");
    let started = Instant::now();
    let out = std::process::Command::new(worker)
        .args(["keygen", "--profile", profile_name, "--key-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    println!("timing: keygen {profile_name}: {:?}", started.elapsed());
    Keys {
        _tmp: Some(tmp),
        dir,
    }
}

fn keys(worker: &Path, profile_name: &str) -> Keys {
    if let Some(dir) = std::env::var_os("SEC_OPENFHE_KEY_DIR") {
        let dir = std::fs::canonicalize(dir).unwrap();
        let text = std::fs::read_to_string(dir.join("profile.txt")).unwrap();
        if text.lines().next() == Some(&format!("profile={profile_name}")) {
            return Keys { _tmp: None, dir };
        }
    }
    keygen(worker, profile_name)
}

fn pool_config(worker: &Path, keys: &Path) -> WorkerPoolConfig {
    let mut c = WorkerPoolConfig::new(worker, sha256(&std::fs::read(worker).unwrap()), keys);
    c.workers = 2;
    c.queue_capacity = 16;
    c.request_timeout = Duration::from_secs(300);
    c.startup_timeout = Duration::from_secs(120);
    c.limits = ResourceLimits {
        address_space_bytes: Some(4 << 30),
        cpu_seconds: Some(1800),
        open_files: 32,
    };
    c
}

async fn backend(worker: &Path, keys: &Path) -> OpenFheWorkerBackend {
    let pool = Arc::new(WorkerPool::start(pool_config(worker, keys)).await.unwrap());
    let started = Instant::now();
    let b = OpenFheWorkerBackend::connect(pool, None).await.unwrap();
    println!(
        "timing: worker start + handshake + verify: {:?}",
        started.elapsed()
    );
    b
}

/// Deterministic xorshift64* generator.
struct Rng(u64);

impl Rng {
    fn next_f64(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (v >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0
    }

    fn vector(&mut self, dim: usize) -> Vec<f64> {
        (0..dim).map(|_| self.next_f64()).collect()
    }
}

fn normalize(mut v: Vec<f64>) -> Vec<f64> {
    let n = v.iter().map(|x| x * x).sum::<f64>().sqrt();
    assert!(n > 0.0);
    v.iter_mut().for_each(|x| *x /= n);
    v
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

struct Corpus {
    query: Vec<f64>,
    ids: Vec<String>,
    vectors: Vec<Vec<f64>>,
}

/// 64 random unit vectors, plus near-ties (relative perturbations 1e-6 and 1e-11) and exact
/// duplicates of the four vectors closest to the query: 80 vectors in total.
fn corpus(dim: usize, seed: u64) -> Corpus {
    let mut rng = Rng(seed);
    let base: Vec<Vec<f64>> = (0..64).map(|_| normalize(rng.vector(dim))).collect();
    let query = normalize(
        base[0]
            .iter()
            .zip(&base[1])
            .zip(rng.vector(dim))
            .map(|((a, b), n)| a + 0.6 * b + 0.3 * n)
            .collect(),
    );
    let mut order: Vec<usize> = (0..64).collect();
    order.sort_by(|&a, &b| dot(&base[b], &query).total_cmp(&dot(&base[a], &query)));
    let mut vectors = base.clone();
    let mut kinds = vec!["base".to_owned(); 64];
    for &i in &order[..4] {
        for (eps, kind) in [(1e-6, "near-tie-1e-6"), (1e-11, "near-tie-1e-11")] {
            let noise = rng.vector(dim);
            vectors.push(normalize(
                base[i]
                    .iter()
                    .zip(&noise)
                    .map(|(x, n)| x + eps * n)
                    .collect(),
            ));
            kinds.push(format!("{kind}-of-{i}"));
        }
        vectors.push(base[i].clone());
        kinds.push(format!("duplicate-of-{i}"));
        vectors.push(base[i].clone());
        kinds.push(format!("duplicate2-of-{i}"));
    }
    let ids = kinds
        .iter()
        .enumerate()
        .map(|(n, k)| format!("d{dim}-{n:03}-{k}"))
        .collect();
    Corpus {
        query,
        ids,
        vectors,
    }
}

async fn encrypt_all<B: CkksBackend + ?Sized>(b: &B, vectors: &[Vec<f64>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for chunk in vectors.chunks(32) {
        out.extend(b.encrypt(chunk).await.unwrap());
    }
    out
}

fn plan(info: &ContextInfo, q: &[u8], n: usize, mask: bool) -> EvalPlan {
    EvalPlan {
        operation_id: "real-openfhe-test".into(),
        query_digest: query_digest(q),
        context_digest: info.context_digest,
        revision: 1,
        metric: Distance::Cosine,
        expected_count: n as u32,
        result_mask: mask,
    }
}

async fn score_all<B: CkksBackend + ?Sized>(
    b: &B,
    info: &ContextInfo,
    q: &[u8],
    cts: &[Vec<u8>],
    mask: bool,
) -> Vec<f64> {
    let mut out = Vec::new();
    for chunk in cts.chunks(16) {
        let refs: Vec<&[u8]> = chunk.iter().map(|c| c.as_slice()).collect();
        out.extend(
            b.score_batch(&plan(info, q, refs.len(), mask), q, &refs)
                .await
                .unwrap(),
        );
    }
    out
}

#[tokio::test]
async fn real_keygen_encrypt_eval_decrypt_and_context_verification() {
    let Some(worker) = worker_path() else { return };
    let keys = keys(&worker, N8192);
    let b = backend(&worker, &keys.dir).await;
    let info = b.context_info().await.unwrap();
    assert!(info.real_backend);
    ensure_backend_allowed(&info, BackendPolicy::RealOnly).unwrap();
    let p = profile::find(&info.profile_name).unwrap();
    assert_eq!(info.ring_dim, p.ring_dim);
    assert_eq!(info.slots, p.slots);
    assert_eq!(info.security_level_bits, 128);
    assert!(info.has_secret_key);
    let hello = b.pool().worker_hello().unwrap();
    assert!(
        hello
            .openfhe_version
            .starts_with("1.6.1+b59e1f291965f14fbee5172cd83a20f5b856204f")
    );

    // Offline digest CLI agrees with the running worker and the Rust recomputation.
    let out = std::process::Command::new(&worker)
        .args(["digest", "--key-dir"])
        .arg(&keys.dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        info.context_digest.to_b64()
    );
    let public = b.export_public().await.unwrap();
    assert_eq!(
        profile::context_digest(
            &info.profile_name,
            &public.crypto_context,
            &public.public_key
        ),
        info.context_digest
    );

    let started = Instant::now();
    let cts = b
        .encrypt(&[vec![0.6, 0.8], vec![0.8, -0.6], vec![1.0, 0.0]])
        .await
        .unwrap();
    println!(
        "timing: encrypt 3 x dim 2: {:?} ({} bytes/ciphertext)",
        started.elapsed(),
        cts[0].len()
    );
    let started = Instant::now();
    let refs: Vec<&[u8]> = cts.iter().map(|c| c.as_slice()).collect();
    let s = b
        .score_batch(&plan(&info, &cts[0], 3, true), &cts[0], &refs)
        .await
        .unwrap();
    println!("timing: score 3 records (mask): {:?}", started.elapsed());
    for (got, want) in s.iter().zip([1.0, 0.0, 0.6]) {
        assert!((got - want).abs() < MAX_ABS_ERROR, "{got} vs {want}");
    }
}

#[tokio::test]
async fn ckks_error_and_ranking_on_fixed_corpus() {
    let Some(worker) = worker_path() else { return };
    let keys = keys(&worker, N8192);
    let b = backend(&worker, &keys.dir).await;
    let info = b.context_info().await.unwrap();
    let k = 10;
    for (dim, seed) in [(8usize, 11u64), (128, 22), (768, 33)] {
        let c = corpus(dim, seed);
        let started = Instant::now();
        let cts = encrypt_all(&b, &c.vectors).await;
        let q_ct = b
            .encrypt(std::slice::from_ref(&c.query))
            .await
            .unwrap()
            .remove(0);
        println!(
            "timing: dim {dim}: encrypt {} vectors: {:?}",
            c.vectors.len() + 1,
            started.elapsed()
        );
        let plain: Vec<f64> = c.vectors.iter().map(|v| dot(&c.query, v)).collect();

        let mut max_err = 0.0f64;
        for mask in [false, true] {
            let started = Instant::now();
            let scores = score_all(&b, &info, &q_ct, &cts, mask).await;
            let err = scores
                .iter()
                .zip(&plain)
                .map(|(s, p)| (s - p).abs())
                .fold(0.0f64, f64::max);
            println!(
                "ckks-error: profile {} dim {dim} result_mask {mask}: max |ckks - plaintext| = {err:.3e} over {} vectors ({:?})",
                info.profile_name,
                scores.len(),
                started.elapsed()
            );
            assert!(
                err <= MAX_ABS_ERROR,
                "dim {dim} mask {mask}: error {err:e} exceeds {MAX_ABS_ERROR:e}"
            );
            max_err = max_err.max(err);
        }

        // Full scan through the production path, recording every score it was given.
        let recorder = Recording {
            inner: &b,
            scores: std::sync::Mutex::new(Vec::new()),
        };
        let records: Vec<SourceRecord> = c
            .ids
            .iter()
            .zip(&cts)
            .map(|(id, ct)| SourceRecord {
                logical_id: LogicalId::new(id.as_str()).unwrap(),
                ciphertext: ct.clone(),
            })
            .collect();
        let mut src = VecSource::new(5, records);
        let scan_plan = ScanPlan {
            operation_id: "scan".into(),
            context_digest: info.context_digest,
            revision: 5,
            metric: Distance::Cosine,
            result_mask: true,
        };
        let started = Instant::now();
        let out = full_scan_top_k(&mut src, &recorder, &scan_plan, &q_ct, k, 16)
            .await
            .unwrap();
        println!(
            "timing: dim {dim}: full scan of {} records: {:?}",
            out.scanned,
            started.elapsed()
        );
        assert_eq!(out.scanned, c.vectors.len() as u64);
        let returned = recorder.scores.into_inner().unwrap();
        assert_eq!(returned.len(), c.vectors.len());

        // (1) The scan result equals an independent top-k of every score it received.
        let mut oracle: Vec<(f64, &str)> = returned
            .iter()
            .zip(&c.ids)
            .map(|(s, id)| (*s, id.as_str()))
            .collect();
        oracle.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(b.1)));
        oracle.truncate(k);
        let got: Vec<(f64, &str)> = out
            .hits
            .iter()
            .map(|h| (h.score, h.logical_id.as_str()))
            .collect();
        assert_eq!(
            got, oracle,
            "dim {dim}: scan top-k differs from the independent top-k"
        );

        // (2) Against the plaintext ranking: differences are only allowed between candidates
        // whose plaintext scores are within 2 x max error (near ties); they are reported.
        let tol = 2.0 * max_err;
        let plain_of: HashMap<&str, f64> = c
            .ids
            .iter()
            .map(String::as_str)
            .zip(plain.iter().copied())
            .collect();
        let plain_top = select_top_k(
            c.ids.iter().zip(&plain).map(|(id, s)| Scored {
                id: id.as_str(),
                score: *s,
            }),
            k,
        )
        .unwrap();
        let ckks_ids: Vec<&str> = out.hits.iter().map(|h| h.logical_id.as_str()).collect();
        let plain_ids: Vec<&str> = plain_top.iter().map(|s| s.id).collect();
        let mut near_ties = Vec::new();
        for w in ckks_ids.windows(2) {
            let (a, b) = (plain_of[w[0]], plain_of[w[1]]);
            if a < b {
                assert!(
                    b - a <= tol,
                    "dim {dim}: real inversion {} < {} beyond tolerance",
                    w[0],
                    w[1]
                );
                near_ties.push(format!(
                    "order {} / {} (plaintext diff {:.2e})",
                    w[0],
                    w[1],
                    b - a
                ));
            }
        }
        let ckks_kth = plain_of[ckks_ids[k - 1]];
        for id in &plain_ids {
            if !ckks_ids.contains(id) {
                let diff = plain_of[id] - ckks_kth;
                assert!(
                    diff <= tol,
                    "dim {dim}: {id} missing from CKKS top-k beyond tolerance"
                );
                near_ties.push(format!("membership {id} (plaintext diff {diff:.2e})"));
            }
        }
        println!(
            "ckks-ranking: dim {dim}: top-{k} identical to plaintext: {}; near-tie differences (tolerance {tol:.2e}): {}",
            ckks_ids == plain_ids,
            if near_ties.is_empty() {
                "none".to_owned()
            } else {
                near_ties.join("; ")
            }
        );
    }
}

async fn send_raw(
    pool: &WorkerPool,
    plan: EvalPlan,
    q: &[u8],
    recs: Vec<&[u8]>,
) -> Result<Response, SecError> {
    pool.call(&Request::ScoreBatch {
        plan,
        query_ct: q,
        record_cts: recs,
    })
    .await
}

/// Backend wrapper that records every score returned to the scan, in order.
struct Recording<'a> {
    inner: &'a OpenFheWorkerBackend,
    scores: std::sync::Mutex<Vec<f64>>,
}

#[async_trait]
impl CkksBackend for Recording<'_> {
    async fn context_info(&self) -> Result<ContextInfo, SecError> {
        self.inner.context_info().await
    }
    async fn export_public(&self) -> Result<PublicMaterial, SecError> {
        self.inner.export_public().await
    }
    async fn encrypt(&self, v: &[Vec<f64>]) -> Result<Vec<Vec<u8>>, SecError> {
        self.inner.encrypt(v).await
    }
    async fn score_batch(
        &self,
        plan: &EvalPlan,
        q: &[u8],
        r: &[&[u8]],
    ) -> Result<Vec<f64>, SecError> {
        let s = self.inner.score_batch(plan, q, r).await?;
        self.scores.lock().unwrap().extend_from_slice(&s);
        Ok(s)
    }
}

#[tokio::test]
async fn worker_enforces_plan_binding() {
    let Some(worker) = worker_path() else { return };
    let keys = keys(&worker, N8192);
    let b = backend(&worker, &keys.dir).await;
    let info = b.context_info().await.unwrap();
    let cts = b.encrypt(&[vec![0.5, 0.5], vec![0.1, 0.2]]).await.unwrap();
    let (q, r) = (cts[0].as_slice(), cts[1].as_slice());
    let pool = b.pool();
    // Sent straight to the worker, bypassing the backend's own pre-checks.
    let mut p = plan(&info, q, 1, true);
    p.context_digest = sha256(b"another context");
    assert_eq!(
        send_raw(pool, p, q, vec![r]).await.unwrap_err().code,
        ErrorCode::ContextMismatch
    );
    let mut p = plan(&info, q, 1, true);
    p.query_digest = sha256(b"another query");
    assert_eq!(
        send_raw(pool, p, q, vec![r]).await.unwrap_err().code,
        ErrorCode::IntegrityViolation
    );
    let p = plan(&info, q, 2, true);
    assert_eq!(
        send_raw(pool, p, q, vec![r]).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    // Garbage ciphertext bytes: rejected without killing the worker.
    let spawned = pool.stats().spawned;
    let p = plan(&info, q, 1, true);
    assert_eq!(
        send_raw(pool, p, q, vec![b"not a ciphertext".as_slice()])
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(pool.stats().spawned, spawned);
    // The same violations are also caught by the backend before anything is sent.
    let mut p = plan(&info, q, 1, true);
    p.context_digest = sha256(b"another context");
    assert_eq!(
        b.score_batch(&p, q, &[r]).await.unwrap_err().code,
        ErrorCode::ContextMismatch
    );
    // A correct plan still works on the same worker.
    let s = b
        .score_batch(&plan(&info, q, 1, true), q, &[r])
        .await
        .unwrap();
    assert!((s[0] - 0.15).abs() < MAX_ABS_ERROR);
}

/// Fields of the serialized object are attacker-chosen: a ciphertext whose polynomial
/// coefficients are not reduced modulo the tower modulus is refused before evaluation (it used
/// to be evaluated and decrypted).
#[tokio::test]
async fn unreduced_ciphertext_coefficients_are_rejected() {
    let Some(worker) = worker_path() else { return };
    let keys = keys(&worker, N8192);
    let b = backend(&worker, &keys.dir).await;
    let info = b.context_info().await.unwrap();
    let cts = b.encrypt(&[vec![0.5, 0.5], vec![0.1, 0.2]]).await.unwrap();
    let q = cts[0].as_slice();
    // The coefficient arrays make up nearly all of the bytes: 8 bytes of 0xff in the middle
    // cover the top byte of some 64-bit coefficient, which is then >= 2^63 > every modulus.
    let mut bad = cts[1].clone();
    let mid = bad.len() / 2;
    bad[mid..mid + 8].fill(0xff);
    let pool = b.pool();
    let spawned = pool.stats().spawned;
    let e = send_raw(pool, plan(&info, q, 1, true), q, vec![bad.as_slice()])
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e:?}");
    assert_eq!(pool.stats().spawned, spawned, "rejected without a crash");
    let s = b
        .score_batch(&plan(&info, q, 1, true), q, &[cts[1].as_slice()])
        .await
        .unwrap();
    assert!((s[0] - 0.15).abs() < MAX_ABS_ERROR);
}

/// After loading its keys the worker can no longer open files, create sockets, execute
/// programs, change permissions or ACLs of its own files, or signal other processes; it can
/// still signal itself (Landlock and seccomp; SECURITY_MODEL §7).
#[test]
fn worker_confines_itself_after_load() {
    let Some(worker) = worker_path() else { return };
    let out = std::process::Command::new(&worker)
        .arg("confinement-selftest")
        .env_clear()
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    println!("{text}");
    for probe in [
        "open",
        "opendir",
        "socket",
        "unix_socket",
        "exec",
        "chmod",
        "setxattr",
        "fsetxattr",
        "signal_other",
        "tgkill_other",
        "fcntl_setown",
    ] {
        assert!(
            text.lines().any(|l| l == format!("{probe}=denied")),
            "{probe} not denied: {text}"
        );
    }
    assert!(text.contains("seccomp=on"), "{text}");
    assert!(text.lines().any(|l| l == "signal_self=ok"), "{text}");
    assert!(out.status.success(), "{text}");
}

/// The key directory holding the secret key must not be accessible by group/other.
#[tokio::test]
async fn key_directory_must_be_private() {
    use std::os::unix::fs::PermissionsExt;
    let Some(worker) = worker_path() else { return };
    let keys = keygen(&worker, N8192);
    std::fs::set_permissions(&keys.dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let r = async {
        let pool = Arc::new(WorkerPool::start(pool_config(&worker, &keys.dir)).await?);
        OpenFheWorkerBackend::connect(pool, None).await
    }
    .await;
    assert!(r.is_err(), "a group-accessible key directory was accepted");
    std::fs::set_permissions(&keys.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pool = Arc::new(
        WorkerPool::start(pool_config(&worker, &keys.dir))
            .await
            .unwrap(),
    );
    OpenFheWorkerBackend::connect(pool, None).await.unwrap();
}

#[tokio::test]
async fn keygen_tightens_an_existing_directory_to_0700() {
    use std::os::unix::fs::PermissionsExt;
    let Some(worker) = worker_path() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = std::process::Command::new(&worker)
        .args(["keygen", "--profile", N8192, "--key-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen into an existing 0755 directory failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "keygen left the key directory at {mode:o}");
    let pool = Arc::new(WorkerPool::start(pool_config(&worker, &dir)).await.unwrap());
    OpenFheWorkerBackend::connect(pool, None).await.unwrap();
}

#[tokio::test]
async fn ciphertexts_from_another_key_set_are_rejected() {
    let Some(worker) = worker_path() else { return };
    let keys_a = keygen(&worker, N8192);
    let keys_b = keygen(&worker, N8192);
    let a = backend(&worker, &keys_a.dir).await;
    let b = backend(&worker, &keys_b.dir).await;
    let info_a = a.context_info().await.unwrap();
    assert_ne!(
        info_a.context_digest,
        b.context_info().await.unwrap().context_digest
    );
    let q = a.encrypt(&[vec![0.5, 0.5]]).await.unwrap().remove(0);
    let foreign = b.encrypt(&[vec![0.5, 0.5]]).await.unwrap().remove(0);
    let e = a
        .score_batch(&plan(&info_a, &q, 1, true), &q, &[foreign.as_slice()])
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    // A connect pinned to the other context's digest is refused.
    let pool = Arc::new(
        WorkerPool::start(pool_config(&worker, &keys_b.dir))
            .await
            .unwrap(),
    );
    let e = OpenFheWorkerBackend::connect(pool, Some(info_a.context_digest))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ContextMismatch);
}

#[tokio::test]
async fn public_only_worker_encrypts_but_refuses_scoring() {
    let Some(worker) = worker_path() else { return };
    let keys = keys(&worker, N8192);
    let mut cfg = pool_config(&worker, &keys.dir);
    cfg.public_only = true;
    let public =
        OpenFheWorkerBackend::connect(Arc::new(WorkerPool::start(cfg).await.unwrap()), None)
            .await
            .unwrap();
    let pinfo = public.context_info().await.unwrap();
    assert!(!pinfo.has_secret_key);
    // Client-side encryption with the public-only worker ...
    let cts = public
        .encrypt(&[vec![0.6, 0.8], vec![0.8, 0.6]])
        .await
        .unwrap();
    let (q, r) = (cts[0].as_slice(), cts[1].as_slice());
    // ... is refused for scoring by the backend and by the worker itself.
    assert_eq!(
        public
            .score_batch(&plan(&pinfo, q, 1, true), q, &[r])
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    let e = public
        .pool()
        .call(&Request::ScoreBatch {
            plan: plan(&pinfo, q, 1, true),
            query_ct: q,
            record_cts: vec![r],
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    // The trusted worker with the same keys scores the client ciphertexts.
    let trusted = backend(&worker, &keys.dir).await;
    let info = trusted.context_info().await.unwrap();
    assert_eq!(info.context_digest, pinfo.context_digest);
    let s = trusted
        .score_batch(&plan(&info, q, 1, false), q, &[r])
        .await
        .unwrap();
    assert!((s[0] - 0.96).abs() < MAX_ABS_ERROR, "{}", s[0]);
}

#[tokio::test]
async fn worker_survives_or_is_replaced_after_garbage_frames() {
    let Some(worker) = worker_path() else { return };
    let keys = keys(&worker, N8192);
    let b = backend(&worker, &keys.dir).await;
    let info = b.context_info().await.unwrap();
    let pool = b.pool();
    let garbage: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"garbage".to_vec(),
        vec![0xff; 64],
        // Valid domain, unknown message type.
        {
            let mut w = sec_protocol::canonical::CanonicalWriter::new(
                sec_protocol::domains::CKKS_WORKER_FRAME,
            );
            w.u8(200);
            w.finish()
        },
        // Valid ScoreBatch header with a list count far beyond the payload.
        {
            let mut w = sec_protocol::canonical::CanonicalWriter::new(
                sec_protocol::domains::CKKS_WORKER_FRAME,
            );
            w.u8(MsgType::ScoreBatch as u8)
                .str("op")
                .fixed(&[0u8; 64])
                .u64(1)
                .u8(1)
                .u32(1)
                .bool(true)
                .bytes(b"q")
                .u32(u32::MAX);
            w.finish()
        },
    ];
    for g in garbage {
        let e = pool.call_raw(g, MsgType::ScoreBatch).await.unwrap_err();
        assert!(
            matches!(e.code, ErrorCode::Internal | ErrorCode::Unavailable),
            "{e:?}"
        );
        // After each garbage frame the pool still serves real requests.
        let cts = b.encrypt(&[vec![0.6, 0.8]]).await.unwrap();
        let s = b
            .score_batch(
                &plan(&info, &cts[0], 1, true),
                &cts[0],
                &[cts[0].as_slice()],
            )
            .await
            .unwrap();
        assert!((s[0] - 1.0).abs() < MAX_ABS_ERROR);
    }
    println!("pool stats after garbage frames: {:?}", pool.stats());
}

#[tokio::test]
async fn n16384_profile_end_to_end() {
    let Some(worker) = worker_path() else { return };
    let keys = keys(&worker, N16384);
    let b = backend(&worker, &keys.dir).await;
    let info = b.context_info().await.unwrap();
    assert_eq!(info.profile_name, N16384);
    assert_eq!(info.ring_dim, 16384);
    assert_eq!(info.slots, 8192);
    assert_eq!(info.security_level_bits, 128);
    let mut c = corpus(768, 44);
    c.vectors.truncate(16);
    let started = Instant::now();
    let cts = encrypt_all(&b, &c.vectors).await;
    let q = b
        .encrypt(std::slice::from_ref(&c.query))
        .await
        .unwrap()
        .remove(0);
    println!(
        "timing: n16384 encrypt 17 x dim 768: {:?} ({} bytes/ciphertext)",
        started.elapsed(),
        q.len()
    );
    for mask in [false, true] {
        let started = Instant::now();
        let scores = score_all(&b, &info, &q, &cts, mask).await;
        let err = scores
            .iter()
            .zip(&c.vectors)
            .map(|(s, v)| (s - dot(&c.query, v)).abs())
            .fold(0.0f64, f64::max);
        println!(
            "ckks-error: profile {N16384} dim 768 result_mask {mask}: max error {err:.3e} over 16 vectors ({:?})",
            started.elapsed()
        );
        assert!(err <= MAX_ABS_ERROR);
    }
}
