# 03 - CKKS (trusted OpenFHE bridge, client CKKS envelopes, ciphertext graph)

Source: legacy fork `/home/user/qdrant-sec` at HEAD `2ddd2ff`. All `file:line` refer to that tree.
Abbreviations: `OF` = `lib/crypto/src/openfhe.rs`, `VEC` = `lib/crypto/src/vector.rs`,
`AEAD` = `lib/crypto/src/aead.rs`, `G` = `lib/segment/src/index/hnsw_index/ckks_ciphertext_graph.rs`,
`CR` = `src/common/crypto.rs`, `Q` = `src/common/query.rs`, `DOC` = `docs/ckks.md`,
`SBX` = `docs/openfhe-bridge-sandbox.md`, `CT` = `lib/crypto/src/openfhe_concurrency_tests.rs`.

Base64 everywhere in this topic = **base64url, no padding** (`data_encoding::BASE64URL_NOPAD`,
`OF:13`, `VEC:3`). A 32-byte digest is always 43 chars (`OF:36`, `VEC:27`), 64-byte sig 86 chars
(`CR:416`), 12-byte nonce 16 chars (`AEAD:24`).

## 0. Big surprises first

1. **There is no OpenFHE bridge in the repo.** No C++/Python worker exists; every test drives
   `sh`/`cat`/PowerShell fakes that echo canned JSON (`CT:22-64`, `OF:2976-2989`, `OF:3308-3315`).
   `grep` for `score_encrypted_query_batch` outside `.rs` hits only `docs/ckks.md`. v2 must write
   the real worker from scratch; the wire contract below is the only spec.
2. **No secret key / eval keys ever reach the bridge over the wire.** Requests carry only
   `crypto_context` and `public_key` (`OF:2269-2416`). Yet scoring responses return a *plaintext*
   `f64` score (`OF:2474`, `OF:2487`). So a real bridge must hold the CKKS secret key (to decrypt
   the score) and EvalMult/rotation (EvalSum) keys out-of-band (e.g. files under
   `landlock_read_allow_roots`, `OF:348-373`). The 4 MiB caps on context/public key
   (`VEC:18-19`) are far too small to carry N=16384 rotation keys anyway. The "trusted bridge" is
   therefore a full decryption oracle; this is stated as TCB in `DOC:4708-4713` and required as an
   explicit ack `score_plaintext_output_tcb_ack: qdrant-sec-ckks-score-output-tcb-v1`
   (`CR:316-317`, `CR:573-580`).
3. **Qdrant does no metric math.** It sends the distance *name* (`dot|cosine|euclid|manhattan`,
   `CR:2463-2470`) and trusts the bridge's number. No cosine normalisation happens before
   encryption (no `normaliz*` in the CKKS write/query path), so the bridge must compute true
   cosine itself. Manhattan (|x|) is not CKKS-polynomial -> a real bridge must decrypt and compute
   in plaintext (consistent with point 2).
4. **Graph search bug from the brief is already fixed at HEAD** by commit `1e00785`
   ("fix(search): rank every scored CKKS graph candidate"). Old code reproduces `[1,0]`; HEAD
   returns `[1,2]` and has the regression test `G:1588-1610`. Details in section 8.
5. Docs contradict code on pool saturation: `DOC:4704-4706` says "fail fast when all workers are
   busy", but code waits up to 5 s polling every 5 ms (`OF:25-28`, `OF:1381-1431`) and
   `DOC:4960-4961` documents the wait. The unit test
   `cloned_backend_worker_process_fails_fast_when_shared_pool_is_busy` (`OF:3261-3276`) still
   passes only because it accepts the "exhausted" error after the 5 s wait.
6. Production always uses the default profile parameters incl. `batch_size = 8192`
   (`CR:2382` passes `CkksParameters::openfhe_default_128_bit()`), so the context digest in
   practice always hashes `batch_size=8192`; the `--batch-size` flag of the digest example is
   only for non-default runtimes that do not exist in server code.
7. `max_output_bytes` default 64 MiB is per *line*, but a batch response with >2 max-size
   (16 MiB) ciphertexts cannot fit (b64 of 16 MiB = 22,369,624 chars, `OF:38-39`), contrary to
   the comment at `OF:31-33`. No batch-size cap exists on the request side in `OF`.

## 1. Parameters, profile, slots

- `CKKS_SCHEME = "openfhe-ckks"` (`VEC:16`); profile name `ckks-128-n16384-d4-scale50` (`VEC:17`).
- `CkksParameters` (serde snake_case, field order = JSON order) (`VEC:131-139`):
  `poly_modulus_degree:u32, multiplicative_depth:u32, scaling_mod_size:u32, first_mod_size:u32,
  batch_size:u32`.
- Only profile (`VEC:147-158`): `{16384, 4, 50, 60, 8192}`.
- `security_profile()` matches on the first four fields only, **ignoring batch_size**
  (`VEC:172-184`). `validate()` additionally requires `1 <= batch_size <= poly_modulus_degree/2`
  (= 8192) (`VEC:186-201`).
- "slots" in envelopes = the vector's dimension (`values.len()`), not batch size
  (`VEC:1572`, `VEC:1662`). Vector constraints (`VEC:1492-1512`): non-empty, `len <= batch_size`
  (8192), all values finite; point_id non-empty & no NUL (`VEC:1444-1451`).
- Plaintext values: Qdrant f32 -> f64 via `as f64` before bridge (`CR:1695-1698`); JSON numbers are
  serde_json/ryu shortest f64 repr (so `0.1f32` appears as `0.10000000149011612`).
- Public material limits: `crypto_context` 1..=4 MiB, `public_key` 1..=4 MiB (`VEC:18-19`,
  `VEC:225-257`); config options `crypto_context_b64`, `public_key_b64` decoded with those caps
  (`CR:2518-2529`).

## 2. Context digest (= bridge `context_id` = envelope `context_digest`)

`CkksPublicMaterial::digest_for` (`VEC:267-280`), verified byte-exact (Python re-impl matched
both known answers):

```
SHA-256(
  "qdrant-sec-openfhe-context-v1"          // 29 ASCII bytes, NO length prefix, NO NUL
  || u32_be(poly_modulus_degree)           // 16384
  || u32_be(multiplicative_depth)          // 4
  || u32_be(scaling_mod_size)              // 50
  || u32_be(first_mod_size)                // 60
  || u32_be(batch_size)                    // 8192
  || u64_be(len(crypto_context)) || crypto_context   // raw (decoded) bytes
  || u64_be(len(public_key))     || public_key
) -> base64url_nopad (43 chars)
```

Known answers (`lib/crypto/examples/ckks_context_digest.rs:64-83`): context=`b"context"`,
key=`b"key"`: batch 8192 -> `eZOOuQluUCNxgbGZ1r4HTl_ktgYl8Md0k2WXvR1kbJo`; batch 32 ->
`79e3FLIWJB5sn7hDL_QyAPPUR8RPKzgBMsbfRi9wfHE`; batch 0 -> error.
CLI: `ckks_context_digest <context-file> <public-key-file> [--batch-size N]` prints the digest
(`.../ckks_context_digest.rs:12`, `:23-40`, `:42-58`); reads at most limit+1 bytes so oversize is
detected (`:14-21`). Same function: `CkksVectorEncryptor::context_digest_for` (`VEC:1895-1897`).

## 3. Bridge wire protocol (CommandOpenFheBackend)

### 3.1 Framing
- One long-lived child per worker; **NDJSON over stdin/stdout**: request = compact
  `serde_json::to_vec` bytes + `\n` (`OF:1159-1160`, `OF:1701-1708`); response = exactly one line.
- Reader strips one trailing `\n` and then one `\r` (`OF:1248-1253`).
- stdout is read byte-by-byte into a line buffer; a line that reaches `max_output_bytes`
  (default 64 MiB, `OF:34`) before `\n` is "truncated" -> worker killed, error
  (`OF:1505-1542`, `OF:1312-1318`).
- stdout channel is `sync_channel(1)`: one pending line max, extra output back-pressures the pipe
  (`OF:1500-1503`).
- stderr is drained in 4 KiB reads and **discarded**; only a cumulative per-worker byte count is
  kept; > `max_output_bytes` total -> `StderrExceeded`, worker killed (`OF:1544-1563`). Stderr is
  never logged or put into errors (`DOC:4896-4897`).
- Unsolicited output: before writing, `try_recv` on stdout; any pending `Response` -> worker
  discarded, error "produced output without a request" (`OF:1162-1198`, test `OF:3243-3257`).
- Error strings never echo bridge output: parse errors report only category/line/column
  (`OF:1655-1669`; test `CT:289-325`).

### 3.2 Request objects (field order = serialisation order; `version` is a JSON number `1`)
Common: `version:u8=1, operation:str, scheme:"openfhe-ckks"`, then per-op fields. `parameters`,
`crypto_context`, `public_key` are `skip_serializing_if = None` (`OF:2267-2416`).
`crypto_context`/`public_key` = base64url-nopad of raw material (`OF:776-777`).
All ciphertext fields = base64url-nopad of raw OpenFHE ciphertext bytes (`OF:908`, `OF:955`,
`OF:1012-1013`).

| operation | fields in order | struct |
|---|---|---|
| `encrypt` | version, operation, scheme, collection, point_id, vector_name, context_id, [parameters], [crypto_context], [public_key], values:[f64] | `OF:2269-2284` |
| `encrypt_batch` | version, operation, scheme, collection, vector_name, context_id, [parameters], [crypto_context], [public_key], items:[{point_id, values}] | `OF:2287-2309` |
| `encrypt_query` | version, operation, scheme, collection, vector_name, context_id, [parameters], [crypto_context], [public_key], values | `OF:2312-2327` |
| `score_plaintext_query` | version, operation, scheme, collection, point_id, vector_name, distance, context_id, [parameters], [crypto_context], [public_key], query_values:[f64], ciphertext | `OF:2330-2348` |
| `score_plaintext_query_batch` | version, operation, scheme, collection, vector_name, distance, context_id, [...], query_values, items:[{point_id, ciphertext}] | `OF:2351-2375` |
| `score_encrypted_query` | version, operation, scheme, collection, point_id, vector_name, distance, context_id, [...], encrypted_query, ciphertext | `OF:2378-2396` |
| `score_encrypted_query_batch` | version, operation, scheme, collection, vector_name, distance, context_id, [...], encrypted_query, items:[{point_id, ciphertext}] | `OF:2399-2416` |

- `collection` = collection crypto identity (persisted UUID / stable id), not the name, because
  the encryptor is built `.with_collection_identity(collection_crypto_id)` (`CR:2389`,
  `VEC:1439-1442`).
- `context_id` = digest of section 2 (`OF:766`).
- `distance` in `{"dot","cosine","euclid","manhattan"}` (`CR:2463-2470`).
- Batch ops with 0 items return `[]` without a call; with exactly 1 item they are sent as the
  **single** op (`OF:799-814`, `OF:931-948`, `OF:1037-1054`).
- Trait defaults (`VEC:497-592`): `encrypt_query` default = `encrypt` with point_id
  `"__ckks_query__"` (`VEC:520-529`; also used for query validation `VEC:1878`);
  `score_plaintext_query` and `score_encrypted_query` default to "unsupported" errors; batch
  defaults loop singles. The server search path uses only `encrypt_query` +
  `score_encrypted_query_batch` (DOC:4680-4682); plaintext-query scoring is legacy.

### 3.3 Context registration (public-material caching)
- Two serialisations per request: full, and "cached" with `parameters`, `crypto_context`,
  `public_key` set to None (`OF:780-782`, `OF:1710-1727`, `OF:2418-2436`).
- Each worker keeps an unbounded `HashSet<context_id>` (`OF:115`). If the chosen worker already
  has the id, the cached form is sent, else the full form (`OF:1141-1158`).
- The id is inserted **only after a successful decode** of that request's response
  (`OF:1352-1367`). A discarded/respawned worker starts empty -> next request carries full
  material (`DOC:4683-4688`).
- => A worker must accept a request with no material and look up `context_id` in its own cache;
  behaviour on unknown id is unspecified (any error line or non-zero exit -> Qdrant discards the
  worker; it does NOT retry with full material on a decode error).

### 3.4 Responses (`OF:2438-2488`)
All: `version` (must be `1`), `security_profile` (required in practice; missing -> error
`OF:2639-2656`; must equal the profile name for the request params `OF:2630-2637`),
optional `security_level_bits:u16` (if present must be >= 128, `OF:35`, `OF:2658-2668`), optional
`noise_budget_bits:f64` (if present must be finite and >= 0, `OF:2670-2676`). Unknown extra fields
are ignored (no `deny_unknown_fields`).

| op | payload field | checks |
|---|---|---|
| encrypt, encrypt_query | `ciphertext: b64` | b64 len <= 22,369,624 checked **before** decode; decoded non-empty and <= 16 MiB (`OF:2610-2628`) |
| encrypt_batch | `ciphertexts: [b64]` | count == items (`OF:2596-2601`), each as above |
| score_* single | `score: f64` | finite (`OF:2532-2536`) |
| score_* batch | `scores: [f64]` | count == items, all finite (`OF:2561-2571`) |

Batch responses must preserve item order (`DOC:4694-4695`, `DOC:4838`). Qdrant casts f64 score to
f32 and re-checks finiteness (`CR:1714-1725`, `CR:1807-1818`, `CR:2030`).
Minimal valid lines used by fakes: `{"version":1,"ciphertext":"AQ","security_profile":"ckks-128-n16384-d4-scale50","security_level_bits":128}` (`CT:29-33`), batch `"ciphertexts":["AQ","Ag"]` (`OF:3368`).

### 3.5 Request lifecycle, retries, timeouts (`OF:1120-1379`)
At most 2 attempts (`for attempt in 0..=1`, `OF:1127`). Per attempt:
1. Reserve a worker (3.6). If its `stderr_truncated` flag is set -> discard, error (`OF:1133-1139`).
2. Pick cached/full request; copy into `Zeroizing<Vec<u8>>` + `\n` (`OF:1159-1160`).
3. Unsolicited-output check (`OF:1162-1198`): `Response` -> discard + error; `StderrExceeded`
   -> discard + error; `Eof`/`Error` (worker died idle) -> discard, **retry** on attempt 0.
4. Write on a fresh thread `openfhe-bridge-write`, wait `timeout` (`OF:1671-1699`):
   timeout -> discard + error (no retry); `BrokenPipe`/`UnexpectedEof` -> discard + retry on
   attempt 0; other IO -> discard + error; thread spawn failure -> error, worker kept
   (`OF:1200-1232`).
5. `recv_timeout(timeout)` for one line (`OF:1234-1311`): `Eof` -> retry (attempt 0) unless
   stderr exceeded; `Error` BrokenPipe/UnexpectedEof -> retry; `Disconnected` -> retry;
   `Timeout` -> discard, error "timed out after N ms" (no retry); `StderrExceeded` -> error.
6. Truncated line -> error; empty line -> retry on attempt 0 (`OF:1312-1335`).
7. If the child has already exited: discard; non-zero status -> error, zero status -> still
   decode the response (`OF:1343-1350`).
8. Decode; decode error -> discard worker, return error (`OF:1369-1372`).
Retries re-send the same plaintext request to a new worker (full material, since new worker has
an empty context set). Worst case latency per call ~ 5 s reservation + 2 x (write timeout +
read timeout). Default `timeout` 30 s (`OF:30`); config `timeout_ms` must be > 0 (`CR:6614`).

### 3.6 Worker pool (`OF:1381-1607`)
- `workers: Arc<Mutex<Vec<Arc<WorkerProcess>>>>` + `spawning: AtomicUsize` (`OF:65-67`). Clones
  share the pool; every `with_*` builder replaces `workers` with a fresh pool
  (`OF:290-391`; test `OF:3280-3293`; `DOC:4670-4673`).
- Reservation = CAS `reserved false->true` (`OF:139-147`), released by `WorkerReservation::drop`
  (`OF:240-244`).
- Loop under the lock: reap workers with `stderr_truncated` or `try_wait()` exited
  (`OF:1391-1405`); try reserve any idle worker; else if `len + spawning < pool_size` reserve a
  spawn slot (`spawning += 1`), drop lock and spawn; else poll every 5 ms up to 5 s, then error
  "worker pool is exhausted" (`OF:1381-1431`).
- Spawn happens outside the lock; new worker is pushed already `reserved=true`; the spawn slot
  (`SpawnSlot` RAII, `OF:221-228`) is released while still holding the lock (`OF:1578-1587`).
- All children are spawned from **one dedicated process-lifetime thread** `openfhe-bridge-spawner`
  because `PR_SET_PDEATHSIG` fires when the *spawning thread* exits (`OF:1616-1653`; test
  `OF:3221-3239`).
- Shutdown: `kill(-pgid, SIGKILL)` on the bridge's own session/process group, then
  `child.kill()`+`wait()` (`OF:159-203`); `Drop` of `WorkerProcess` and of the last backend clone
  kills workers (`OF:213-219`, `OF:751-762`).
- Pool size from config kind: `process_pool*` kinds use `size` (default 1, must be >=1); all
  non-pool kinds fixed 1 (`CR:2559-2580`).
- Process-global LRU cache of constructed backends, 64 entries, keyed by backend name, kind,
  program, sha256, signature fields, size, timeout, max_output, sensitive env names, read roots
  (`CR:413`, `CR:2586-2602`, `CR:2646-2728`). Collections sharing a backend config share a pool.
- Concurrency invariants tested (`CT:1-8`, `CT:106-325`): never more than pool_size live
  workers, a worker reserved by one request at a time, `spawning` returns to 0, stalled workers
  replaced, garbage output never leaks into errors, each surviving worker has 1 registered context.

## 4. Hardening

### 4.1 Program validation & pinning
- Production constructor: `new_checked_with_sha256_b64` (`OF:274-288`, used at `CR:2604-2606`).
  `sha256_b64` pin is **mandatory** in config (`CR:2547-2551`).
- `validate_checked_bridge_program` (`OF:410-488`): absolute path; `symlink_metadata` not symlink
  and regular file; mode has some x bit and no `g+w/o+w` (`mode & 0o111 != 0`,
  `mode & 0o022 == 0`); owner uid 0 or euid; **every ancestor dir up to `/`** non-symlink,
  directory, not g/o-writable, owned by 0 or euid (no sticky-bit exception here).
- Pin: 43-char base64url-nopad -> 32 bytes (`OF:499-517`); SHA-256 over the whole file, size
  <= 64 MiB (`OF:37`, `OF:702-749`); constant-time compare (`OF:519-531`).
- At **each spawn** (Linux, `OF:579-634`): re-validate; `open(O_RDONLY|O_CLOEXEC|O_NOFOLLOW)`;
  fstat regular; size check; read first 2 bytes to detect `#!`; hash prefix+rest **through the
  same fd** and compare; exec via `/proc/self/fd/<fd>`. For shebang scripts the fd must survive
  exec (FD_CLOEXEC cleared only inside `pre_exec`, child side, `OF:625-633`, `OF:2223-2230`).
  Non-Linux: checked spawn fails closed (`OF:403-408`, `OF:636-648`).
- Optional Ed25519 bridge signature, verified at config validation only (not at spawn):
  `signature_public_key_b64` (43 chars/32 B) and `signature_b64` (86 chars/64 B) must be set
  together; message = `b"qdrant-sec/openfhe-bridge-binary-signature/v1\0" || sha256_raw(32)`
  (no length prefixes) (`CR:414`, `CR:6732-6799`). Both are part of the capability fingerprint.
- `Debug` for the backend redacts program path and pin (`OF:70-91`); errors never include the
  program path (test `OF:3457`).

### 4.2 Environment scrubbing (`OF:1440-1463`)
- Checked: `env_clear()`, `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `cwd=/`.
- Unchecked (tests only): remove `QDRANT` and every `QDRANT_*`, keep the rest.
- Both: remove `sensitive_env_names` = all `materials[*].env` names from crypto settings, sorted
  and deduped (`CR:2806-2815`, `CR:2618`); test `OF:2963-3038`.

### 4.3 `pre_exec` sequence in the child (`OF:2184-2254`, exact order)
1. netns kinds: `unshare(CLONE_NEWNET)` (`OF:2101-2108`) - needs privilege/userns, otherwise
   spawn fails closed.
2. `prctl(PR_SET_NO_NEW_PRIVS,1)`.
3. `prctl(PR_SET_PDEATHSIG, SIGKILL)`.
4. `setsid()` (own session + pgid so the whole group can be killed).
5. `close_inherited_descriptors(keep_fd)`: `close_range(3..=u32::MAX, CLOSE_RANGE_CLOEXEC)`
   around the program fd; on `ENOSYS/EINVAL` fallback closes fds 3..=4096 (`OF:2136-2182`).
6. Shebang only: clear FD_CLOEXEC on the program fd.
7. `setrlimit(RLIMIT_CORE, 0/0)`.
8. Checked only: `setrlimit(RLIMIT_FSIZE, 0/0)` (no regular-file writes).
9. Landlock: strict ruleset if strict kind, else write-deny ruleset if any landlock kind.
10. `umask(0o077)`.

### 4.4 Landlock (raw syscalls, `OF:1729-2134`)
- ABI probe: `landlock_create_ruleset(NULL,0,LANDLOCK_CREATE_RULESET_VERSION=1)`; ABI < 1 ->
  error (`OF:2022-2036`).
- Access bits (`OF:1735-1766`): EXECUTE=1<<0, WRITE_FILE=1<<1, READ_FILE=1<<2, READ_DIR=1<<3,
  REMOVE_DIR=1<<4, REMOVE_FILE=1<<5, MAKE_CHAR=1<<6, MAKE_DIR=1<<7, MAKE_REG=1<<8,
  MAKE_SOCK=1<<9, MAKE_FIFO=1<<10, MAKE_BLOCK=1<<11, MAKE_SYM=1<<12, REFER=1<<13, TRUNCATE=1<<14.
- Write-deny: handled = WRITE_FILE|REMOVE_*|MAKE_* (+REFER if ABI>=2, +TRUNCATE if ABI>=3), **no
  rules** -> all writes denied everywhere (`OF:2038-2099`).
- Strict: handled = write-deny set | EXECUTE | READ_FILE | READ_DIR (`OF:1903-1909`); rules
  (`OF:1851-1901`, `OF:1949-2020`):
  - `/usr,/lib,/lib64,/bin,/sbin,/etc`: READ_FILE|READ_DIR|EXECUTE, optional (ENOENT skipped);
  - `/dev/null` READ|WRITE, `/dev/urandom` READ, `/dev/random` READ, optional;
  - each `landlock_read_allow_roots` entry: READ_FILE|READ_DIR, **required**;
  - program: via its open fd READ_FILE|EXECUTE (checked) or by path (unchecked);
  - non-directory parents get rights masked to EXECUTE|WRITE_FILE|READ_FILE|TRUNCATE
    (`OF:1767-1772`, `OF:1911-1947`).
- Read roots: absolute, no NUL, not `/`, no empty/`.`/`..` segments (so no trailing `/` or `//`),
  deduped, max 64 (`OF:352-373`, `OF:1783-1784`, `OF:1820-1849`); only allowed with strict kinds
  (`CR:2771-2800`).
- Not handled: Landlock network (ABI 4) and ioctl (ABI 5) rights.

### 4.5 Config kinds -> sandbox (`CR:402-412`, `CR:2619-2637`, `CR:2740-2769`)
`process`, `process_pool` -> ProcessHardening only; `*_landlock` -> write-deny;
`*_landlock_netns` -> write-deny + new netns; `*_landlock_strict` -> strict;
`*_landlock_strict_netns` -> strict + new netns. Non-Linux rejects landlock/netns kinds
(`CR:2536-2541`). `SBX:76-103` recommends `*_landlock_strict_netns` plus AppArmor/seccomp
profiles (`SBX:18-74`), core dumps off at supervisor level, bridge logs treated as sensitive.

### 4.6 Memory hygiene
Serialized requests are `Zeroizing<Vec<u8>>` (`OF:1701-1727`, `OF:1159`, test `OF:2687-2713`);
the caller's `values` slices and serde temporaries are not zeroized.

### 4.7 Resource limits summary
| limit | value | where |
|---|---|---|
| request/response timeout (each of write and read) | 30 s default, `timeout_ms` | `OF:30`, `CR:2607-2609` |
| worker reservation wait / poll | 5 s / 5 ms | `OF:25-28` |
| stdout line cap and stderr total cap | 64 MiB default, `max_output_bytes>0` | `OF:34`, `CR:2610-2617` |
| bridge ciphertext (raw / b64) | 16 MiB / 22,369,624 chars | `OF:38-39` |
| stored ciphertext (raw / b64) | 16 MiB | `VEC:28-29` |
| program size for hashing | 64 MiB | `OF:37` |
| crypto_context / public_key | 4 MiB each | `VEC:18-19` |
| pool size | 1 (non-pool) or `size` | `CR:2559-2580` |
| backend cache | 64 entries LRU | `CR:413` |
| read-allow roots | 64 | `OF:1784` |
| RLIMIT_CORE, RLIMIT_FSIZE | 0 | `OF:2231-2244` |

## 5. Server-side CKKS envelope: provider `vector/openfhe-ckks@v1` (trusted bridge)

Constants: `VECTOR_OPENFHE_CKKS_PROVIDER = "vector/openfhe-ckks@v1"`,
`VECTOR_CLIENT_CKKS_PROVIDER = "vector/client-ckks@v1"` (`lib/crypto/src/control_plane.rs:14-15`).
Options allowlist: `key_id, material_fingerprint_id, profile, crypto_context_b64,
public_key_b64, allow_plaintext_queries, plaintext_query_tcb_ack,
score_plaintext_output_tcb_ack, signature_public_keys` (`DOC:2307-2311`); materials only
`sym_key` (`CR:401`, `DOC:1920-1922`); `backend_ref` required (`CR:2363-2375`). Example config
`DOC:3719-3749`. Rejected in `zero_trust_profile: strict` (`DOC:2339-2348`).

### 5.1 Storage location
`payload["$qdrant_sec_vectors"][<vector_name>] = {"$qdrant_sec_ckks_vector": EncryptedCkksVector}`
(`VEC:20-21`, `VEC:850-857`, `G:29-30`, `DOC:4909-4910`); the marker must be the **only** key
(`VEC:859-863`, `VEC:877-887`).

### 5.2 `EncryptedCkksVector` JSON (`VEC:594-601`, deny_unknown_fields)
`{"version":1,"scheme":"openfhe-ckks","envelope":EncryptedEnvelope}`.
`EncryptedEnvelope` (`AEAD:345-359`, deny_unknown_fields) field order:
`version:u8(1), algorithm:"AES-256-GCM", key_id, material_fingerprint (omitted if ""),
rk_id (omitted if ""), rk_epoch:u64 (omitted if None), nonce (b64 of 12 random bytes, 16 chars),
ciphertext (b64 of AES-GCM ct || 16-byte tag)` (`AEAD:872-923`). `rk_id`/`rk_epoch` must be both
set or both absent (`AEAD:389-395`). For this provider `rk_id` = the material reference name and
`rk_epoch` = `materials[..].rk_epoch` (mandatory) (`CR:2353-2358`, `CR:2385-2386`) -> always "v2"
AAD in production.

### 5.3 AEAD key and AAD
- Key: HKDF-SHA256(salt=`"qdrant-sec-aead-master-key-v1"`, ikm=32-byte RK,
  info=`"qdrant-sec/vector-envelope/v1"`) -> 32 bytes (`AEAD:22`, `AEAD:33`, `AEAD:153-166`,
  `VEC:1382`).
- AAD (`AEAD:286-332`): for each string, `u32_be(len) || bytes`:
  `"qdrant-sec"`, `"v1"|"v2"` (v2 iff rk_id non-empty or rk_epoch set), `"ckks_vector"`,
  collection identity, point_id, `""` (field_path), vector_name, `"AES-256-GCM"`, key_id,
  material_fingerprint, nonce_b64;
  if v2: `u32_be(len)||rk_id`, `u32_be(len)||decimal(rk_epoch)` (empty string if None);
  then `u8 envelope.version` (1); then `u32_be(len(suffix)) || suffix` where
  suffix = `vector_metadata_aad(1,"openfhe-ckks")` = `0x01 || u32_be(12) || "openfhe-ckks"`
  (`VEC:2034-2040`, `VEC:1540`).
- Plaintext = `serde_json::to_vec(VerifiedCkksVector)` (`VEC:1527-1538`), field order
  (`VEC:1298-1311`, deny_unknown_fields): `crypto_schema_version:u16 (1)`,
  `encryption_epoch:u64` (collection config), `key_id`, `vector_name`, `slots:usize`,
  `context_digest` (43-char b64), `ciphertext` (b64 of raw OpenFHE bytes).
- AES-GCM per-key invocation budget 2^32 (`AEAD:426`); plaintext must be <= 16 MiB - 16
  (`AEAD:880-882`).
### 5.4 Open/verify (`VEC:1685-1748`)
version==1, scheme, point_id valid; AEAD open (active or retired key by metadata,
`AEAD:1080-1100`); then `verified.key_id == envelope.key_id`, `crypto_schema_version` equal,
`encryption_epoch` equal, `vector_name` equal, `1 <= slots <= batch_size`, context_digest decodes
to 32 bytes **and equals the active digest**, ciphertext decodes (non-empty, <= 16 MiB). For
scoring additionally `slots == query_len` (`VEC:1750-1767`).

### 5.5 Score flows (all return f64 from bridge -> f32 in Qdrant)
- Raw dense query (needs `allow_plaintext_queries: true` +
  `plaintext_query_tcb_ack: qdrant-sec-ckks-plaintext-query-tcb-v1`, `DOC:4424-4430`):
  `encrypt_query(values)` -> ciphertext (`VEC:1872-1893`) -> open every candidate envelope ->
  `score_encrypted_query_batch` (`VEC:1921-1985`, `CR:1680-1728`).
- Client-encrypted query (`$qdrant_sec_ckks_query`, `DOC:4440-4497`): server validates
  signature/nonce/digest/slots then `score_pre_encrypted_query_batch` with the client bytes
  (`CR:1730-1821`, `VEC:1945-1985`). Rejected when `cluster.enabled=true` (`DOC:4484-4485`).
- Point-id query: open stored envelope of the query point; its OpenFHE ciphertext is the
  `encrypted_query` (`VEC:1987-2014`).
- `validate_batch_scores`: count and finiteness (`VEC:2017-2032`).
- Ordering/threshold: dot/cosine LargeBetter, euclid/manhattan SmallBetter (`DOC:4521-4524`,
  `Q:1217`). recommend best_score/sum_scores, discover, context, MMR: LargeBetter metrics only
  (`Q:1219-1309`, `DOC:4604-4618`).
- Batch sizes: `ckks_scoring_source_batch_max` default 32 sources, `ckks_grouped_max_candidates`
  default 4096 (`src/settings.rs:552-558`); matrix sample max 512 (`Q:379`).

### 5.6 Client CKKS query signature (8-byte lengths!) (`CR:7522-7562`, `DOC:4499-4519`)
```
"qdrant-sec/client-ckks-query-signature/v1\0"   // raw, NO length prefix, includes NUL
for f in ["1", "openfhe-ckks", "ckks-128-n16384-d4-scale50", collection_id, vector_name,
          key_id, rk_id, decimal(rk_epoch), query_nonce, context_digest, decimal(slots),
          b64url_nopad(sha256(ciphertext)), signature_alg, signature_key_id]:
    u64_be(len(f)) || f
u64_be(len(ciphertext_raw)) || ciphertext_raw
```
Ed25519 over it. Fixture: `docs/ckks-client-query-signature-test-vector.json`.
Nonce: 96-bit, base64url-nopad (16 chars); replay cache TTL default 300 s
(`src/settings.rs:560`).

## 6. Client CKKS vectors: provider `vector/client-ckks@v1` (server-blind, opaque storage)

- Options: `key_id, expected_rk_id, min_rk_epoch, max_rk_epoch, search_mode, profile,
  crypto_context_b64, public_key_b64, signature_public_keys`; must not configure materials or
  backend; `search_mode` must be `opaque_storage_only` (`DOC:2311-2313`, `DOC:2350-2360`,
  `CR:3720`, `CR:4193`). Server never scores them (`CR:1778-1782`).
- Location: `payload["$qdrant_sec_vectors"][<vector_name>] = {"$qdrant_sec_client_ckks_vector": env}`
  marker must be sole key (`VEC:22`, `VEC:865-869`, `VEC:1067-1086`).
- Envelope JSON (`VEC:1237-1255`, deny_unknown_fields, order): `version:u8(1), scheme,
  security_profile, collection_id, point_id, vector_name, key_id, rk_id, rk_epoch:u64,
  context_digest(43), slots:usize, ciphertext_sha256(43, b64 sha256 of decoded ciphertext),
  ciphertext(b64), signature: {alg:"ed25519", key_id, sig(b64 64 B)} | null`.
- Validation (`VEC:991-1065`, `VEC:1094-1167`, `VEC:1169-1193`): version 1, scheme, profile ==
  `ckks-128-n16384-d4-scale50`, vector_name <=255 B no NUL and equals sidecar key, collection_id /
  point_id non-empty no NUL, id-format checks, digests 43 chars -> 32 B, ciphertext decodes; then
  binding equality (collection_id, point_id, vector_name, key_id, rk_id), `min<=rk_epoch<=max`,
  `context_digest == expected` (active public material digest), `1 <= slots <= max_slots`,
  signature key_id == configured verifier, 32-byte Ed25519 key, signature verify, hash match.
- Signature message (u32 lengths!) (`VEC:1195-1225`, `DOC:3695-3713`):
```
u32_be(42) || "qdrant-sec/client-ckks-vector-signature/v1"
|| u8(version)
|| lp(scheme) || lp(security_profile) || lp(collection_id) || lp(point_id) || lp(vector_name)
|| lp(key_id) || lp(rk_id) || u64_be(rk_epoch)
|| lp(context_digest) || u64_be(slots)
|| lp(ciphertext_sha256) || lp(ciphertext_b64_string)
|| lp(signature.alg) || lp(signature.key_id)      // or lp("")||lp("") if signature is null
where lp(x) = u32_be(len(x)) || x
```
  Fixture: `docs/qdrant-sec-client-ckks-vector-signature-test-vector.json` (message length 399
  for its inputs).
- Dedupe/replication key: `ClientCkksVectorSidecarEnvelopeKey` incl. sha256 of ciphertext and of
  signature bytes (`VEC:650-662`, `VEC:955-989`).

## 7. Trusted vs client split; key material summary

| | `vector/openfhe-ckks@v1` | `vector/client-ckks@v1` |
|---|---|---|
| who encrypts | bridge (server sends plaintext) or client query envelope | client |
| server material | `sym_key` RK for AEAD metadata seal | none |
| public key / context | in options, sent to bridge (cached by id) | in options, only for digest check |
| secret key / eval keys | **must live in bridge, out of band** (not in any message) | client only |
| search | yes (bridge returns plaintext scores; brute force or ciphertext graph) | no (`opaque_storage_only`) |
| zero-trust strict | rejected | allowed |

## 8. Ciphertext graph (segment/collection "HNSW")

### 8.1 Build (`G:252-294`)
- `max_degree_pre = clamp(2*m, 1, 510)` (`G:1040-1044`, max degree const 512 `G:24`).
- For `idx in 1..n`: score `idx` against all previous points (`score_previous_points(idx)` must
  return exactly `idx` scores); sort best-first (ties by point index, see 8.3); link to the top
  `m` with `add_bounded_undirected_link`.
- Bounded directed link (`G:1007-1020`): if absent push; if len > max_degree remove the
  **oldest** (index 0) neighbour and also remove the reverse edge from it -> stays reciprocal.
- Finally `add_connectivity_backbone`: unbounded undirected edge `(i-1, i)` for all i
  (`G:1034-1038`) -> always connected; final max_degree recomputed (may exceed 2m by up to 2).
- Optimizer graph (`G:296-324`): no scoring; link each idx to the previous `max(m,1)` indices,
  plus backbone; kind `OptimizerCandidate`.
- Validity for loaded graphs (`G:195-213`, `G:1279-1316`): max degree <= 512, neighbours in range,
  no self-loops/dupes, reciprocal, connected from 0.

### 8.2 Search at HEAD (`G:326-383`)
```
if links empty or top==0: []
visited[0]=true; frontier=[0]; scored=[]; budget=min(max(ef,top,1), n); sc=0
while frontier non-empty:
    scores = score(frontier)  (must be same length)
    batch = drain(frontier) zip scores; sc += len(batch); sort best-first
    remaining = budget - sc
    for hit in batch:
        if passes_threshold(hit): scored.push(hit)
        for nb in links[hit]:                       # best parents fill next frontier first
            if len(frontier)==remaining: break
            if !visited[nb]: visited[nb]=true; frontier.push(nb)
sort scored best-first; truncate(top)
```
Entry point is always node 0; no layers, no global priority queue (it is a budgeted best-first
BFS, scoring each frontier as one bridge batch). Threshold-filtered nodes still consume budget
and still expand neighbours (`G:1635-1664`). Threshold: LargeBetter `score > t`,
SmallBetter `score < t` (strict, `G:1318-1323`).

### 8.3 Ordering (`G:1325-1342`)
`cmp = score.total_cmp(other).then(index.cmp(other))`; LargeBetter uses `cmp.reverse()` (so ties
-> **higher** index first), SmallBetter `cmp` (ties -> lower index first).

### 8.4 The bug ([[1,2],[0],[0]], scores [0,10,9], LargeBetter, ef=3, top=2)
Old code = `git show 1e00785^:lib/segment/src/index/hnsw_index/ckks_ciphertext_graph.rs`
lines 326-393. Trace: budget=min(max(3,2,1),3)=3.
- Iter 1 (old L345-387): frontier [0] -> score [0]; sc=1; hit 0 pushed to `scored`; neighbours
  1,2 pushed; break test `scored.len()(1) >= top(2)` false.
- Iter 2: frontier [1,2] scored [10,9]; sc=3; sorted [1:10, 2:9]. Hit 1 pushed -> scored
  = [0,1]. **Old L384-386** `if scored.len() >= top && scored_candidates >= score_budget { break; }`
  is now true (2>=2 && 3>=3) -> breaks out of the per-hit loop **before hit 2 (score 9), which was
  already scored by the bridge, is pushed**. Loop ends (`sc < budget` false, old L345).
- Final sort [1:10, 0:0] -> `[1,0]` instead of `[1,2]`.
Secondary old defects: `frontier.sort_unstable(); dedup; truncate(remaining)` (old L346-357)
selected the next batch by **lowest point index**, not by best parent; visited was marked at
scoring time rather than enqueue time. Fix (HEAD `G:339-378`): no early break, every scored
hit of the batch is considered; next frontier filled in best-parent order capped at the
remaining budget, visited marked on enqueue. Verified with a Python re-implementation of both
versions (old -> `[1,0]`, new -> `[1,2]`). Tests: `G:1588-1610`, `G:1612-1633`,
`G:1666-1698`.

### 8.5 Graph file & records digest
- File `ckks_ciphertext_hnsw_graph.json`, version 2, <= 512 MiB, JSON
  `{version, graph_kind:"similarity"|"optimizer_candidate", record_count, records_digest,
  max_degree, links}` (`G:21-23`, `G:178-188`, `G:526-560`). Mismatch on count/digest/degree/
  validity -> treated as absent (`G:466-524`).
- `records_digest` = b64url_nopad(SHA-256("qdrant-sec/ckks-ciphertext-hnsw-records/v1" ||
  for each record: u32_le(point_offset) || u64_le(len(sidecar_identity)) || sidecar_identity))
  (`G:1248-1257`) - note **little-endian** here, unlike the rest of the topic.
- In the query path the "ciphertext"/identity of an indexed record is the **AEAD envelope's
  base64 ciphertext string bytes**, not the OpenFHE ciphertext (`Q:3239-3257`).

### 8.6 Optimizer graph guard
- `Q:3356-3360`: segment-native search refuses `OptimizerCandidate` graphs with a service error
  ("must be searched through the residual query-side HNSW path").
- Snapshot builder routes such segments' sidecars to `residual_records` (brute-force path)
  instead (`lib/collection/src/shards/local_shard/ckks_search.rs:75-80`); the guard in `Q` is a
  defence-in-depth assertion. Rationale: optimizer graphs are index-adjacency chains with no
  similarity information (`G:306-308`, `DOC:4542-4545`).
- Query-time graph build is disabled; missing graph with `hnsw_ef` -> bad_input
  "query-time graph build is disabled" (`Q:3560-3564`, `DOC:4526-4529`). Search `ef` =
  `min(max(hnsw_ef, top+excluded, 1), n)` (`Q:3368-3369`).
- The collection-level persisted graph cache is only read under `#[cfg(test)]`; in production
  `persisted_graph = None` (`Q:3549-3553`, `DOC:4960-4961`), so outside segment-native artifacts
  every `hnsw_ef` request on a cache miss fails with bad_input.

## 9. What a drop-in OpenFHE worker must implement

1. Read NDJSON lines from stdin forever; write exactly one compact JSON line + `\n` per request
   to stdout, nothing else (no banner, no unsolicited output); keep stderr small (it counts toward
   the 64 MiB lifetime cap and is discarded). Exit cleanly on stdin EOF.
2. Accept `version:1`, `scheme:"openfhe-ckks"`, the 7 operations of 3.2. Unknown op -> any
   error (Qdrant will discard the worker; prefer writing an error JSON that fails Qdrant's
   decode, or exiting non-zero).
3. Context cache keyed by `context_id`. On full requests: base64url-nopad-decode
   `crypto_context` and `public_key`, `Deserialize` them (OpenFHE binary serialisation
   expected - the digest is over these exact bytes), check `parameters` == profile, optionally
   recompute the digest (section 2) and reject mismatch. On cached requests (no material) use the
   cached context.
4. Secret key + EvalMult key + EvalSum/rotation keys loaded from local files at start-up
   (read-only paths inside the Landlock allow-list); not provided by Qdrant.
5. `encrypt`/`encrypt_query`/`encrypt_batch`: `MakeCKKSPackedPlaintext(values)` (len <= 8192),
   encrypt under the supplied public key, serialise ciphertext (binary), return b64url-nopad;
   batch preserves order and count; each <= 16 MiB raw.
6. `score_encrypted_query[_batch]`: deserialize query + item ciphertexts; for `slots`-length
   vectors compute and **decrypt** the metric, return finite f64:
   dot = <q,x>; cosine = <q,x>/(|q||x|) (no prior normalisation is done by Qdrant);
   euclid = Euclidean distance (Qdrant native semantic is L2 distance, smaller better; decide
   sqrt vs squared consistently - legacy has no reference, v2 should match Qdrant's
   `Distance::Euclid` score = L2 distance); manhattan = sum |q_i - x_i| (requires decryption of
   both vectors or the difference; not polynomial). Batch: one score per item, in order.
   `score_plaintext_query[_batch]` analogously with plaintext `query_values` (legacy).
7. Every response: `{"version":1,"security_profile":"ckks-128-n16384-d4-scale50",
   "security_level_bits":128, ...}`; `noise_budget_bits` optional (>=0, finite).
8. Be single-threaded per process (Qdrant never pipelines: one outstanding request per worker,
   `OF:1128-1131`); concurrency comes from the pool.
9. Survive the sandbox: no file writes (RLIMIT_FSIZE=0, Landlock), no network (netns), cwd `/`,
   empty env except PATH, only fds 0-2 (plus program fd for scripts), umask 077,
   `no_new_privs`. Static linking or libraries under `/usr` `/lib*` recommended.
10. Binary must be root- or qdrant-owned, not g/o-writable, every parent dir likewise, <= 64 MiB,
   SHA-256 pinned (and optionally Ed25519-signed over the domain+digest).

## 10. v2 porting checklist (byte compat)
- Context digest: section 2 (BE u32 params, BE u64 lengths, 29-byte unprefixed domain).
- Server envelope: section 5.2-5.3 (u32 BE length-prefixed AAD, v1/v2 switch, suffix
  `01 0000000c "openfhe-ckks"`; plaintext JSON field order).
- Client vector sig: u32 BE lengths + raw u8 version + u64 BE rk_epoch/slots (section 6).
- Client query sig: unprefixed domain with NUL, u64 BE lengths, numbers as decimal strings,
  raw ciphertext last (section 5.6).
- Bridge signature: domain with trailing NUL || 32 raw digest bytes (section 4.1).
- Graph records digest uses **little-endian** (section 8.5).
- JSON request field order as in section 3.2; omit material fields when context cached.
