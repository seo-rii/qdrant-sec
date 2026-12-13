# 02 — Client-side private ANN (private HNSW over Path ORAM + result ORAM)

Scope: the legacy fork qdrant-sec (based on Qdrant v1.17.1), read-only analysis.
The goal is to let v2 re-implement byte-compatible encoders and the same algorithms without re-reading the legacy code.

Abbreviations used in citations:

- **P** = `lib/crypto/src/private_hnsw_oram.rs` (manifest, signatures, commitments, Merkle, server-side validation)
- **C** = `lib/crypto/src/private_hnsw_client.rs` (client: keys, node/bucket codec, Path ORAM, build, search, commit, client state)
- **R** = `lib/crypto/src/private_result_oram.rs` (payload/result ORAM)
- **S** = `src/common/private_hnsw.rs` (server runtime: sessions, read_paths, commit)
- **K** = `src/common/crypto.rs` (runtime option allowlists)
- **A** = `lib/crypto/src/aead.rs`

Line numbers are for the legacy tree at /home/user/qdrant-sec, at the time of analysis.

---

## 0. Global encoding conventions

| Item | Value | Cite |
|---|---|---|
| Base64 | base64url, **no padding** (`data_encoding::BASE64URL_NOPAD`). 32 B → 43 chars, 8 B → 11 chars, 64 B → 86 chars | P:23-25 |
| Hash | SHA-256 | throughout |
| Signature | Ed25519 (`ring`). JSON `{ "alg": "ed25519", "key_id": <id>, "sig": b64(64 B) }` | P:342 |
| Integers in binary messages | big-endian, unless the layout notes say little-endian (only f32 vector components are LE) | P:1018-1215, C:4530-4687 |
| bool in signature messages | 1 byte (0/1) | P:1018-1215 |

### ID validation

- **collection_id** (`validate_id`): 1–256 chars from `[A-Za-z0-9._:/@-]` (P:1604).
  Client-state and commit contexts use a max of 255 (C:4933).
- **key_id, rk_id, owner_signing_key_id**: 1–128 chars from the same set. `MAX_KEY_ID_LEN = 128` (A:21, A:1133).
- **vector_name**: 1–128 chars from `[A-Za-z0-9._@-]`, and not `.` or `..`.
  - It also must not look like a client-state artifact name. Before comparing, the name is lowercased and `_ - .` are stripped; the stem without an extension is checked too.
  - Rejected names:
    - `clientstate*`, `encryptedclientstate*`, `stateciphertext*`
    - `payloadfetchtoken`, `payloadfetchtokens`
    - `positionmap*`, `orampositionmap*`
    - `tokenmap*`, `tokenpositionmap*`
    - `stash*`
  - Cites: P:1616-1709, mirrored at C:4945-5037.

### Provider and binding strings

These are defined in `lib/crypto/src/control_plane.rs:13-23`.

| Provider | Binding |
|---|---|
| `vector/private-hnsw-oram@v1` | `private-hnsw-oram/v1` |
| `payload/private-result-oram@v1` | `private-result-oram/v1` |

---

## 1. Private HNSW manifest (P:212)

The manifest is serde JSON with `deny_unknown_fields`. Fields, in order:

```
version: u16 (=1)
provider: str
binding: str
collection_id: str
vector_name: str
key_id: str
rk_id: str
rk_epoch: u64
dim: u32
distance: "cosine" | "dot" | "euclid" | "manhattan"
hnsw: { m: u32, ef_construction: u32, max_layers: u32, fixed_neighbor_slots: u32 }
oram: { kind: "path_oram", bucket_size: u32, block_size_bytes: u32, tree_height: u32, path_batch_size: u32 }
fixed_budget: { enabled: bool, upper_layer_steps: u32, base_layer_steps: u32, paths_per_round: u32, fixed_result_k: u32 }
index_epoch: u64
root_hash: b64(32 B)
bucket_count: u64
logical_node_count: u64
dummy_node_count: u64
result_privacy: "ids_visible" | "private_payload_oram_required"
owner_signing_key_id: str
created_at_unix: u64
```

### Shape validation (P:1410-1496)

- `dim > 0`.
- `m`, `ef_construction`, `max_layers` are all `> 0`.
- `fixed_neighbor_slots >= m`.
- Every oram field is `> 0`, and `tree_height < 63`.
- `block_size_bytes >= 133 + 4*dim + 33*fixed_neighbor_slots`.
  This is the node block minimum for f32; see §5 and P:28-30.
- `fixed_budget.enabled == true`, and every step field is `> 0`.
- `path_batch_size <= 2^h`.
- `paths_per_round == path_batch_size`.
- `bucket_count == 2^(h+1) - 1`.
- `logical_node_count + dummy_node_count <= bucket_count * bucket_size`.
- Read/writeback budget per session: `fixed_steps = upper_layer_steps + base_layer_steps` (P:1388).

### Runtime allowlists (K:5060-5320)

| Field | Allowed values |
|---|---|
| `m` | 2..=128 |
| `ef_construction` | m..=4096 |
| `max_layers` | 1..=64 |
| `fixed_neighbor_slots` | m..=1024 |
| `bucket_size` | {2, 4, 8, 16} |
| `block_size_bytes` | {4096, 8192, 16384, 32768, 65536} |
| `tree_height` | 1..=20. `PRIVATE_ORAM_JSON_MERKLE_TREE_HEIGHT_MAX = 20` (K:421) |
| `path_batch_size` | 1..=1024, and also `<= 2^h` |
| `upper_layer_steps`, `base_layer_steps` | 1..=1_000_000 |
| `paths_per_round` | 1..=1024 |
| `fixed_result_k` | 1..=10000 |

Cross-field rules:

- **Read-batch byte cap:** `path_batch * (h+1) * (block*bucket + 4096) <= 64 MiB` (K:5216).
- **Result ORAM divisibility:** if `result_privacy = private_payload_oram_required`, the result-ORAM `path_batch_size` must divide `fixed_result_k` (K:8231-8278).
- **Runtime equality:** the server requires the manifest's `hnsw`, `oram` and `fixed_budget` objects to be exactly equal to the runtime instance options (S:1141-1208).

---

## 2. Signature messages (P:1018-1215)

Binary message primitives:

- `dom(x)` = u32 BE length ‖ bytes.
- `str(x)` = **u64 BE** length ‖ UTF-8 bytes.
- `uN` = big-endian.
- `bool` = 1 byte.

### 2.1 Manifest message

```
dom("qdrant-sec/private-hnsw-oram-manifest-signature/v1")
u16 version
str provider, str binding, str collection_id, str vector_name, str key_id, str rk_id
u64 rk_epoch
u32 dim
str distance
u32 m, u32 ef_construction, u32 max_layers, u32 fixed_neighbor_slots
str oram.kind
u32 bucket_size, u32 block_size_bytes, u32 tree_height, u32 path_batch_size
bool fixed_budget.enabled
u32 upper_layer_steps, u32 base_layer_steps, u32 paths_per_round, u32 fixed_result_k
u64 index_epoch
str root_hash        (the b64 string, not the raw bytes)
u64 bucket_count, u64 logical_node_count, u64 dummy_node_count
str result_privacy
```

**SURPRISE:** `owner_signing_key_id` and `created_at_unix` are NOT covered by the signature.

### 2.2 Read-paths message (P:1081-1159)

```
dom("qdrant-sec/private-hnsw-oram-read-paths-signature/v1")
str collection_id, str vector_name, str key_id, str rk_id
u64 rk_epoch, u64 index_epoch
str root_hash
u32 n_paths, then n × str(leaf_label)     (leaf_label = 11-char b64 of u64 BE leaf)
u32 requested_paths
bool dummy_paths_included                 (must be true)
str alg ("ed25519"), str signature_key_id
```

Validation rules:

- Paths must be unique.
- `requested_paths == len(paths)`.
- The client sign helper sets `requested_paths = manifest.oram.path_batch_size` (C:4345-4528).

### 2.3 Commit message (P:1160-1216)

```
dom("qdrant-sec/private-hnsw-oram-commit-signature/v1")
str collection_id, str vector_name, str key_id, str rk_id
u64 rk_epoch, u64 old_epoch, u64 new_epoch      (new == old + 1)
str old_root_hash, str new_root_hash
u32 n_buckets, then for each: u64 bucket_id, str ciphertext_sha256 (b64)   (bucket ids unique)
str alg, str key_id
```

`writeback_digest = b64(SHA256(commit message))` (P:1216).

### 2.4 Known-answer vectors (P:2153, P:2905-2960)

These come from P's tests and are mirrored by the JSON test-vector files:

- `docs/qdrant-sec-private-hnsw-oram-signature-test-vector.json`
- `docs/qdrant-sec-private-result-oram-signature-test-vector.json`

**Signing key:** `Ed25519KeyPair::from_seed_unchecked(&[7u8; 32])`.

**Fixture manifest (P:2153):**

| Field | Value |
|---|---|
| collection_id | `collection-uuid-1` |
| vector_name | `text` |
| key_id, rk_id | `tenant-a/vector-private-rk` (both) |
| rk_epoch | 7 |
| dim | 1536 |
| distance | cosine |
| hnsw | m=32, ef_construction=128, max_layers=16, fixed_neighbor_slots=64 |
| oram | path_oram, bucket_size=4, block_size_bytes=16384, tree_height=24, path_batch_size=8 |
| fixed_budget | enabled=true, upper=32, base=256, paths_per_round=8, fixed_result_k=10 |
| index_epoch | 42 |
| root_hash | b64([42; 32]) |
| bucket_count | 2^25 − 1 |
| logical_node_count | 500000 |
| dummy_node_count | 24288 |
| result_privacy | ids_visible |
| owner_signing_key_id | `tenant-a/private-hnsw-signing-v1` |
| created_at_unix | 1770000000 |

**Known answers:**

| Message | SHA-256(message) b64 | Ed25519 signature b64 |
|---|---|---|
| manifest | `1hzG6sGJ3RkYa_N_fB91X83CT5gF19sXnVxGdo2hiOQ` | `L9Q5eSm8eDGxINlvhFUYSsBiRrhqkc0eEcqbyqv9rnsAuqYCEv9k4ZWUL0RiWi-ft49oq-JBu9yX_xrtkXG_Bw` |
| commit (epoch 42→43, roots [42;32]→[43;32], buckets 9→sha [9;32], 27→sha [27;32]) | `K7D-QZtqOp7EBdqB0idlNYPSzjPMcg_Uripj067shYQ` | `wRomyqNMlHx22E4hNCitBRnqk06QhZ2Y_SwWnCrKhteedbtrxIslkFfUTiPWgl03hfFiKWJbzhi8jZVVb9u_Ag` |
| read_paths (paths `AAAAAAAAAAA`, `AAAAAAAAAAE`, requested 2, dummy=true) | `n_ChN7eT7j4hxnccWt9L4u65CYHUnOMr5K3f80SJTaA` | `xoxnYq-yulLq8ufkyv_wLANeEpsC2lYdbwWPr8KvjRgPc-3st2HrbKDwE_wQZTPiByEp_W5F3lVS84TWgbVcCw` |

v2 must reproduce these byte-for-byte if it claims v1 wire compatibility.

---

## 3. Bucket commitment (P:1318-1349; identical in C:4840-4862)

```
SHA256(
  u32 len ‖ "qdrant-sec/private-hnsw-oram-bucket-commitment/v1"
  u32 len ‖ collection_id
  u32 len ‖ vector_name
  u32 len ‖ key_id
  u32 len ‖ rk_id
  u64 BE rk_epoch
  u64 BE bucket_id
  u64 BE index_epoch
  32 raw bytes = SHA256(ciphertext)
) → b64
```

**SURPRISE:** strings here use **u32** length prefixes. The signature messages use u64, and the result ORAM uses u64 for strings (§9).

## 4. Merkle tree over bucket commitments (P:1766-1800; C:5335-5371)

**Construction:**

- **Leaves:** the decoded 32-byte commitments, indexed by bucket_id. No leaf domain prefix is applied.
- **Padding:** the leaf level is padded with all-zero 32-byte hashes up to the next power of two.
- **Parent:** `SHA256(0x01 ‖ left ‖ right)`.
- **Root:** returned as b64.

**Proof JSON** (`kind = "merkle_path_batch/v1"`):

```json
{"kind":"merkle_path_batch/v1","index_epoch":u64,"root_hash":b64,"bucket_count":u64,
 "leaves":[{"bucket_id":u64,"leaf_hash":b64,
            "siblings":[{"level":u32,"position":"left"|"right","hash":b64}]}]}
```

In the REST response the proof is carried as `proof: { kind, value: <JSON string> }`.

**Client verification (C:4045-4160):**

- Proof depth == log2(next_pow2(bucket_count)).
- Sibling levels are 0..depth, in order.
- `position == "right"` if the current index is even, else `"left"`.
- Duplicate leaves must be identical, and so must duplicate buckets. Duplicates occur because paths overlap and the server repeats buckets per path.
- A bucket's `index_epoch` may be `<=` the expected epoch. Buckets not rewritten keep their older commitments.
- Every returned bucket must be covered by a proof leaf.
- The proof JSON is capped at 4 MiB.
- The server builds the proof in `lib/collection/src/private_hnsw_oram_store.rs`:
  - proof structs at :214-276;
  - `read_bucket_batch_with_proof` at :2545.

---

## 5. Keys (C:224-380; A:126-195)

**Derivation:**

- **KDF:** HKDF-SHA256.
- **Salt:** `"qdrant-sec-aead-master-key-v1"`.
- **IKM:** the 32-byte resource key (rk).
- **Info:** a concatenation of fields, each encoded as u64 BE length ‖ bytes:
  ```
  "qdrant-sec/hkdf-context-info/v1"
  <subkey domain>
  "qdrant-sec/private-hnsw-client-kdf-context/v1"
  collection_id
  vector_name
  rk_id
  rk_epoch (8 bytes BE)
  ```

**Subkey domains** (`qdrant-sec/private-hnsw-<x>/v1`):

| x | Purpose | Used in production |
|---|---|---|
| `node-aead` | — | no (tests only, C:6556) |
| `bucket-aead` | bucket encryption | **yes** |
| `position-map` | client-state encryption | **yes** |
| `payload-token` | — | no (tests only) |
| `blind-result` | — | no (tests only) |

**Legacy derivation:** domain-only `derive_subkey` (info = [domain]) exists but is deprecated.

**AES-GCM invocation budget:** 2^32 invocations per key, with a warning at 2^31 (A:410-470). Tests: `lib/crypto/src/private_hnsw_client/budget_tests.rs`, `private_result_oram/budget_tests.rs`.

---

## 6. Node block plaintext (C:4530-4687)

The block has a fixed size of `133 + vector_bytes + 33*fixed_slots`, zero-padded to block_size (P:28-30). All integers are BE except vector components.

| Off | Size | Field |
|---|---|---|
| 0 | 4 | magic `"QPHO"` |
| 4 | 2 | u16 version = 1 |
| 6 | 32 | node_id |
| 38 | 32 | point_token |
| 70 | 8 | u64 level_mask |
| 78 | 1 | u8 encoding: f32_le = 1, i8_quantized = 2, pq_code = 3, binary_quantized = 4 |
| 79 | 1 | u8 deleted (0/1) |
| 80 | 8 | u64 generation |
| 88 | 1 | u8 payload_present |
| 89 | 32 | payload_token (zeros if absent) |
| 121 | 4 | u32 neighbor_count |
| 125 | 4 | u32 fixed_slots |
| 129 | 4 | u32 vector_len (bytes) |
| 133 | vector_len | vector bytes (f32 → little-endian) |
| … | 33·fixed_slots | per slot: 32-byte neighbor node_id ‖ u8 level. Unused slots are all zero |
| … | rest | zero padding to block_size |

**Decode validations:**

- Magic and version match.
- `level_mask != 0` and has the form `2^k − 1` (the node is present on levels 0..k−1).
- `neighbor_count <= fixed_slots`.
- Each neighbor level is `< 64` and set in level_mask.
- No self-neighbor, and no duplicate (neighbor, level) pair.
- f32 vectors are non-empty, `len % 4 == 0`, and every component is finite.
- Unused slots and padding are all zero.

## 7. Bucket plaintext and ciphertext

### 7.1 Plaintext (C:2570-2660)

```
"QPHB" | u16 version=1 | u32 bucket_size(Z) | u32 block_size(B)
Z × ( u8 occupied | B bytes block )     (empty slot: occupied=0, B zero bytes)
```

- Header is 14 bytes; total length is `14 + Z(1+B)`.
- **No bucket_id is stored** in the HNSW bucket plaintext; the AAD binds it.
- Within a bucket, node_ids, point_tokens and payload_tokens must each be unique.

### 7.2 Ciphertext (C:4742-4838; size check P:173-199, P:1288-1316)

```
0x01 (format version) | 12-byte random nonce | AES-256-GCM(ciphertext) | 16-byte tag
```

- **Exact size:** `1 + 12 + 16 + 14 + Z*(1+B) = 43 + Z*(1+B)`.
  - Both the server and the upload path enforce this fixed size.
  - Max ciphertext is 64 MiB.
- **AAD** (u32 length prefixes for strings):
  ```
  u32 len ‖ "qdrant-sec/private-hnsw-oram-bucket-aead/v1"
  u32 len ‖ collection_id, vector_name, key_id, rk_id
  u64 rk_epoch, u64 bucket_id, u64 index_epoch
  ```
- **Bucket JSON:**
  ```json
  {"version":1,"bucket_id":u64,"index_epoch":u64,"ciphertext":b64,"ciphertext_sha256":b64,"bucket_commitment":b64}
  ```
- **Open order:**
  1. Check sha256(ciphertext) == ciphertext_sha256.
  2. Recompute and check the commitment (§3).
  3. Check the version byte.
  4. AES-GCM open.
  5. Decode the bucket plaintext.

---

## 8. Path ORAM (HNSW client)

### 8.1 Tree geometry

- Leaves are `0..2^h`; a path has `h+1` buckets.
- Bucket ids are heap-indexed: root = 0, children of p are 2p+1 and 2p+2.
- Path for a leaf, root first: `[(2^l − 1) + (leaf >> (h − l)) for l in 0..=h]` (C:1925).
- Leaf label = b64(u64 BE leaf), always 11 chars (C:1895).
- **Random leaf** (C:1865): uniform rejection sampling over u64 BE values from `ring::rand::SystemRandom`.

### 8.2 Client state

- `position_map: BTreeMap<node_id[32], leaf u64>`.
- `stash: BTreeMap<node_id[32], NodeBlockPlaintext>`.

**SURPRISE: the HNSW stash has no bound.** The only stash test is `stress_oram`: STASH_LIMIT = 32, Z=4, h=6, 200 blocks, 4000 random accesses.

### 8.3 access(target, path_buckets, remap_leaf) (C:3018)

1. `old_leaf = position_map[target]`; error if missing.
2. Validate the served buckets: their ids must equal `path(old_leaf)` in order, and each bucket must have exactly Z slots.
3. **Before mutating anything**, check for duplicates:
   - node_ids against the stash and within the path;
   - point_tokens and payload_tokens against the stash and within the path.

   The target must be in the stash or on the path. The function then moves all path blocks into the stash. The result ORAM has the same structure; its explicit "validate before stash" version is R:2123-2173.
4. `position_map[target] = remap_leaf` (a fresh random leaf).
5. `evict(path(old_leaf))`.
6. Return `{old_leaf, new_leaf, block, writeback_buckets}`.

### 8.4 evict(path) (C:3281; R:2175-2220 is identical)

1. For each bucket on the path, **deepest first**, until the bucket has Z blocks: take the first stash entry in key order (BTreeMap ascending node_id) whose current position path contains this bucket id. Remove it from the stash and place it.
2. Pad each bucket with empty slots up to Z.
3. Output the buckets in **root-first** order.

This greedy, deepest-first fill keyed by sorted node_id is deterministic given the state, so v2 must keep the order to stay byte-identical in tests.

There is also a padding-only eviction, `evict_..._path(leaf, buckets)`, which works on a cloned state and commits it on success (R:2091 pattern).

**Append/rewrite helpers** (C:3327) require `generation_new = generation_old + 1` and leave upper-level neighbor slots untouched.

---

## 9. Build (C:1977-2570)

**Neighbor selection:**

- **Method:** brute force, O(n²). For each node and each level, all candidates on that level are sorted by (distance, node_id).
- **HNSW heuristic pruning:** keep a candidate c only if no already-selected neighbor s satisfies `d(s, c) < d(src, c)`. There is no fill-back.
- **Links are directed.** No reverse links are added.
- The neighbor count for base and upper layers comes from the function arguments.

**SURPRISE:** the build does not use `manifest.hnsw.m` or `ef_construction`.

**Levels (C:2143):** `level = trailing_zeros(SHA256("qdrant-sec/private-hnsw-level-assignment/v1" ‖ node_id))`, capped at max_level. level_mask = `(1 << (level+1)) − 1`.

**Placement:**

- Each node gets a random leaf.
- Blocks are placed greedily, deepest bucket on their path first.
- **Overflow during initial placement is an error**; there is no stash at build time.

**Benchmarks only:** a neighbor-clustered leaf assignment by BFS rank exists for benchmarks.

**Initial values:**

- Initial generation = 1.
- `dummy_node_count = capacity − logical`. `reserve_private_hnsw_oram_physical_slots` (C:2084) subtracts reserved slots from it.

**Entry node:** **SURPRISE:** `entry_node_id = blocks[0]`, i.e. the first input node, not a top-level node. It is stored in neither the manifest nor the client-state snapshot. The caller must persist it separately.

**Manifest construction:** C:2786.

---

## 10. Search (C:3554-3700)

The search is a **single loop of `fixed_steps = upper_layer_steps + base_layer_steps` ORAM accesses. There is no per-layer greedy descent**; upper_layer_steps and base_layer_steps only set the budget.

**Step loop.** Each step picks the node to access in this order:

1. The next node of the FIFO `pending` queue. It is seeded with the entry node, and the BFS adds neighbors.
2. Otherwise, pop the frontier entry with minimum (distance, node_id). Enqueue that node's unvisited neighbors (all levels) that either have a position-map entry or are cached.
3. Otherwise, use `padding_node_id` if one was given. If there is none, stop.

**Early stop:** only when padding is None, `hits >= ef`, and the best candidate is worse than the worst hit.

**Cached upper-layer nodes:** the client accesses `padding_node` instead of the real node, so the access is still a real ORAM path, and uses the cached block.

**Distances** (computed in f64):

| Metric | Formula |
|---|---|
| euclid | squared L2 |
| dot | −dot |
| cosine | 1 − clamp(cos, −1, 1) |
| manhattan | L1 |

**Result:** hits are sorted by (distance, node_id), truncated to ef, then truncated to k.

**Writebacks:**

- Pending writebacks are overlaid on later reads of the same bucket.
- At the end, writebacks are merged and emitted once per bucket.
- The encrypted variant reseals at `writeback_epoch = expected_epoch + 1`.
- The verified variant first checks the batch epoch, root and bucket count and the Merkle proof (§4), then opens.

**Strict validation (C:922-973):**

- `completed_steps == len(accessed_labels) == fixed_steps`.
- Hit distances are finite and hit ids are unique.

**Prefetch planner (C:2256-2420, C:3374-3436):**

- Directional filter: keep neighbor n if `Σ (n−c)(q−c) > 0`.
- Pad to `fixed_path_count` with unique random leaves, then sort the leaves.

**GAP:** the search loop reads **one path per step**, but the server requires exactly `path_batch_size` labels per read_paths call. The wire fixture only exercises `path_batch_size = 1` (`src/common/private_hnsw_wire_fixture.rs:674-730`). v2 must design real batching: each round accesses path_batch_size paths, with real ones plus padding.

---

## 11. Commit (C:4162-4344; P:800-1006)

**Steps:**

1. `new_epoch = old_epoch + 1`, with at least one updated bucket.
2. `updated_count <= session budget = min(bucket_count, max(path_len*batch, path_len*read_path_count))`, where `read_path_count` accumulates on the server since the last commit.
3. Recompute the old root from the stored leaf commitments and check that it equals old_root.
4. Check each updated bucket:
   - `index_epoch == new_epoch`;
   - the commitment uses the right context;
   - the ciphertext has the exact fixed size.
5. Replace those leaf commitments, recompute the root, and check that it equals new_root.
6. Verify the commit signature (§2.3).
7. **Manifest refresh (P:989):** set index_epoch and root_hash, then re-sign the manifest.

---

## 12. Encrypted client-state snapshot (C:579-620, C:1593-1810)

**Plaintext JSON:**

```json
{"version":1,"tree_height":u32,
 "positions":[{"node_id":b64,"leaf_label":"<11 chars>"}],
 "stash":[NodeBlockPlaintext serde]}
```

In the stash, byte arrays serialize as JSON number arrays and the encoding is a string such as `"f32_le"`.

**Raw ciphertext:** `u16 BE version=1 | 12-byte nonce | AES-GCM ct ‖ tag`, under the position-map subkey.

**AAD** (u32 string prefixes):

```
"qdrant-sec/private-hnsw-client-state-aead/v1"
collection_id, vector_name, key_id, rk_id
u64 rk_epoch, u64 index_epoch
raw 32-byte root
```

**Wrapper:** `{version, index_epoch, root_hash, ciphertext, ciphertext_sha256}`, max 256 MiB.

**SURPRISE: the HNSW snapshot is not padded**, so the ciphertext length leaks the stash size. The result ORAM snapshot is padded (§13.6).

**Backup:** see `docs/private-hnsw-oram-backup-recovery.md`.

- A Qdrant snapshot is not a full backup.
- The client must also keep the position maps, stashes, entry node and token map, bound to the epoch and root by a signed external-recovery checkpoint.
- The V2 checkpoint format lives in `private_oram_append_client.rs`.

---

## 13. Result (payload) ORAM (R)

### 13.1 Manifest

Fields: version, provider, binding, collection_id, key_id, rk_id, rk_epoch, oram{…}, index_epoch, root_hash, bucket_count, logical_result_count, dummy_result_count, owner_signing_key_id, created_at_unix.

There is **no vector_name**.

### 13.2 Signatures

Domains: `qdrant-sec/private-result-oram-{manifest-signature,commit-signature,read-buckets-signature,bucket-commitment}/v1`.

- **Manifest (R:3386):** str fields use u64 prefixes. It **includes owner_signing_key_id**, unlike HNSW, but not created_at.
- **Commit (R:3433):** same as HNSW but without vector_name.
- **read_buckets (R:3513):**
  ```
  str collection_id, key_id, rk_id
  u64 rk_epoch, index_epoch
  str root
  u64 bucket_count
  u32 n, then n × u64 bucket_id
  str alg, str key_id
  ```
  The bucket sequence must:
  - have a length that is a multiple of path_len;
  - have each path start at 0 and follow children 2p+1 or 2p+2;
  - contain unique paths.

### 13.3 Commitment and AAD (R:3556-3598, R:4179-4230)

**SURPRISE:** strings use **u64** length prefixes; the domain uses a u32 prefix.

- Commitment input: the same field order as §3 without vector_name.
- Bucket AAD domain: `qdrant-sec/private-result-oram-bucket-aead-context/v1`.
- Client-state AAD domain: `qdrant-sec/private-result-oram-client-state-aead-context/v1`.

### 13.4 KDF (R:643-745)

- Context domain: `qdrant-sec/private-result-oram-client-kdf-context/v1`.
- Fields: [collection_id, rk_id, rk_epoch BE].
- Subkeys:
  - `qdrant-sec/private-result-oram-bucket-aead/v1`
  - `qdrant-sec/private-result-oram-client-state-aead/v1`

### 13.5 Blocks and buckets (R:2221)

**Payload block:**

```
"QRPO" | u16 version=1 | payload_fetch_token[32] | point_token[32] | u8 deleted | u64 generation
| u32 payload_len | payload bytes | zero padding to B
```

**Bucket plaintext:**

```
"QRPB" | u16 version=1 | u64 bucket_id | u32 Z | u32 B | Z × (u8 occupied | B bytes)
```

- The header is 22 bytes. Unlike HNSW, the bucket_id IS stored.
- Ciphertext: `0x01 | nonce12 | ct | tag16`.

### 13.6 Access, evict and fetch

**Access (R:2051):** keyed by payload_fetch_token. It is otherwise identical to §8.3.

- `load_private_result_oram_path_into_stash` (R:2123) performs all checks before inserting anything:
  - bucket id and order match;
  - Z slots per bucket;
  - no duplicate fetch token against the stash or within the path;
  - no duplicate point token against the stash or within the path;
  - the required token is present.
- Eviction (R:2175) is the same greedy, deepest-first fill as §8.4.
- Padding eviction (R:2091) works on a clone and commits on success.

**Fetch flow:**

1. Pad the `fixed_result_k` real tokens with dummy tokens from a caller-supplied pool (C:974-1030).
2. The ordered planner spreads leaf collisions across batches (R:1895).
3. Each batch holds exactly `path_batch_size` tokens. Duplicate leaves within a batch are replaced by random dummy leaves; leaves are sorted; bucket ids are concatenated per path (R:1791).
4. Verified fetch (R:2591-2870):
   - open all batches at epoch E;
   - access each token;
   - evict along the padding paths;
   - reseal every touched bucket at E+1;
   - make one commit.
5. Finalize (C:1033) checks that the token and point_token match the expected values and rejects deleted blocks.

**Client-state padding (R:841-1016):** the plaintext is zero-padded to `widest_block_json * stash_capacity + stashless_len`, and the padding is stripped on open.

---

## 14. Server runtime (S) and REST

**Routes** (`src/actix/api/private_hnsw_api.rs:238-484`), all POST under `/collections/{c}/private-hnsw/{v}/`:

- `manifest`
- `buckets` (upload)
- `session`
- `oram/read_paths`
- `oram/commit`
- `session/{id}/close`

**Bodies** (`api.rs:58-221`):

- **Open session:** `{client_id, desired_epoch, fixed_budget, result_privacy}`.
- **read_paths:** `{session_id, index_epoch, root_hash, paths:[label], padding:{requested_paths, dummy_paths_included}, client_signature}`.
  Response: `{index_epoch, root_hash, buckets:[bucket JSON, duplicated per path], proof:{kind, value}}`.
- **commit:** `{session_id, old_epoch, new_epoch, old_root_hash, new_root_hash, updated_buckets, commit_signature}`.

**Sessions:**

- Held in memory.
- UUIDv4 id.
- 300 s lease, renewed only on commit.
- At most 1024 sessions.
- One active writer per (collection, vector), holding an exclusive lock.
- `read_path_count` accumulates and is reset on commit.
- A session may commit multiple times.

**Checks on each read (S:1880-2135, S:3714-4135):**

- The lease is live.
- Epoch and root equal the current values.
- Exactly path_batch_size unique labels, with dummy flag true.
- The signature key_id equals `manifest.owner_signing_key_id`, and the Ed25519 signature verifies against the runtime option `signature_public_keys {key_id: b64(32 B)}` (S:3376).
- Labels are within `2^h`.
- Buckets and proof are consistent, and each ciphertext has the fixed size.

**Commit:** the pending-journal store commit runs in a detached task (S:2313-2494).

**Store:** `lib/collection/src/private_hnsw_oram_store.rs`.

---

## 15. Tests and benchmarks

**Recall tests** (`lib/crypto/tests/private_hnsw_recall.rs`):

Common setup:

- Data comes from a SplitMix64 generator, with uniform values in [−1, 1].
- Queries are anchor points plus 0.08 noise.
- Euclid, K = 10, 16 neighbors, single layer (`from_f32_points`).
- Z = 4, B = 2048.
- Leaves are assigned as `(i*1009 + 97) mod 2^h`.
- Padding node = entry node.

Cases:

| Test | Data | Search | Floors |
|---|---|---|---|
| CI | 512 pts × 32 dims, 24 queries | ef 128, 256 steps, h=9 | mean ≥ 0.97, min ≥ 0.80, top1 ≥ 0.95 |
| CI, non-anchor | same | same | mean ≥ 0.95, p10 ≥ 0.80, min ≥ 0.70, top1 ≥ 0.90 |
| `#[ignore]` nightly | 2048 pts, 64 queries | ef 256, 512 steps, h=11 | mean ≥ 0.97, p10 ≥ 0.90, min ≥ 0.70, top1 ≥ 0.95 |

Other checks:

- Encrypted results == plaintext results.
- proptest, 16 cases: equality holds and recall is monotonic in budget.

**Caveat:** steps cover about 50% of the corpus, so these tests are close to brute force and do not demonstrate sublinear ANN.

**Bench** (`lib/crypto/benches/private_hnsw_oram_bench.rs`): 64 pts × 32 dims, 8 neighbors, 32 steps, h=8, Z=4, B=4096; it also has an upper-layer-cache variant.

**Doc pointers in `docs/ckks.md`:**

| Line | Topic |
|---|---|
| :155 | v2 append-only providers |
| :1645 | provider table |
| :2440-2460 | budget rules |
| :2707 | height cap 20 |
| :2855 | result privacy modes |
| :3522 | commitment |
| :3606 | strict validation |
| :3688 | manifest-bound KDF |

---

## 16. v2 guidance: port verbatim vs redesign

**Port verbatim** (wire/KAT compatible; keep the v1 domains):

- base64url-nopad and every binary message layout (§2, §3, §7, §12, §13).
- The Merkle construction and proof JSON (§4).
- The HKDF info construction (§5).
- The node and bucket codecs (§6, §7).
- Path geometry, the leaf label, Path ORAM access, and the greedy deepest-first eviction keyed by sorted id (§8).
- The result-fetch padding and batch planner (§13.6).
- The KAT vectors in §2.4 and the two docs JSON vectors, which serve as golden tests.

**Redesign:**

- (a) Real HNSW construction: bidirectional links, M/ef from the manifest, an entry node at the top level persisted in the client artifact.
- (b) Layered greedy descent on upper levels, then beam search on the base level, within the fixed budget.
- (c) Batch each search round into exactly path_batch_size paths, with real paths plus dummy paths.
- (d) Bound the stash and pad the HNSW client state, as the result ORAM already does.
- (e) Sign owner_signing_key_id and created_at in the manifest. This needs a new `/v2` domain.
- (f) In the new v2 domains, unify string length prefixes; HNSW uses u32 and the result ORAM u64.
- (g) Move sessions, leases and journals out of process memory, for example into PostgreSQL per the v2 plan.
- (h) Drop the unused derived keys: node-aead, payload-token, blind-result.
- (i) Replace the near-brute-force recall tests with sublinear-budget recall tests.
