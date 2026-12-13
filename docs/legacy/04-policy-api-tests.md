# 04 - Profiles, policy, API surface, errors, CI and test inventory (legacy qdrant-sec)

Source: `/home/user/qdrant-sec`, HEAD 2ddd2ff, a shallow clone of 75 commits. It is a Qdrant v1.17.1 fork. I read the repo only and changed nothing.

The spec's pinned commit 29615f5b and base eabee371 are not in the local clone, so I could not diff against upstream. I identified the sec additions by their content.

All paths are relative to the repo root unless they are absolute. `crypto.rs` means `src/common/crypto.rs` and `query.rs` means `src/common/query.rs`.

---

## 0. Provider / binding / marker constants (needed for every section)

| Provider id (`lib/crypto/src/control_plane.rs:10-25`) | Binding |
|---|---|
| `payload/aes-256-gcm@v1` | `payload-field/v1` |
| `payload/client-aead@v1` | `client-payload-envelope/v1` |
| `payload/private-result-oram@v1` | `private-result-oram/v1` |
| `vector/openfhe-ckks@v1` | `vector-envelope/v1` |
| `vector/client-ckks@v1` | `vector-envelope/v1` |
| `vector/private-hnsw-oram@v1` | `private-hnsw-oram/v1` |
| `metadata/aes-256-gcm@v1` | `metadata-value/v1` |
| `metadata/blind-index-hmac@v1` | `metadata-exact-match-token/v1` |

- The v2 ids `vector/private-hnsw-oram@v2`, `payload/private-result-oram@v2` and the bindings `private-hnsw-oram/v2` and `private-result-oram/v2` exist only as mutation-session manifest constants (`lib/crypto/src/private_oram_mutation.rs:16-19`).
  - They are NOT accepted as runtime `crypto.instances[*].provider`.
  - The runtime allowlist is exactly the 8 v1 ids (`crypto.rs:3700-3710`, `validate_crypto_settings`).
- Markers:
  - `$qdrant_ciphertext`: the generic envelope (control_plane).
  - `$qdrant_sec`: server payload envelope (`lib/crypto/src/payload.rs:17`).
  - `$qdrant_client_aead` (`payload.rs:18`).
  - Envelope kinds `payload_text` and `metadata_value` (`payload.rs:19-20`).
  - `$qdrant_sec_vectors`: the sidecar payload field (`lib/crypto/src/vector.rs:20`).
  - `$qdrant_sec_ckks_vector` (`vector.rs:21`).
  - `$qdrant_sec_client_ckks_vector` (`vector.rs:22`).
  - `CKKS_SCHEME = "openfhe-ckks"` and `CKKS_PROFILE = "ckks-128-n16384-d4-scale50"` (`vector.rs:16-17`).
  - `$qdrant_sec_ckks_query`: the REST marker for a signed client CKKS query vector.

### 0.1 Generic CiphertextEnvelope (`lib/crypto/src/control_plane.rs:79-228`)

- JSON object with `deny_unknown_fields`. Fields:
  - `version: u16`, must be >= 1.
  - `capability`: snake_case enum, one of `payload_value`, `vector_ciphertext`, `metadata_value`, `metadata_exact_match_token`.
  - `provider`.
  - `instance_fingerprint`.
  - `key_id`.
  - `binding`: optional.
  - `headers`: map, omitted when empty.
  - `body`: must be non-empty.
- Stored form: `{"$qdrant_ciphertext": {...}}`. The outer object must have exactly 1 key, otherwise `MalformedEnvelope`. The proptest in `lib/crypto/tests/fuzz_security.rs:2468` asserts this.
- Identifier rule (`validate_identifier`): 1..=255 bytes of `[A-Za-z0-9._:\-/@]`.
- Envelope `key_id` uses `aead::validate_key_id`: non-empty, `[A-Za-z0-9._:-]`, at most `MAX_KEY_ID_LEN` (`lib/crypto/src/aead.rs:1104`). `/` and `@` are NOT allowed.
- Untrusted text in errors goes through `bounded_untrusted_text`: first 32 chars, `escape_debug`, then `...` (`aead.rs:516`).
- `CryptoRegistry`, `CryptoSuite` and `CompiledCollectionCryptoPlan` (`control_plane.rs:230-381`) are used only by tests.
  - Production references outside lib/crypto: only `GENERIC_CIPHERTEXT_MARKER`, in `src/segment_inspector.rs:8,122`.
  - `CiphertextEnvelope` is used only in `lib/crypto/tests/fuzz_security.rs:535-537,2460-2468`.
  - v2 can adopt the format, but there is no legacy runtime that produces it.

### 0.2 Runtime identifiers

- `is_crypto_identifier`: 1..=128 bytes of `[A-Za-z0-9._:\-/@]` (`crypto.rs` around 7502). `settings.rs` mirrors it as `validate_crypto_runtime_identifier`.
- client_id: at most 256 bytes of `[A-Za-z0-9._:/@-]`.
- ORAM `session_id`: ASCII alphanumeric, `-` and `_` (`src/common/private_hnsw.rs:3524-3535`). The error is "private HNSW ORAM session_id is invalid".

---

## (a) Capability matrix (provider x operation)

Legend: **S** = supported, **R** = rejected (fail-closed), **P** = partial / conditional, **n/a** = not applicable.

Sources:
- `docs/ckks.md` feature matrix L54-66 and unsupported list L42-52.
- Signed CKKS examples table L4625-4660.
- Private HNSW rules L2368-2416.
- Strict mode L2337-2347.
- The query.rs line numbers cited per cell.

### a.1 Payload / metadata providers

| Operation | payload/aes-256-gcm@v1 | payload/client-aead@v1 | payload/private-result-oram@v1 | metadata/aes-256-gcm@v1 | metadata/blind-index-hmac@v1 |
|---|---|---|---|---|---|
| upsert / set_payload / overwrite | S (server encrypts) | S (client envelope, signature verified, nonce replay ledger) | R on the normal API. Guard: "...Use /private-result-oram/session and compatible SDK fetch APIs." (`lib/collection/src/config.rs:3328`). Data enters only through the manifest/bucket upload routes | S | S (client token) |
| read, `encrypted_payload:raw` | S (ciphertext returned) | S | R. Point-level payload read rejected (`query.rs:6046`) | S | S |
| read, `redacted` | S | S | R | S | S |
| read, `decrypted` | P. Needs the `payload_decrypt` access flag (`lib/storage/src/rbac/mod.rs:44-75`). Disabled in strict mode (`query.rs:5975-5981`) | R. The server has no key (`query.rs:5972/5979/5999` rules) | R | P (as for AES payload) | R (one-way token) |
| filter / payload index | R on ciphertext paths. Grouping by encrypted fields rejected (`query.rs:3948/3979`) | R | R | R | P. Exact match through the token only |
| group_by on the field | R (`query.rs:3979`) | R | R | R | R |
| points export (`POST /collections/{c}/points/export`, `src/actix/api/retrieve_api.rs:324`) | P. Explicit encrypted payload policy required; vectors rejected | P | R | P | P |
| snapshot create / export | P. Requires the `snapshot_export` access flag (`rbac/mod.rs:205-380`) | P | P (ORAM store included; external recovery flow) | P | P |
| shard transfer / replication | P. Peer capability fingerprint parity required (`crypto.rs:3601-3615`); cluster attestation env required (`crypto.rs:2972-2982`) | R in cluster mode: "requires a cluster-wide nonce replay ledger" (`crypto.rs:2948-2960`) | P. Only through consensus-backed epoch/root CAS (`private_result_oram.rs:3024`) | P (as AES payload) | S (no server key) |
| crypto migration (`run-payloads`) | S (Disabled->Encrypting->Active<->Rotating, Active->Decrypting->Disabled; `lib/collection/src/config.rs:2675-2707`) | R. Server cannot re-encrypt | R | S | R |
| strict zero-trust profile | R: "server-side AEAD provider is not allowed in strict zero-trust profile: {p}" (`crypto.rs:5395-5462`) | S | S (fixed budget mandatory) | R | S |

### a.2 Vector providers

| Operation | vector/openfhe-ckks@v1 (trusted bridge) | vector/client-ckks@v1 | vector/private-hnsw-oram@v1 |
|---|---|---|---|
| upsert / update_vectors | S. Plaintext vector encrypted by the bridge process; stored in the `$qdrant_sec_vectors` sidecar | S. Client ciphertext stored opaquely (`search_mode` must be `opaque_storage_only`, `crypto.rs:4187`) | R on the normal API. Guard: "vector/private-hnsw-oram@v1 requires client-led private ORAM sessions. Use /private-hnsw/{vector}/session and compatible SDK traversal APIs." (`config.rs:3321`) |
| inference-derived vectors (Document/Image) | R (`query.rs:8636`) | R | R |
| encrypted vector returned in read | R (`query.rs:1321`, `query.rs:3841`) | R | R. Point-level vector reads rejected (`query.rs:6444`) |
| nearest (dense) | P. Signed client query (`$qdrant_sec_ckks_query`) or plaintext query only with `allow_plaintext_queries` and `plaintext_query_tcb_ack` | R (opaque storage only) | R through query; client-led ORAM traversal instead |
| recommend (raw dense) | P. Single node only. `average_vector` must have exactly 1 positive (`query.rs:6738`). `best_score` and `sum_scores` need dot or cosine (large-better, `query.rs:1257/1277`). Each source counts toward `ckks_scoring_source_batch_max` (`query.rs:6751`) | R | R |
| recommend `lookup_from` | R (`query.rs:4802`) | R | R |
| discover / context | P. Dot or cosine only; single node (`docs/ckks.md` L4625-4660) | R | R |
| query groups | P. At most `ckks_grouped_max_candidates` (`query.rs:4056`). `lookup_from` rejected (`query.rs:8084`). Group by sidecar field rejected (`query.rs:3948`) | R | R |
| MMR | P. Needs a large-better metric (`query.rs:1221`); candidate max (`query.rs:2039`) | R | R |
| search matrix | P. Sample at most 512, so at most 512^2 pairs (`query.rs:4072`) | R | R |
| only these query kinds | dense nearest, raw-dense recommend, discover, context (`query.rs:1158`) | - | - |
| quantization / `indexed_only` / ACORN | R (`query.rs:1328`). Quantization is also rejected at collection create (`crypto.rs:2817-2862`) | R | R |
| HNSW over ciphertext (sidecar graph) | P. Graph must already exist; no query-time build (`query.rs:3562`). Implemented in `lib/segment/src/index/hnsw_index/ckks_ciphertext_graph.rs` | R | n/a (own ORAM HNSW) |
| distributed (cluster.enabled) | R for signed client queries, because the nonce replay cache is process-local (`crypto.rs:1514-1520`, called at `crypto.rs:1840` and `query.rs:6733`) | P | P. Needs consensus-backed epoch/root CAS (`private_hnsw.rs:3593-3599`) |
| client-led session (open/read_paths/commit/close) | n/a | n/a | S (REST and gRPC, section d) |
| mutation v2 append | n/a | n/a | S. Linux-only REST, no gRPC (`src/actix/mod.rs:330`) |
| strict profile | R: "trusted-bridge vector provider is not allowed in strict zero-trust profile" | S | S. `fixed_budget.enabled` must be true (`crypto.rs:4601`) |

### a.3 Collection-level constraints

- Create collection with encrypted vectors and quantization is rejected. A stable UUID is required (`crypto.rs:2817-2862`).
- Recovered collections: in-flight migration states are rejected and a UUID is required (`crypto.rs:3026-3084`).
- `CollectionEncryptionConfig` (`lib/collection/src/config.rs:3001-3160`):
  - Fields: `{version, key_id, crypto_schema_version (default 1), encryption_epoch, migration_state, rules[{id, selector{kind: payload_paths|vector_names|metadata_keys}, instance, binding}]}`.
  - The public config requires `migration_state = active`.
  - client-payload, metadata-value and blind-index rules require `key_id` and an epoch > 0.
  - Carried in gRPC as `collections.proto:492 encryption_json = 19` (JSON string).

---

## (b) Strict-mode and policy rules

### b.1 `crypto.zero_trust_profile` (`crypto.rs:5395-5462`, `validate_zero_trust_profile`)

- Only the value `"strict"` is valid. Any other value is an error, and absent means non-strict.
- Strict requires all of the following:
  1. `allow_inline_key_material` is false.
  2. `materials` is empty.
  3. `backends` is empty, so there is no OpenFHE bridge.
  4. Every instance provider is one of client-aead, private-result-oram, blind-index, client-ckks or private-hnsw-oram.
     - AES payload and metadata providers fail with "server-side AEAD provider is not allowed in strict zero-trust profile: {p}".
     - openfhe-ckks fails with "trusted-bridge vector provider is not allowed in strict zero-trust profile".
     - Unknown providers hit `_ => {}` in this match and are rejected later by the allowlist at `crypto.rs:3700-3710`. This is ordering-dependent; v2 should reject them explicitly.
  5. private-hnsw `fixed_budget.enabled` is true (`crypto.rs:4601`).
- Session open re-checks fixed budget under strict (`src/common/private_hnsw.rs:1723`; `src/common/private_result_oram.rs:1321`). Result ORAM always requires a fixed budget (`private_result_oram.rs:1327`).
- The `encrypted_payload: "decrypted"` read is disabled under strict (`query.rs:5975-5981`).
- `docs/ckks.md` L2337-2347 documents strict.

### b.2 Option allowlists per provider (`crypto.rs:322-432`; documented at `docs/ckks.md` L2302-2326)

| Provider | Allowed option keys | Extra rules |
|---|---|---|
| payload/aes-256-gcm, metadata/aes-256-gcm | `key_id`, `material_fingerprint_id`, `retired_materials` | material role `sym_key` only |
| payload/client-aead | `key_id`, `key_id_required`, `expected_rk_id`, `min_rk_epoch`, `max_rk_epoch`, `signature_public_keys` | `key_id_required` must be true; `expected_rk_id` required; min==max epoch; `signature_public_keys` required, at most 8, unique, each 43-char base64url Ed25519; no materials, no backend_ref. `docs/ckks.md` omits `key_id_required` |
| vector/openfhe-ckks | `key_id`, `material_fingerprint_id`, `profile`, `crypto_context_b64`, `public_key_b64`, `allow_plaintext_queries`, `plaintext_query_tcb_ack`, `score_plaintext_output_tcb_ack`, `signature_public_keys` | `score_plaintext_output_tcb_ack` required and must equal `qdrant-sec-ckks-score-output-tcb-v1`; when plaintext queries are allowed, `plaintext_query_tcb_ack` must equal `qdrant-sec-ckks-plaintext-query-tcb-v1`; role `sym_key`; needs `backend_ref` |
| vector/client-ckks | `key_id`, `expected_rk_id`, `min_rk_epoch`, `max_rk_epoch`, `search_mode`, `profile`, `crypto_context_b64`, `public_key_b64`, `signature_public_keys` | `search_mode` = `opaque_storage_only` (`crypto.rs:4187`); no materials, no backend |
| vector/private-hnsw-oram | `key_id`, `expected_rk_id`, `min_rk_epoch`, `max_rk_epoch`, `search_execution`, `search_mode`, `result_privacy`, `distance`, `dim`, `hnsw`, `oram`, `fixed_budget`, `integrity`, `signature_public_keys` | see b.3 |
| payload/private-result-oram | `key_id`, `expected_rk_id`, `min_rk_epoch`, `max_rk_epoch`, `oram`, `integrity`, `signature_public_keys` | as b.3 for `oram` (block sizes also allow 1024 and 2048) and `integrity` |
| metadata/blind-index-hmac | `key_id`, `expected_rk_id`, `min_rk_epoch`, `max_rk_epoch` | no materials |

### b.3 Private HNSW instance validation (`crypto.rs:4511-4613`; nested options `crypto.rs:4960-5380`)

- `key_id == expected_rk_id` and `min_rk_epoch == max_rk_epoch`.
- `search_execution = client_led`, `search_mode = private_hnsw_oram`.
- `result_privacy` is `ids_visible` or `private_payload_oram_required`.
- `distance` is one of `cosine|dot|euclid|manhattan`. `dim` is in 1..=65536.
- `hnsw`: `m` 2..=128; `ef_construction` m..=4096; `max_layers` 1..=64; `fixed_neighbor_slots` m..=1024.
- `oram`:
  - `kind = path_oram`; `bucket_size` in {2,4,8,16}.
  - `block_size_bytes` in {4096,8192,16384,32768,65536}. Result ORAM also allows 1024 and 2048.
  - `tree_height` 1..=20; `path_batch_size` 1..=1024 and <= 2^tree_height.
  - Read-batch bound: `path_batch*(h+1)*(block*bucket + 4096) <= 64 MiB`.
  - `block_size >= private_hnsw_min_f32_node_block_bytes(dim, fixed_neighbor_slots)`.
- `fixed_budget`: `{enabled, upper_layer_steps 1..=1e6, base_layer_steps 1..=1e6, paths_per_round 1..=1024 and == oram.path_batch_size, fixed_result_k 1..=10000}`.
- `integrity`: `{manifest_signature_required, commit_signature_required, merkle_root_required}`. All must be true.
- Unknown nested fields are rejected.
- `docs/ckks.md` L2368-2416 documents these rules.

### b.4 Materials / backends / runtime config (`src/settings.rs:302-620`; `config/config.yaml:330-411`; `crypto.rs:402-412`)

- `crypto.allow_inline_key_material` defaults to false. `value_b64` is only usable with it, and never in strict mode.
- Material fields:
  - `kind` is one of `symmetric_key_32`, `wrapping_key_32`, `wrapped_symmetric_key_32`.
  - Other fields: `source` (env/path/fd/inline/vault-like), `env`, `path`, `fd`, `value_b64`, `vault_field`, `expected_host`, `timeout_ms`, `provider_key_version`, `provider_attestation_id`, `wrapped_by`, `wrap_algorithm`, `nonce`, `wrapped_key_b64`, `rk_epoch`, `state`, `scope`.
- Backends:
  - Fields: `kind`, `program`, `sha256_b64`, `signature_public_key_b64`, `signature_b64`, `size`, `timeout_ms`, `max_output_bytes`, `landlock_read_allow_roots`.
  - Kinds: `process`, `process_pool`, and the `_landlock`, `_landlock_netns`, `_landlock_strict` and `_landlock_strict_netns` variants of each (`crypto.rs:402-412`).
- CKKS limits:
  - `ckks_grouped_max_candidates`: 4096
  - `ckks_scoring_source_batch_max`: 32
  - `ckks_query_nonce_replay_ttl_secs`: 300
  - `ckks_query_nonce_replay_cache_max_entries`: 100000
- `storage.private_oram_external_recovery` (`config/config.yaml:33-45`):
  - `max_snapshot_bytes`: 1 TiB
  - `max_total_staged_bytes`: 2 TiB
  - `max_unpacked_bytes`: 1 TiB
  - `min_free_space_bytes`: 1 GiB
  - `max_concurrent_verify_prepare`: 1
- `cluster.consensus.private_oram_mutation_v2_activation{authority, cluster_identity_digest, cluster_first_voter_peer_id, authority_bundle_path}` (`src/settings.rs:218-231`).
- Audit config: `enabled`, `dir`, `rotation` (daily|hourly), `max_log_files` (7), `trust_forwarded_headers`.
- Env vars:
  - `QDRANT_CRYPTO_CLUSTER_ATTESTATION_B64`: 43 chars, required for server-keyed providers in cluster mode (`crypto.rs:2972-2982`).
  - `QDRANT_CRYPTO_MK_B64`: example material env.
- The settings tests reject legacy CKKS runtime sections.

### b.5 Cluster policy

- client-aead payload is rejected when `cluster.enabled`: "requires a cluster-wide nonce replay ledger" (`crypto.rs:2948-2960`).
- Signed client CKKS queries are rejected when `cluster.enabled` (`crypto.rs:1514-1520`).
- Server-keyed providers need the cluster key attestation env (`crypto.rs:2972-2982`).
- Peer parity: transfer and replication fail closed on a fingerprint mismatch (`crypto.rs:3601-3615`). Error text: "crypto runtime capability mismatch for peer {peer_id}; encrypted shard transfer and replication must fail closed".

### b.6 Capability fingerprint, byte-exact (`crypto.rs:3133-3205`, `crypto_runtime_capability_fingerprint`)

- Canonical JSON with keys sorted via BTreeMap:
  - `{"version":1,"crypto":{...}}`.
  - `crypto` holds `allow_inline_key_material`, `zero_trust_profile`, `has_cluster_key_attestation`, `instances{name:{provider, materials, backend_ref, options (sanitized)}}`, `materials` and `backends`.
  - `materials{name:{kind, source, env, path, fd, has_fd, has_value_b64, vault_field, expected_host, timeout_ms, provider_key_version, provider_attestation_id, wrapped_by, wrap_algorithm, has_nonce, has_wrapped_key_b64, rk_epoch, state, scope, key_commitment}}`.
- Output: SHA-256 of the JSON, then base64url without padding.
- Exported through internal telemetry `telemetry_internal.proto:46 crypto_runtime_capability_fingerprint = 4`.

### b.7 Binary capability digests (`crypto.rs:3090-3121`)

- v2 digest, SHA-256 over the concatenation of:
  1. the domain string `qdrant-sec/private-oram-mutation-v2-binary-capability/v1`
  2. `PRIVATE_ORAM_CONSENSUS_WIRE_PROTOCOL_MIN_VERSION`, big-endian
  3. the protocol capability digest v2, prefixed by its length as u64 BE
  4. `CARGO_PKG_VERSION`
  5. the provider string `vector/private-hnsw-oram@v2`
- Output is base64url without padding.
- v3 is the same with the `...-v3-...` domain and `PRIVATE_ORAM_CONSENSUS_WIRE_PROTOCOL_VERSION`.

### b.8 Client CKKS query signature message, byte-exact (`crypto.rs:7522-7563`)

```
msg = b"qdrant-sec/client-ckks-query-signature/v1\0"
for f in [ "1", CKKS_SCHEME, CKKS_PROFILE, collection_id, vector_name, key_id, rk_id,
           decimal(rk_epoch), query_nonce, context_digest, decimal(slots),
           ciphertext_sha256 /* b64url-nopad(SHA-256(ciphertext)) */, signature_alg, signature_key_id ]:
    msg += u64_be(len(f)) || f
msg += u64_be(len(encrypted_query)) || encrypted_query   // raw ciphertext bytes
sig = Ed25519(msg)  // 64 bytes, b64url-nopad = 86 chars
```

- KAT: `docs/ckks-client-query-signature-test-vector.json`, checked at `crypto.rs:13366`.

### b.9 Client CKKS query envelope

- REST form (`lib/api/src/rest/schema.rs:565-595`), with `deny_unknown_fields`:
  - `version` is u8 and must be 1.
  - String fields: `scheme`, `security_profile`, `collection_id`, `vector_name`, `key_id`, `rk_id`.
  - `rk_epoch` is u64 and must be > 0.
  - `query_nonce`: 16 b64url chars = 12 bytes.
  - `context_digest`: 43 chars = 32 bytes.
  - `slots` must be > 0.
  - `ciphertext_sha256`: 43 chars.
  - `ciphertext`: b64url, at most 16 MiB decoded.
  - `signature{alg:"ed25519", key_id, sig: 86 chars}`.
- gRPC `CkksEncryptedQueryVector` (`lib/api/src/grpc/proto/points.proto:137-154`) field numbers:
  - version=1, scheme=2, security_profile=3, context_digest=4, slots=5, ciphertext=6, ciphertext_sha256=7
  - collection_id=8, vector_name=9, key_id=10, rk_id=11, rk_epoch=12
  - signature_alg=13, signature_key_id=14, signature_b64=15, query_nonce=16
- Where it is embedded in gRPC: `VectorInput.ckks_encrypted_query = 8`, `SearchPoints.ckks_encrypted_query = 16`, `SearchPointGroups.ckks_encrypted_query = 17`.
- Validation messages are at `query.rs:2486-2549`; constants at `query.rs:373-382`.
- Nonce replay (`query.rs:223-233`):
  - Key: `"{collection_id}\x1f{vector_name}\x1f{key_id}\x1f{rk_id}\x1f{rk_epoch}\x1f{query_nonce}"`. The signer key id is NOT part of it.
  - The cache is process-local, with a TTL of 300 s and at most 100000 entries.
  - Replay is bad_input: "encrypted query nonce was already used recently; regenerate..." (`query.rs:350`).
  - A full cache gives `rate_limit_exceeded`, HTTP 429 (`query.rs:353`).
  - Too many envelopes is bad_input (`query.rs:334`).

### b.10 RBAC additions (`lib/storage/src/rbac/mod.rs:44-75, 205-380`)

- New collection access flags `payload_decrypt` and `snapshot_export`, with `AccessRequirements::payload_decrypt()` and `.snapshot_export()`.
- Global read gets 403 with specific messages.
- Required access by operation:
  - Private ORAM mutations: collection write.
  - Manifest reads: collection read.
  - External recovery: global manage.
  - `GET crypto/manifest`: manage.
  - resource-keys: global manage.
  - `POST /audit/logs`: global manage (`src/actix/api/audit_api.rs:47`).
- JWT parser test `test_jwt_parser_preserves_snapshot_export_collection_access` is in `src/common/auth/jwt_parser.rs`.

---

## (c) Error codes and message scheme

Legacy has NO stable machine-readable error codes. Errors are `StorageError` variants with fixed human strings. The v2 spec introduces UNSUPPORTED_CAPABILITY, POLICY_MISMATCH, CONTEXT_MISMATCH, STALE_REVISION, LEASE_FENCED, REPLAY_CONFLICT, BUDGET_EXCEEDED and OUTCOME_PENDING. Mapping legacy messages to these codes is a v2 design task.

### c.1 HTTP mapping (`src/actix/helpers.rs:260-273`)

| StorageError | HTTP |
|---|---|
| BadInput, BadRequest | 400 |
| NotFound | 404 |
| ServiceError | 500 |
| Locked | 403 |
| Forbidden | 403 |
| PreconditionFailed | **500** (surprising; v2 should use 409/412) |
| RateLimitExceeded | 429 |
| AlreadyExists | 409 |
| Timeout | 408 |

### c.2 Message scheme and redaction

- Messages are fixed and non-reflecting. Untrusted input is never echoed, or only bounded through `bounded_untrusted_text` (32 chars plus `escape_debug` plus `...`, `aead.rs:516`).
- Debug impls of config, material and errors print `[redacted]`. Tests in `src/settings.rs` and crypto.rs check this; several are not in CI, see (f).
- Message sources:
  - `CryptoSetupError` variants: `crypto.rs:59-142`.
  - `PayloadWriteSetupError` messages: `crypto.rs:612-760`.
  - `sanitize_collection_crypto_validation_error`: `crypto.rs:2884-2921`. It collapses collection config validation errors into fixed strings.
- Private HNSW `private_hnsw_error` (`src/common/private_hnsw.rs:3577-3587`) maps internal errors to exactly three strings: "private HNSW ORAM request validation failed", the signature-algorithm message, and the key_id-mismatch message.
- Distributed without consensus: "...require consensus-backed epoch/root CAS..." (`private_hnsw.rs:3593-3599`, `private_result_oram.rs:3024`). Its wording still says "single-node mode", although distributed ORAM exists via consensus.
- Normal-API guards: `lib/collection/src/config.rs:3321` (hnsw) and `:3328` (result ORAM). Texts are in a.1/a.2.
- Capability parity: `crypto.rs:3601-3615`.
- Strict: `crypto.rs:5395-5462`.
- CKKS query: `query.rs:2486-2549`, `query.rs:334/350/353`.

### c.3 Audit (`lib/storage/src/audit.rs:97-125`)

- `AuditEvent{timestamp, method, auth_type, subject, remote, collection, tracing_id, result: ok|denied, error, metadata: BTreeMap}`. `metadata` is the sec addition.
- An event is emitted for every access check. `method` is the operation name, for example `private_hnsw_session_open`, `private_oram_mutation_append_validate_v2`, `get_collection_crypto_manifest`, `private_oram_external_recovery`.
- Explicit metadata:
  - `generate_runtime_resource_key`, `rewrap_runtime_resource_keys`, `retire_runtime_resource_keys` (`src/actix/api/service_api.rs:508-1125`). Keys: operation, material, wrapped_by, rk_epoch, scope, dry_run, material_count, settings_mutated.
  - `apply_crypto_migration` (`lib/storage/src/rbac/auditable_operation.rs:71-121`). Keys: collection_name, from_state, to_state, target_epoch, dry_run, checkpoint_count, total_points, processed_points, rewritten_points, active_rk_id, retired_rk_id.
- Error redaction: `redact_audit_error` (`lib/storage/src/rbac/auth.rs:145+`) strips the markers and compact sensitive keys.
- Cluster aggregation: `src/common/audit.rs` fetches peer logs via internal gRPC `GetAuditLog` with a k-way merge.

---

## (d) Sec-specific REST routes and gRPC methods

### d.1 REST

Private HNSW (`src/actix/api/private_hnsw_api.rs`; the tests use a 1 MiB JSON limit), all under `/collections/{c}/private-hnsw/{v}`:

| Method | Path | Line |
|---|---|---|
| POST | `/manifest` | 238 |
| GET | `/manifest` | 327 |
| POST | `/buckets` | 275 |
| POST | `/session` | 347 |
| POST | `/oram/read_paths` | 388 |
| POST | `/oram/commit` | 437 |
| POST | `/session/{session_id}/close` | 484 |

Private result ORAM (`src/actix/api/private_result_oram_api.rs`), under `/collections/{c}/private-result-oram`:

| Method | Path | Line |
|---|---|---|
| POST | `/manifest` | 196 |
| GET | `/manifest` | 231 |
| POST | `/buckets` | 250 |
| POST | `/session` | 301 |
| POST | `/oram/read_buckets` | 338 |
| POST | `/oram/commit` | 379 |
| POST | `/session/{id}/close` | 424 |

Mutation v2 (`src/actix/api/private_oram_mutation_api.rs`):
- Scope `/collections/{c}/private-oram/v2/mutation`.
- Registered only under `#[cfg(target_os = "linux")]` (`src/actix/mod.rs:330`).
- JSON limit 4 MiB (`private_oram_mutation_api.rs:35`).
- u64 values are serialized as decimal strings (`:505-521`).
- POST routes: `/enrollment-template`, `/enroll`, `/owner-enroll`, `/open`, `/read`, `/append`, `/status`, `/close`.
- GET route: `/enrollment-context/{vector_name}`.

External recovery (`src/actix/api/private_oram_recovery_api.rs:118-267`), under `/collections/{c}/private-oram/recovery/`:
- POST `begin`, `export-context`, `upload`, `verify`, `abort`, `commit`.
- GET `status`.
- Requires global manage.

Cluster (`src/actix/api/cluster_api.rs`):
- GET `/cluster/private-oram/mutation-v2/status` (158)
- POST `/cluster/private-oram/mutation-v2/activate` (185)

Collections (`src/actix/api/collections_api.rs`):
- GET `/collections/{c}/crypto/manifest` (100)
- POST `/collections/{c}/crypto/migration/plan` (249)
- POST `/collections/{c}/crypto/migration/run-payloads` (1070)

Service (`src/actix/api/service_api.rs`):
- POST `/crypto/resource-keys/generate` (642)
- POST `/crypto/resource-keys/rewrap` (825)
- POST `/crypto/resource-keys/retire` (1158)

Other:
- POST `/collections/{c}/points/export` (`src/actix/api/retrieve_api.rs:324`).
- POST `/audit/logs` (`src/actix/api/audit_api.rs:47`).
- Existing read/query bodies gain the `encrypted_payload` selector `raw|redacted|decrypted` and the `$qdrant_sec_ckks_query` vector marker.

### d.2 Public gRPC

`service PrivateHnswOram` (`lib/api/src/grpc/proto/private_hnsw_oram_service.proto`, 206 lines, package `qdrant`):
- Methods: GetPrivateHnswManifest, UploadPrivateHnswManifest, UploadPrivateHnswBuckets, OpenPrivateHnswSession, ReadPrivateHnswPaths, CommitPrivateHnswPaths, ClosePrivateHnswSession.
- `PrivateHnswManifest` field numbers 1-21: version, provider, binding, collection_id, vector_name, key_id, rk_id, rk_epoch, dim, distance, hnsw, oram, fixed_budget, index_epoch, root_hash, bucket_count, logical_node_count, dummy_node_count, result_privacy, owner_signing_key_id, created_at_unix.
- `PrivateHnswBucket{version, bucket_id, index_epoch, ciphertext, ciphertext_sha256, bucket_commitment}`.
- Signature is `{alg, key_id, sig}`.
- Enums:
  - Distance: UNSPECIFIED=0, COSINE=1, DOT=2, EUCLID=3, MANHATTAN=4.
  - ResultPrivacy: IDS_VISIBLE=1, PRIVATE_PAYLOAD_ORAM_REQUIRED=2.
  - OramKind: PATH_ORAM=1.
- `OramReadPathsRequest{..., paths (repeated string), padding{requested_paths, dummy_paths_included}, client_signature}`.
- `OramCommitRequest{old_epoch, new_epoch, old_root_hash, new_root_hash, updated_buckets, commit_signature}`.

`service PrivateResultOram` (`lib/api/src/grpc/proto/private_result_oram_service.proto`, 145 lines):
- Methods: GetPrivateResultOramManifest, UploadPrivateResultOramManifest, UploadPrivateResultOramBuckets, OpenPrivateResultOramSession, ReadPrivateResultOramBuckets (`bucket_ids` uint64, `read_signature`), CommitPrivateResultOram..., ClosePrivateResultOramSession.
- Manifest field numbers 1-15: version, provider, binding, collection_id, key_id, rk_id, rk_epoch, oram, index_epoch, root_hash, bucket_count, logical_result_count, dummy_result_count, owner_signing_key_id, created_at_unix.

Additions to existing protos:
- `points.proto:137-154`: CkksEncryptedQueryVector. Embedded as VectorInput=8, SearchPoints=16, SearchPointGroups=17.
- `points.proto:385-402`: `PayloadEncryptedSelector{EncryptedPayloadReadMode RAW=0, REDACTED=1, DECRYPTED=2}`, selector field `encrypted = 4`.
- `collections.proto:492`: `encryption_json = 19`.

There is NO public gRPC for mutation v2, external recovery, resource keys, crypto manifest, migration or audit logs.

### d.3 Internal gRPC

`QdrantInternal` additions (`lib/api/src/grpc/proto/qdrant_internal_service.proto:23-97`):
- GetAuditLog
- AcknowledgePrivateOramMutationActivation
- PreparePrivateOramWriteback, FinalizePrivateOramWriteback, AbortPrivateOramWriteback
- RecoverPrivateOramMutationOwner
- InstallPrivateOramOwnerRecoveryCapsuleV2 (client stream)
- PrestagePrivateOramMutationOwnerV2 (stream)
- AdoptPrivateOramMutationOwnerV2
- PreparePrivateOramMutationOwnerReservationV3, ResolvePrivateOramMutationOwnerReservationV3
- DescribePrivateOramMutationOwnerStoreV2
- SignPrivateOramMutationOwnerEnrollmentV2
- InstallPrivateOramIndex and InstallPrivateOramIndexChunks (stream)
- InstallPrivateOramLiveReplica and InstallPrivateOramLiveReplicaChunks (stream)
- RequestPrivateOramShardRecovery
- RequestPrivateOramReshardingResume

Other internal additions:
- `collections_internal_service.proto:40`: `bool private_oram_preinstalled = 3`.
- `telemetry_internal.proto:46`: `crypto_runtime_capability_fingerprint = 4`.
- Chunking helpers: `lib/api/src/grpc/private_oram_chunking` (3 tests).

---

## (e) Inventory of security-relevant tests, grouped by invariant

Counts come from grepping `#[test]`, `#[tokio::test]`, `#[actix_web::test]`, `#[actix_rt::test]` and the `proptest!` items in each file. "(N sec)" means N of the file's tests are sec-specific; the rest are upstream. Some files belong to several groups; each file's count is listed once, under its main group.

### e.1 Byte-compat KAT fixtures (must survive into v2 unchanged)

- `docs/ckks-client-query-signature-test-vector.json` (used at `crypto.rs:13366`)
- `docs/qdrant-sec-client-blind-index-test-vector.json`
- `docs/qdrant-sec-client-ckks-vector-signature-test-vector.json`
- `docs/qdrant-sec-client-payload-signature-test-vector.json`
- `docs/qdrant-sec-private-hnsw-oram-signature-test-vector.json`
- `docs/qdrant-sec-private-oram-append-checkpoint-test-vector.json`
- `docs/qdrant-sec-private-oram-mutation-signature-test-vector.json` (36 KB)
- `docs/qdrant-sec-private-result-oram-signature-test-vector.json`
- `docs/qdrant-sec-resource-key-rotation-test-vector.json`
- `lib/crypto/testdata/private_oram_activation_authority_v1.json`

### e.2 Groups

| # | Invariant | Files (count) |
|---|---|---|
| 1 | AEAD and envelope integrity: AAD binding, nonce budget, keyring, rotation | `lib/crypto/src/aead.rs` (18), `aead_concurrency.rs` (3), `control_plane.rs` (7), `json_mutation.rs` (1), `lib.rs` (1), `lib/crypto/tests/aead_security.rs` (26) |
| 2 | Client payload signature, blind index, replay | `lib/crypto/src/payload.rs` (9), `lib/crypto/tests/payload_security.rs` (38); crypto.rs tests for client-aead and blind-index (part of 212) |
| 3 | CKKS vector envelope, context digest, client query signature, nonce replay | `lib/crypto/src/vector.rs` (3), `lib/crypto/tests/vector_security.rs` (72), `lib/crypto/examples/ckks_context_digest.rs` (1), `lib/api/src/.../ckks_query.rs` (2), `lib/api` grpc conversions (7 sec) and validate (5 sec); query.rs tests (100, from L9083) |
| 4 | OpenFHE bridge process hardening: sha/signature pin, landlock, netns, timeouts, output caps, pool | `lib/crypto/src/openfhe.rs` (21), `openfhe_concurrency.rs` (4); crypto.rs backend tests |
| 5 | Runtime config and policy validation: allowlists, strict, materials, KMS sources, Debug redaction | `src/common/crypto.rs` (212; prod about 10.3k lines, tests from L10304, about 16k lines), `src/settings.rs` (10) |
| 6 | Capability parity and fingerprint | crypto.rs parity/fingerprint tests; `src/tonic/api/telemetry_wrapper.rs` (8); distributed telemetry (5); `src/common/metrics.rs` (13) |
| 7 | Operation fail-closed guards: query, update, point_ops, collection | query.rs (100), `src/common/update.rs` (44), `lib/collection/src/collection/point_ops.rs` (29, 23 sec), `lib/collection/tests/integration/collection_test.rs` (67, 54 sec), `lib/collection/src/config.rs` (39), config_diff (3 sec), inference query/batch files (9/9/8/7), `lib/segment/src/types.rs` (3 sec), `lib/segment/.../tests.rs` (1 sec) |
| 8 | Read mode and RBAC: payload_decrypt, snapshot_export, export policy | `lib/storage/src/rbac/auth.rs` (4), `rbac/auditable_operation.rs` (1), `src/common/auth/jwt_parser.rs` (7), `src/common/auth/mod.rs` (3), `src/actix/api/retrieve_api.rs` (5) |
| 9 | Private HNSW client algorithms: Path ORAM codec, fixed budget, Merkle, search, bulk build | `lib/crypto/src/private_hnsw_client.rs` (82), `private_hnsw_client_budget` (2), `private_hnsw_oram.rs` (27), `lib/crypto/tests/private_hnsw_recall.rs` (5, 1 `#[ignore]`) |
| 10 | Result ORAM client | `lib/crypto/src/private_result_oram.rs` (64), result_budget (2) |
| 11 | Signature KATs for hnsw, result, mutation, append checkpoint, activation authority | included in groups 9, 10, 13 and 16, plus crypto.rs; fixtures in e.1 |
| 12 | Server ORAM store durability and permissions: crash windows, symlinks, file modes, fsync | `lib/collection/src/.../private_hnsw_oram_store.rs` (90), `private_result_oram_store.rs` (74) |
| 13 | Session registry, single writer, lease, snapshot/lifecycle windows | `src/common/private_hnsw.rs` (71), `src/common/private_result_oram.rs` (57), `src/actix/api/private_hnsw_api.rs` (16), `private_result_oram_api.rs` (11), `src/tonic/api/private_hnsw_api.rs` (21), `src/tonic/api/private_result_oram_api.rs` (14) |
| 14 | Mutation v2 append protocol and journals | `lib/crypto/tests/private_oram_append_client.rs` (66), `lib/crypto/tests/private_oram_mutation.rs` (21), `lib/storage/src/.../private_oram_mutation_journal.rs` (87), `lib/collection/src/.../private_oram_owner_journal.rs` (39; tests from L12381 of 14379), `private_oram_owner_store_adapter.rs` (24), `private_oram_owner_store_test_fixture.rs` (42), `lib/crypto/src/...point_staging` (13), `lib/storage/src/.../private_oram_point_staging.rs` (21), `src/common/private_oram_mutation_session.rs` (23), mutation_api (3), mutation_supervisor (3), journal writer_v2 (5) |
| 15 | Owner lifecycle, cleanup, reservations | lib/crypto owner_capsule_transport (7), owner_cleanup (8), owner_lifecycle (4), owner_prestage (1), reservation_prepare (2), reservation_resolution (5); `lib/storage/.../private_oram_mutation_cleanup/{authority (13), floor_store (14), format (8), owner_checkpoint (5), append_reservation_v3 (1)}` |
| 16 | Activation and peer identity | lib/crypto activation_authority (18), mixed_version_activation (2), peer_activation (11), peer_recovery (12), recovery (11); `lib/storage/.../consensus/private_oram_activation_authority` (7), activation_barrier (6); `src/common/private_oram_peer_identity.rs` (18) |
| 17 | Consensus and distributed: persistent state, manager, guards, internal API, resharding, transfer | `lib/storage/src/content_manager/consensus/persistent.rs` (71, 60 sec), `consensus_manager.rs` (34, 18 sec), `content_manager/mod.rs` (28, 19 sec), dispatcher (10), toc/collection_container (16), toc/collection_meta_ops (14), collection_meta_ops (13), `src/tonic/api/qdrant_internal_api.rs` (22), `src/consensus.rs` (5), `src/common/collections.rs` (25), `src/tonic/api/collections_api.rs` (4), `lib/collection/.../state_management` (6), `lib/collection/src/collection/mod.rs` (21) |
| 18 | External recovery and snapshot preflight | `lib/storage/src/content_manager/snapshots/private_oram_external_recovery.rs` (50), snapshots/recover (13), `src/common/private_oram_recovery.rs` (10), `src/actix/api/private_oram_recovery_api.rs` (5), `src/snapshots.rs` (32; CLI), `src/common/snapshots.rs` (17), `src/actix/api/snapshot_api.rs` (14), `src/tonic/api/snapshots_api.rs` (4), `lib/collection/src/collection/snapshots.rs` (119), `lib/collection/src/tests/snapshot_test.rs` (7, 5 sec) |
| 19 | Redaction and no-leak: Debug impls, loggable, error reporting, logging, inspectors | `lib/collection/src/operations/loggable.rs` (16), `src/common/error_reporting.rs` (9), logging (3), health (3), `src/wal_inspector.rs` (3), `src/segment_inspector.rs` (1), app_telemetry (2), conversions (2), debug_api (2), `src/actix/mod.rs` (8) |
| 20 | Crypto migration state machine and resource keys | `src/actix/api/collections_api.rs` (23), `src/actix/api/service_api.rs` (16), collection `crypto_migration` lib and integration tests, crypto.rs resource-key tests |
| 21 | CKKS sidecar HNSW graph | `lib/segment/src/index/hnsw_index/ckks_ciphertext_graph.rs` (44), indexing_optimizer (3 sec), query.rs sidecar cache tests |
| 22 | Fuzz and stress | `lib/crypto/tests/fuzz_security.rs` (41 proptest), `lib/crypto/tests/stress_oram.rs` (2) |
| 23 | Multi-process e2e (Python, `tests/consensus_tests/`) | `test_private_oram_sessions.py` (56), `test_private_oram_v2_append.py` (7), `test_private_oram_durability.py` (3), `test_private_oram_crash_matrix.py` (2), `test_private_oram_leak_scan.py` (2), `test_private_oram_upgrade_compatibility.py` (2, marker `private_oram_upgrade`), `test_private_oram_v2_enrollment.py` (2), `test_private_oram_s3_snapshot.py` (1, MinIO env gate), `test_private_oram_v2_activation.py` (1) |

### e.3 Totals and notes

- lib/crypto/src: about 335 unit tests. lib/crypto/tests: 271. Examples: 1.
- qdrant crate (`src/`): 941 tests in total, most sec-related.
- Python: 76 sec e2e tests. There are no CKKS Python e2e tests, and `tests/e2e_tests` has nothing sec-specific.
- The `#[ignore]` recall test is `seeded_private_hnsw_oram_recall_meets_large_quality_floor` (`lib/crypto/tests/private_hnsw_recall.rs:212`).

---

## (f) What CI runs

The workflow is `.github/workflows/qdrant-sec-ci.yml` (377 lines).

Triggers:
- push to `sec`
- pull_request to `sec`, `feat/oram-*`, `fix/oram-*`
- workflow_dispatch

### Job 1 `qdrant-sec-tests` (timeout 60 min)

| Lines | Step |
|---|---|
| L42 | `cargo test -p qdrant-sec` |
| L45 | `--benches` smoke |
| L47-52 | collection `ckks` plus 3 named config tests |
| L54-60 | `crypto_migration`, lib and integration |
| L63 | `-p qdrant ckks` |
| L65-70 | runtime validation filters |
| L72-77 | segment `ckks_ciphertext` plus 3 optimizer tests |
| L80 | `ckks_sidecar_hnsw_` |
| L82-86 | vector boundary |
| L88-107 | payload read and migration |
| L109-115 | material hardening |
| L117-124 | strict release gate (6 named tests) |
| L126-129 | parity |
| L131-134 | cluster parity |
| L136-145 | telemetry redaction |
| L147-150 | inspector bins with `--features service_debug` |
| L152-156 | storage `encrypted_`, `payload_decrypt`, `audit_error_redaction` |
| L158-166 | leakage integration |
| L168-171 | shard recovery |
| L173-194 | private ORAM block (below) |
| L197 | CLI snapshot `snapshots::tests::cli_` |
| L200 | storage `alias` |
| L203 | `settings::tests::test_default_config` |

Private ORAM block (L173-194):
- collection `--lib`: `private_hnsw_oram_store`, `private_result_oram_store`, `private_oram_owner_store_adapter`, `private_oram_owner_journal`.
- storage `--lib`: `private_oram`, `consensus_manager`, `consensus::persistent`, `dispatcher`.
- qdrant `--bin`: `private_hnsw`, `private_result_oram`, `private_oram`, `qdrant_internal_api`.

### Job 2 `qdrant-sec-cluster-e2e` (150 min)

- Builds with `--features staging,private-oram-crash-points` and builds `-p qdrant-sec --examples`.
- Runs `pytest tests/consensus_tests/test_private_oram_*.py -m "not private_oram_upgrade" --timeout 900` with `QDRANT_PRIVATE_ORAM_CRASH_TESTS=1` (L244-256).
- Uploads logs.

### Job 3 `private-oram-upgrade-compatibility` (120 min)

- Reads `PINNED_PREVIOUS_REVISION` from `test_private_oram_upgrade_compatibility.py`.
- Builds that previous binary, then runs `-m private_oram_upgrade`.

### Not run by CI

- The `#[ignore]` recall test. There is no `--ignored` anywhere.
- The MinIO S3 snapshot gate, which needs an env var.
- The dm-flakey ext4 crash matrix, which needs a dm-flakey host.
- Upstream `rust.yml` and `integration-tests.yml` trigger on push to master/dev and PRs to any branch, not on push to `sec`. So a direct push to `sec` runs only the sec workflow, not the full upstream suite.
- qdrant-crate tests matching no CI filter: 184 of 941. This is an approximation, substring-matching filters against module paths with an out-of-tree helper script (`ci_cover.py`, not kept in this repository). The sec-relevant ones:
  - About 21 in crypto.rs: error Debug/Display redaction, zeroizing of the external key provider, `validate_runtime_config_accepts_metadata_blind_index_provider`, and others.
  - 10 in update.rs: inference rejection for encrypted vectors, mixed-mutation guard, `encrypts_points_list_payloads_before_upsert`, and others.
  - 6 crypto-migration run-record tests in collections_api.
  - 4 inference batch encrypted-vector rejection tests.
  - 6 in common/snapshots.rs: namespace and URL credential redaction.
  - 5 settings Debug-redaction tests.
  - Logging, health, startup, telemetry_wrapper.
  - wal_inspector `consensus_entry_display_redacts_unparsed_data_by_default`. The other 2 wal_inspector tests are covered by the `collection_wal_display_redacts` filter.
  - retrieve_api decrypted mode.
  - Local telemetry fingerprint filtering.
  - `test_jwt_parser_preserves_snapshot_export_collection_access`.
  - `partial_snapshot_recover_from_debug_redacts_remote_credentials`.
  - `debug_wal_entries_redact_encrypted_payload_material`.
- v2 CI should run the full sec test set rather than a filter list.

---

## Surprises / discrepancies worth carrying into v2

1. v2 provider ids are manifest-only and are not accepted as runtime instances (`private_oram_mutation.rs:16-19` vs `crypto.rs:3700-3710`).
2. The client CKKS query nonce-replay key omits the signer key id, and the cache is process-local. That is why signed queries are disabled in cluster mode.
3. `PreconditionFailed` maps to HTTP 500.
4. Mutation v2 REST is compiled only on Linux and has no gRPC equivalent.
5. The strict-mode provider match falls through (`_ => {}`) and relies on a later allowlist.
6. The client-aead allowlist contains `key_id_required`, which `docs/ckks.md` does not document.
7. The private HNSW error text says "single-node mode" although a consensus-backed distributed path exists.
8. `CryptoRegistry`, `CryptoSuite`, `CompiledCollectionCryptoPlan` and `CiphertextEnvelope` are not used in production.
9. `docs/ckks.md` L6419-6439 says the "V2 enrollment path is missing". That is stale: `/enroll`, `/owner-enroll`, `/enrollment-context` and `test_private_oram_v2_enrollment.py` exist.
10. The spec claims about 12k lines of tests in `private_oram_owner_journal.rs`. Actually the tests start at L12381 of 14379 (about 2k lines), and about 12.4k lines are production code.
11. There are no stable error codes at all. All v2 codes need a new mapping layer.
12. About 20% of qdrant-crate tests, including several redaction tests, are not selected by any CI filter.
