# 01 — Legacy canonical encodings, signatures, AEAD, KDF, test vectors

Source: legacy fork `/home/user/qdrant-sec` at commit `2ddd2ff` (Qdrant v1.17.1 + qdrant-sec). The repo was not modified.
All paths are relative to the repo root. `lib/crypto` is the crate `qdrant-sec` (`lib/crypto/Cargo.toml`).

Verification status:
* Every byte layout below was re-implemented **independently in Python** (an out-of-tree script, `verify/v.py`, kept outside this repository). It rebuilds every message in every JSON test vector from its inputs and compares the result byte-for-byte, along with SHA-256 digests, Ed25519 signatures (seed-derived keys), HMAC tokens, and AES-GCM wraps. **All checks PASS.** The only "FAIL" lines in that script's output come from a wrong guess I tested and then resolved (peer signer key-id domain, see §10).
* The extra KATs in §13 (HKDF subkeys and server AEAD envelopes, which no repo vector covers) were made in Python. I then cross-checked them **against the legacy Rust crate itself** with an out-of-tree crate (`xcheck/`, kept outside this repository) that path-depends on `lib/crypto` and was built into a scratch target dir. All PASS.
* The annotated offset dumps come from an out-of-tree script (`verify/dump.py`, kept outside this repository).

---

## 0. Global conventions (read first)

| Item | Legacy behaviour | Cite |
|---|---|---|
| Base64 flavour | **base64url, no padding** (`data_encoding::BASE64URL_NOPAD`) for every wire field, digest, nonce, sig, key-id hash, test-vector field. Exceptions: (a) the AWS KMS and Vault Transit HTTP bodies use **standard padded base64** (`BASE64`); (b) the CKKS-query fixture domain string shows `\\0` in JSON. | `lib/crypto/src/aead.rs:6`, `src/common/crypto.rs:16`, `src/common/crypto.rs:9150-9151`, `:9567-9568` |
| Fixed b64 lengths | 8 B→11 chars, 12 B→16, 32 B→43, 64 B→86, 48 B→64 | `aead.rs:24,29`, `payload.rs:25-27`, `private_hnsw_oram.rs:23-25` |
| Strictness | Lengths are checked on the encoded string **before** decode. The activation-authority module also re-encodes and compares (`decode_canonical`), which rejects non-canonical trailing bits. Other modules only check length plus decode, so non-canonical last chars could be accepted there. | `private_oram_activation_authority.rs:1015-1035` |
| Integers in canonical messages | Always **big-endian**. | all `push_u*` helpers |
| Length prefixes | **Not uniform. There are three families:** | |
| (A) "client/server envelope" family | domain and all strings use a **u32 BE** length prefix | `payload.rs:1869-1872`, `vector.rs:1200-1203`, `aead.rs:313-315`, `crypto.rs:8874-8879` |
| (B) "private ORAM" family | **domain uses a u32 BE** prefix and **strings use a u64 BE** prefix; list counts are u32 BE | `private_hnsw_oram.rs:1816-1836`, `private_result_oram.rs:4231-4251`, `private_oram_mutation.rs:2709-2753`, `private_oram_append_client.rs:2074-2088`, `private_oram_activation_authority.rs:1037-1076` |
| (C) CKKS query family | raw domain bytes **terminated by NUL (0x00), with no length prefix**; every field is a **u64 BE**-prefixed string; numbers are rendered as **decimal ASCII strings** | `src/common/crypto.rs:7522-7561` |
| Optional fields | presence byte `0x01` + value, or `0x00` when absent | `payload.rs:1874-1892`, `private_oram_mutation.rs:2732-2744`, `private_oram_activation_authority.rs:1056-1068` |
| bool | 1 byte, 0/1 | `private_hnsw_oram.rs:1838-1840` |
| Hash | SHA-256 everywhere. "digest" fields = b64url(SHA-256(message)) | e.g. `private_oram_mutation.rs:2705-2707` |
| Signatures | Ed25519 (`ring::signature::ED25519`), 32-byte pk, 64-byte sig, signed over the **raw canonical message** (not its hash) | `payload.rs:1825-1827` |
| Signing key ids | strings, charset `[A-Za-z0-9._:/@-]`, 1..=128 bytes (`validate_resource_key_id`) | `aead.rs:1133-1147` |
| AEAD | AES-256-GCM (`ring`), 12-byte random nonce, 16-byte tag appended to the ciphertext | `aead.rs:16-20, 872-923` |

**What a signature covers.** The signed fields are the *string* forms of b64 fields (nonce, ciphertext, digests), not their decoded bytes. The single exception is the CKKS query signature, which appends the **raw ciphertext bytes** (§1).

---

## 1. `docs/ckks-client-query-signature-test-vector.json`

* **Builder:** `ckks_client_query_signature_message()` at `src/common/crypto.rs:7522-7561`.
* **Verifier:** `VectorWritePlan::validate_client_encrypted_query()` at `src/common/crypto.rs:1823-1972`; the signature check is at `:1956-1970`.
* **Asserting tests:** `ckks_client_query_signature_message_matches_sdk_test_vector` at `src/common/crypto.rs:13366-13421`; the structural test is `..._is_canonical_length_prefixed_tuple` at `:13323-13363`.
* **Algorithm:** Ed25519 over the message. `ciphertext_sha256` = b64url(SHA-256(raw ct)).
* **Domain:** the bytes `qdrant-sec/client-ckks-query-signature/v1` followed by `0x00` (42 bytes total, no length prefix). The fixture JSON field `signature_message_domain` holds the literal escaped text `...v1\\0`, which means a NUL byte.

Layout (every field after the domain is `u64be len || bytes`):

```
@0   raw[42] "qdrant-sec/client-ckks-query-signature/v1\0"
@42  u64be len=1   "1"                         (hard-coded version, NOT taken from envelope)
@51  u64be len=12  "openfhe-ckks"              (CKKS_SCHEME const, vector.rs:16)
@71  u64be len=26  "ckks-128-n16384-d4-scale50"(profile const, vector.rs:17)
@105 u64be len=15  collection_id
@128 u64be len=9   vector_name
@145 u64be len=15  key_id
@168 u64be len=18  rk_id
@194 u64be len=1   rk_epoch as decimal string ("3")
@203 u64be len=16  query_nonce (b64url string, must be 16 chars → 12 bytes at verify, crypto.rs:1923-1934)
@227 u64be len=18  context_digest (string)
@253 u64be len=4   slots as decimal string ("1536")
@265 u64be len=43  b64url(SHA-256(raw ciphertext))  — recomputed by server, not envelope field
@316 u64be len=7   signature_alg ("ed25519")
@331 u64be len=25  signature_key_id
@364 u64be len=16  RAW ciphertext bytes (b"ciphertext-bytes")
end 388 == total 388  ✔
```

Confirmed: decoding the fixture with the layout above matches all 388 bytes, and `ciphertext_sha256_b64` equals SHA-256 of the decoded `ciphertext_b64`.

Wire envelope (REST): `{"$qdrant_sec_ckks_query": {version:u8, scheme, security_profile, collection_id, vector_name, key_id, rk_id, rk_epoch:u64, query_nonce, context_digest, slots, ciphertext_sha256, ciphertext, signature:{alg,key_id,sig}}}` with `deny_unknown_fields` (`lib/api/src/rest/schema.rs:565-598`). gRPC: `CkksEncryptedQueryVector` tags 1..16 (`lib/api/src/grpc/qdrant.rs:5042-5075`).

Replay protection: an in-process cache keyed by `"{collection_id}\x1f{vector_name}\x1f{key_id}\x1f{rk_id}\x1f{rk_epoch}\x1f{query_nonce}"` (`src/common/query.rs:223-234`), with TTL 300 s and max 100 000 entries (`src/settings.rs:560-566`). A batch is all-or-nothing and duplicates inside a batch are rejected (`query.rs:404-437`). It fails closed when `cluster.enabled=true` (`require_cluster_wide_ckks_query_nonce_ledger`, `crypto.rs:1840`).

---

## 2. `docs/qdrant-sec-client-blind-index-test-vector.json`

* **Builder:** there is **none in production code**. Qdrant never computes tokens. The only implementation is the test itself.
* **Asserting test:** `client_blind_index_token_matches_sdk_test_vector` at `lib/crypto/tests/payload_security.rs:289-341`.
* **Token:** `HMAC-SHA256(blind_index_key, message)`, output 32 bytes, encoded as b64url (43 chars).
* **Server-side checks:** the token must be b64url-nopad of exactly 32 bytes and appear in the envelope's `blind_indexes` with a unique `field_path` (`payload.rs:1450-1477`). Filters are exact-match only (`docs/ckks.md:2220-2244`).
* **Domain:** `qdrant-sec/client-payload-blind-index/v1`, u32-prefixed like every other field.

Layout (family A, every field is `u32be len || bytes`, numbers as decimal strings):

```
@0   len=40 "qdrant-sec/client-payload-blind-index/v1"
@44  len=1  version decimal "1"
@49  len=8  tenant_id
@61  len=36 collection_id
@101 len=4  field_path
@109 len=16 key_id
@129 len=26 rk_id
@159 len=1  rk_epoch decimal "3"
@164 len=11 normalized plaintext "hello world"
end 179 == token_message_len 179 ✔ ; HMAC(key=b"B"*32) → "-ewLmF0rnBZKVt4daERUSmzt75bdNKqavhHLn0ohOvQ" ✔
```

**Normalization (surprise):** the fixture labels it `unicode-nfc-trim-lowercase-v1`, but the asserting test only does `plaintext.trim().to_lowercase()` (`payload_security.rs:301`). It applies **no NFC step**, and the fixture's ASCII input cannot tell the two apart.
* Rust `trim()` strips Unicode `White_Space`, and `to_lowercase()` is full Unicode lowercase.
* v2 should define this as NFC, then trim (Unicode White_Space), then Unicode lowercase, and should add a non-ASCII KAT.

**Key derivation for `blind_index_key`:** not specified anywhere in code. The docs only say "domain-separated by tenant, collection crypto id, field path, provider id, rk_id, rk_epoch" (`docs/ckks.md:2205-2215`). The fixture key is literally 32 × `'B'`. v2 must define this.

Field naming convention used in docs and tests: `<field>__blind_eq` (e.g. `body__blind_eq`, `docs/ckks.md:2196`). The server provider is `metadata/blind-index-hmac@v1` with binding `metadata-exact-match-token/v1`. It must have no server materials and must pin `expected_rk_id`, `min_rk_epoch`, and `max_rk_epoch` (all equal) (`src/common/crypto.rs:7630-7730`).

---

## 3. `docs/qdrant-sec-client-ckks-vector-signature-test-vector.json`

* **Builder:** `client_ckks_vector_signature_message_for_envelope()` at `lib/crypto/src/vector.rs:1195-1225`. The public wrapper is `client_ckks_vector_signature_message()` at `vector.rs:950-953`.
* **Verifier:** `validate_client_ckks_vector_payload_value_for_runtime()` at `vector.rs:991-1065`. Common checks are at `vector.rs:1094-1167`.
* **Asserting test:** `client_ckks_vector_signature_message_matches_sdk_test_vector` at `lib/crypto/tests/vector_security.rs:392-437`.
* **Algorithm:** Ed25519. The domain `qdrant-sec/client-ckks-vector-signature/v1` is u32-prefixed (`vector.rs:30`).

Layout (family A):

```
@0   u32 len=42 domain
@46  u8         version (=1)                 ← single byte, not u16
@47  u32 len    scheme "openfhe-ckks"
@63  u32 len    security_profile
@93  u32 len    collection_id
@133 u32 len    point_id
@144 u32 len    vector_name
@157 u32 len    key_id
@176 u32 len    rk_id
@205 u64be      rk_epoch (binary!)
@213 u32 len    context_digest (43-char b64url string)
@260 u64be      slots (binary, `usize as u64`)
@268 u32 len    ciphertext_sha256 (43-char string)
@315 u32 len    ciphertext (the b64url STRING, 39 chars here)
@358 u32 len    signature.alg   (or u32 0 if signature absent)
@369 u32 len    signature.key_id (or u32 0)
end 399 == signature_message_len ✔
```

The fixture `ciphertext` decodes to `b"client-ckks-stored-ciphertext"`, and `ciphertext_sha256` = b64url(SHA-256(decoded bytes)) ✔. At runtime the server recomputes it and requires equality (`vector.rs:966-972`).

Wire marker: `{"$qdrant_sec_client_ckks_vector": {...}}`. The marker must be the only key (`vector.rs:1067-1086`). The struct has `deny_unknown_fields` and fields in the order listed above (`vector.rs:1237-1254`). `signature` is `Option`, but runtime requires it (`vector.rs:1035-1037`).

Validation rules:
* `context_digest` and `ciphertext_sha256` must be 43 chars that decode to 32 bytes.
* `security_profile` must be the allowlisted profile.
* `collection_id` and `rk_id` must pass `validate_resource_key_id`; `key_id` must pass `validate_key_id`, whose charset has no `/` or `@` (`aead.rs:1104-1117`).
* `slots` must be in `1..=max_slots`.

CKKS `context_digest` (server public material), `CkksPublicMaterial::digest_for()` at `vector.rs:267-280`:

```
b64url(SHA-256( "qdrant-sec-openfhe-context-v1"   (raw, no length prefix)
             || poly_modulus_degree u32be || multiplicative_depth u32be
             || scaling_mod_size u32be || first_mod_size u32be || batch_size u32be
             || u64be len(crypto_context) || crypto_context
             || u64be len(public_key) || public_key ))
```

The profile `ckks-128-n16384-d4-scale50` = {16384, 4, 50, 60, batch 8192} (`vector.rs:150-156`).

---

## 4. `docs/qdrant-sec-client-payload-signature-test-vector.json`

* **Builder:** `client_payload_signature_message_for_envelope()` at `lib/crypto/src/payload.rs:1832-1867`. The public wrapper is `client_payload_signature_message()` at `payload.rs:1564-1578`.
* **Verifier:** `validate_client_payload_signature()` at `payload.rs:1777-1830`.
* **Asserting test:** `client_payload_signature_message_matches_sdk_test_vector` at `lib/crypto/tests/payload_security.rs:224-286`.
* **Algorithm:** Ed25519. The domain `qdrant-sec/client-payload-signature/v1` is u32-prefixed (`payload.rs:23`).

Layout (family A; helpers at `payload.rs:1869-1896`):

```
@0   u32 len=38 domain
@42  u16be      envelope.version (=1)
@44  u32 len    kind ("payload_text")
@60  u32 len    algorithm ("AES-256-GCM")
@75  opt-str    key_id      : 0x01 || u32 len || bytes   | 0x00
@106 opt-str    rk_id
@137 opt-u64    rk_epoch    : 0x01 || u64be             | 0x00
@146 opt-str    kdf_domain
@184 u32 len    aad.collection_id
@203 u32 len    aad.point_id
@214 u32 len    aad.field_path
@231 u16be      aad.schema_version
@233 u32be      blind_indexes count N
     N × (u32 len field_path || u32 len token)  sorted by (field_path, token) bytewise
@237 u32 len    nonce  (b64url STRING, 16 chars)
@257 u32 len    ciphertext (b64url STRING)
@283 u32 len    signature.alg  (u32 0 if no signature)
@294 u32 len    signature.key_id (u32 0 if none)
end 324 == signature_message_len ✔
```

The test builds the envelope with `sig = b64url([0;64])`. The signature value is never part of the message.

### Client payload AEAD envelope (`$qdrant_client_aead`)

* JSON (`payload.rs:1662-1683`, `1716-1765`, `deny_unknown_fields`, `payload.rs:18` marker):
  `{"$qdrant_client_aead": {version:u16, kind, algorithm, key_id?, rk_id?, rk_epoch?:u64, kdf_domain?, aad:{collection_id, point_id, field_path, schema_version:u16 (default 1)}, nonce, ciphertext, blind_indexes?:[{field_path,token}], signature?:{alg,key_id,sig}}}`. Optional fields are skipped when None or empty. The marker must be the only key (`payload.rs:2001-2019`).
* Server validation (`payload.rs:1188-1305`):
  * `version==1`, `kind=="payload_text"`, `algorithm=="AES-256-GCM"`.
  * `rk_id` and `rk_epoch` are required, with the epoch inside `[min,max]`. `kdf_domain` must equal `"qdrant-sec/client-payload-text/v1"`.
  * The AAD collection, point, and field must equal the write context, and `aad.schema_version==1`.
  * Nonce is 16 chars and decodes to 12 bytes. The decoded ciphertext must be ≥16 bytes and ≤1 MiB.
  * Signature: `alg=="ed25519"`, 86-char sig that decodes to 64 bytes, and the key id must match the expected one.
* **The server never decrypts.** The client-side AEAD AAD byte layout and key derivation are **not implemented anywhere in the repo**. The docs only say "derive the payload AEAD key with `qdrant-sec/client-payload-text/v1`" and "canonicalize AAD with collection crypto id, point id, field path, schema version, key_id, rk_id, rk_epoch" (`docs/ckks.md:2123-2133`). v2 must define this (suggest reusing the server AAD scheme in §6).
* Runtime proof/identity key (`ClientPayloadEnvelopeKey`, `payload.rs:1352-1403`): collection_id, point_id, field_path, key_id, rk_id, rk_epoch, nonce (string), b64url(SHA-256(decoded ct)), signature.key_id, b64url(SHA-256(decoded sig)).
* Nonce-replay key: (key_id, rk_id, rk_epoch, nonce) (`payload.rs:1603-1650`).

---

## 5. `docs/qdrant-sec-resource-key-rotation-test-vector.json`

* **AAD builder:** `resource_key_wrap_aad()` at `src/common/crypto.rs:8855-8881`. Test-local copies are at `src/snapshots.rs:2271-2297` and `src/actix/api/service_api.rs:1214-1241`.
* **Wrap:** `LocalMasterKeyProvider::wrap_resource_key()` at `lib/crypto/src/aead.rs:690-719`. **Unwrap:** `aead.rs:721-770`. **Rewrap:** `rewrap_resource_key()` at `aead.rs:649-658`, which does an old-provider unwrap and then a new-provider wrap.
* **Server rotation:** `rewrap_runtime_resource_key_material()` at `src/common/crypto.rs:8528-8655`. Bulk paths are `plan_/rewrap_runtime_resource_key_materials_by_master_key` (`:8746-8836`, max 128 materials, `crypto.rs:299`) and `rewrap_crypto_settings_resource_keys_by_master_key` (`:8838-8853`). Generation is `generate_wrapped_runtime_resource_key_material()` (`:8657-8726`), which requires a non-zero epoch and a non-empty scope.
* **Asserting test:** `resource_key_rotation_matches_sdk_test_vector` at `lib/crypto/tests/aead_security.rs:288-392`.

AAD layout (family A, every value is a u32-len string, numbers as decimal):

```
"qdrant-sec" | "v1" | "resource-key-wrap" | material_name | rk_epoch decimal ("" if None)
| scope ("" if None) | wrapped_by (= MK material NAME, e.g. "tenant-a/mk@v1") | wrap_algorithm
```

Decoded fixture: offsets 0,14,20,41,67,72,104,122; total 137 ✔. Old and new AADs differ only in `wrapped_by`, and in `wrap_algorithm` when the provider kind changes. On rewrap, the **new** AAD uses the new provider's algorithm (`crypto.rs:8630-8641`).

Wrap = AES-256-GCM(key=MK, nonce=random 12 B, aad=AAD, pt=RK 32 B), giving ct‖tag = 48 bytes = 64 b64url chars (`aead.rs:28-29`).
* `WrappedKeyBlob {version:u8=1, algorithm:"AES-256-GCM", mk_id, nonce (b64url 16), wrapped_key (b64url 64)}` (`aead.rs:611-619`).
* Confirmed in Python: AESGCM(`"7"*32`, nonce `0x01*12`, old AAD, RK `"M"*32`) = `old_wrapped_key_b64` ✔, and the same with `"8"*32` / `0x02*12` / new AAD ✔.
* Each MK has a nonce budget shared per key (§6.4); `wrap_resource_key` reserves it (`aead.rs:695`).

Stored material (YAML/JSON settings): `kind: wrapped_symmetric_key_32`, `wrapped_by`, `wrap_algorithm`, `nonce`, `wrapped_key_b64`, `rk_id`, `rk_epoch`, `state ∈ {active, retired, disabled, destroyed}`, `scope` (`docs/ckks.md:2268-2280`, `crypto.rs:276-298`). MK material kind is `wrapping_key_32`.

Remote wrap variants (same AAD):
* **`aws-kms`:**
  * Request: KMS `Encrypt` with `Plaintext = BASE64(RK)` and `EncryptionContext = {"qdrant_sec_aad": BASE64(aad)}` (standard base64).
  * Stored blob: `wrapped_key = b64url(CiphertextBlob bytes)` and `nonce = "YXdzLWttcw"` (sentinel = b64url("aws-kms")), `version 1` (`crypto.rs:9095-9171`, `:281-282`).
* **`vault-transit` / `vault-transit-bound`:**
  * The plaintext sent to Transit is `0x02 || SHA-256(aad) || RK` (`vault_transit_bound_plaintext`, `crypto.rs:9521-9547`). It is sent as `BASE64`, with `context = BASE64(aad)`.
  * Stored blob: `wrapped_key = b64url(UTF-8 of "vault:v…" ciphertext string)`, `nonce = "dmF1bHQtdHJhbnNpdA"` (sentinel = b64url("vault-transit")), blob version 2 (`crypto.rs:9555-9590`, `:285-294`).
  * Stored materials keep only the algorithm, so `vault-transit-bound` implies version 2 (`crypto.rs:8904-8910`).

---

## 6. Server-managed AEAD envelope (`$qdrant_sec`) — `lib/crypto/src/aead.rs` + `payload.rs`

### 6.1 KDF (HKDF-SHA256, ring)
* `SecretKey::derive_subkey(domain)` (`aead.rs:153-166`): HKDF-Extract with **salt = `b"qdrant-sec-aead-master-key-v1"`** (`aead.rs:22`) over IKM = 32-byte RK, then Expand with **info = the raw domain bytes** (no length prefix), L=32.
* `derive_subkey_with_context(domain, context_domain, fields)` (`aead.rs:168-193`): same salt. info = concatenation of `u64be len || bytes` for [`b"qdrant-sec/hkdf-context-info/v1"` (`aead.rs:23`), domain, context_domain, field₁, …] (`aead.rs:200-203`).
* Domains (`aead.rs:31-33`): payload text `qdrant-sec/payload-text/v1`, metadata value `qdrant-sec/metadata-value/v1`, CKKS vector metadata `qdrant-sec/vector-envelope/v1`.
* The data key is always `derive_subkey(RK, domain)`. The RK itself is never used as an AEAD key (`payload.rs:564-621`, `vector.rs:1345-1391`).
* Context-bound uses:
  * Private result ORAM: `derive_subkey_with_context(domain, "qdrant-sec/private-result-oram-client-kdf-context/v1", [collection_id, rk_id, rk_epoch u64be(8 bytes)])` (`private_result_oram.rs:735-746`, domains at `:25-30`).
  * Private HNSW: `"qdrant-sec/private-hnsw-client-kdf-context/v1"` with [collection_id, vector_name, rk_id, rk_epoch be] (`private_hnsw_client.rs:360-378`).
  * Append checkpoint key: `derive_subkey_with_context("qdrant-sec/private-oram-append-client-checkpoint-aead/v2", "...-checkpoint-kdf-context/v2", [collection_id, manifest_digest])` (`private_oram_append_client.rs:1851-1863`).
  * The legacy domain-only derivations remain for the deprecated APIs (`private_result_oram.rs:657-667`, `private_hnsw_client.rs:247-251`).

### 6.2 Envelope JSON
`EncryptedEnvelope` (`aead.rs:345-359`, `deny_unknown_fields`), serialized in this exact order:
`{version:u8=1, algorithm:"AES-256-GCM", key_id, material_fingerprint (omitted if ""), rk_id (omitted if ""), rk_epoch (omitted if None), nonce:b64url16, ciphertext:b64url(ct||tag)}`.

Payload wrapper (`StoredPayloadEnvelope`, `payload.rs:1651-1660`; `stored_envelope_value`, `payload.rs:1933-1952`):
`{"$qdrant_sec": {kind:"payload_text"|"metadata_value", schema_version:u16 (default 1), encryption_epoch:u64 (default 0), envelope:{…}}}`. The marker must be the only key (`payload.rs:1975-1999`).

Real serialization captured from the legacy Rust (xcheck run):
`{"$qdrant_sec":{"kind":"payload_text","schema_version":1,"encryption_epoch":5,"envelope":{"version":1,"algorithm":"AES-256-GCM","key_id":"tenant-a:docs","material_fingerprint":"tenant-a/payload@v1","rk_id":"tenant-a/payload-rk","rk_epoch":3,"nonce":"…16…","ciphertext":"…"}}}`

CKKS server vector: `EncryptedCkksVector {version:u8=1, scheme:"openfhe-ckks", envelope}` (`vector.rs:594-601`).
* The AEAD plaintext is the JSON of `VerifiedCkksVector {crypto_schema_version:u16, encryption_epoch:u64, key_id, vector_name, slots, context_digest, ciphertext:b64url(raw CKKS ct)}` (`vector.rs:1287-1299`, sealed at `vector.rs:1514-1545`).
* It is stored under the payload sidecar `$qdrant_sec_vectors` / `$qdrant_sec_ckks_vector` (`vector.rs:20-22`).

### 6.3 AAD (`EncryptionContext::aad_bytes_with_suffix`, `aead.rs:286-332`)
```
for v in ["qdrant-sec", aad_version, purpose, collection, point_id|"", field_path|"", vector_name|"",
          algorithm, key_id, material_fingerprint, nonce_b64_string]:  u32be len || v
if aad_version=="v2": u32 len rk_id || u32 len decimal(rk_epoch)
u8 envelope.version
u32be len(suffix) || suffix
```
* `aad_version` is `"v1"` iff `rk_id==""` and `rk_epoch` is None; otherwise `"v2"` (`aead.rs:291-296`).
* `purpose` ∈ `payload_text`, `metadata_value`, `ckks_vector` (`aead.rs:220-228`). CKKS uses vector_name and an empty field_path; payload uses field_path and an empty vector_name (`aead.rs:252-284`).
* `collection` = the collection crypto id (stable UUID), not the user-visible name.
* The AAD includes the **nonce string itself**.
* Suffixes:
  * Payload and metadata: `u32 len kind || kind || u16be schema_version || u64be encryption_epoch` (`payload_metadata_aad`, `payload.rs:1954-1962`).
  * CKKS: `u8 version(1) || u32 len "openfhe-ckks" || "openfhe-ckks"` (`vector_metadata_aad`, `vector.rs:2034-2040`).

Encrypt: `aead.rs:872-923`.
* The plaintext limit is ≤ 16 MiB − 16 (`aead.rs:25, 880`).
* Random nonce from `SystemRandom`.

Decrypt/validate: `aead.rs:376-421, 933-999`.
* `version==1` and `algorithm=="AES-256-GCM"`.
* `rk_id` and `rk_epoch` must both be present or both absent.
* Nonce is exactly 16 chars and decodes to 12 bytes. The ciphertext b64 length is bounded before decode, and decoded it must be ≥16 bytes and ≤16 MiB.

Key-id rules:
* `key_id`: 1..=128 bytes of `[A-Za-z0-9._:-]` (no `/` or `@`) (`aead.rs:1104-1117`).
* `material_fingerprint`: **required non-empty**, `[A-Za-z0-9._:/@-]` (`aead.rs:1119-1131`).
* `rk_id`: the same charset as `material_fingerprint` (`aead.rs:1133-1147`).

Keyring and rotation (`AeadKeyring`, `aead.rs:1002-1102`):
* Encryption always uses the active cipher.
* Decrypt uses the active cipher when the envelope metadata `(key_id, material_fingerprint, rk_id, rk_epoch)` matches. Otherwise it uses an exact-metadata lookup among retired ciphers. Only one cipher is tried, so there is no trial decryption.
* Payload re-encryption on rotation (`ExistingPayloadMode::ReencryptIfStale`, `payload.rs:793-842`) happens when any of the following differs: schema_version, encryption_epoch, key_id, material_fingerprint, rk_id, or rk_epoch.
* Decrypt rejects an envelope whose schema_version or encryption_epoch differs from the encryptor's **before** opening it (`payload.rs:953-964`).

### 6.4 Usage budget (aead.rs ~L423-511)
* The limit is `AES_GCM_RANDOM_NONCE_INVOCATION_LIMIT = 2^32` per key; a warning is logged once at 2^31 (`aead.rs:426-428, 453-467`). When exhausted, encryption returns `KeyUsageExhausted`.
* **Where it lives:**
  * The counter is a **process-wide, in-memory** map `AEAD_INVOCATION_BUDGETS: OnceLock<Mutex<HashMap<[u8;32], Arc<AeadInvocationBudget>>>>` (`aead.rs:495-496`).
  * It is keyed by `SHA-256(b"qdrant-sec/aead-invocation-budget/v1" || key_bytes)` (`aead.rs:497-511`).
  * All `AeadCipher`s (`aead.rs:782`) and `LocalMasterKeyProvider`s (`aead.rs:680`) built from the same key bytes share one counter.
* **The counter is not persisted.** It resets on restart and is not shared across cluster peers, which is a weakness that v2 should fix by persisting the counter in PostgreSQL.
* Private ORAM client keys (`PrivateResultOramClientKeys`, `PrivateHnswClientKeys`) use **per-instance** `AeadInvocationBudget`s, not the shared map (`private_result_oram.rs:643-650, 920-921, 2420-2421`; `private_hnsw_client.rs:4748`).

### 6.5 Private ORAM bucket / state ciphertext framing (for reference)
* Result bucket raw ciphertext = `0x01 || nonce12 || ct || tag16`, stored as b64url. `ciphertext_sha256` = b64url(SHA-256(raw)) (`private_result_oram.rs:2414-2466`).
* Result bucket AAD = `u32 len "qdrant-sec/private-result-oram-bucket-aead-context/v1" || u64-len collection_id || u64-len key_id || u64-len rk_id || u64be rk_epoch || u64be bucket_id || u64be index_epoch` (`private_result_oram.rs:3578-3594`, helpers at `:4179-4203`).
* Client-state snapshot = `u16be version(1) || nonce12 || ct || tag` with AAD `u32 len ctx-domain || u64-len collection_id || key_id || rk_id || u64 rk_epoch || u64 index_epoch || raw32 root_hash` (`private_result_oram.rs:907-951, 3596-3613`).
* HNSW buckets use the same framing (`0x01 || nonce || ct || tag`) with the `qdrant-sec/private-hnsw-oram-bucket-aead/v1` context (`private_hnsw_client.rs:46, 4742-4783`).
* HNSW bucket ciphertext size = `1+12+16 + (4+2+4+4) + bucket_size*(1+block_size_bytes)` (`private_hnsw_oram.rs:31-32, 173-198`).
* Append checkpoint = `0x01 || nonce12 || ct || tag16`. The AAD is `u32 len "qdrant-sec/private-oram-append-client-checkpoint-aad/v2" || u16be version || u64-len collection_id || u64-len manifest_digest || u64be layout_generation || u64be state_sequence` (`private_oram_append_client.rs:1865-1880`).

---

## 7. `docs/qdrant-sec-private-hnsw-oram-signature-test-vector.json` (family B)

* **Builders:** in `lib/crypto/src/private_hnsw_oram.rs`. Manifest at `:1018-1079`, read_paths at `:1081-1132`, commit at `:1160-1214`. Domains are at `:13-20`. Push helpers: domain u32-len at `:1816-1825`, string u64-len at `:1827-1836`.
* **Asserting test:** `signature_messages_match_sdk_test_vector` at `private_hnsw_oram.rs:3003-3088`. The fixture manifest is at `:2153-2194`, the key seed is `[7;32]` (`:2627-2629`), and `assert_signature_fixture` is at `:2963-3001`.
* Signatures are deterministic Ed25519 from the seed in `deterministic_seed_hex`. I verified the signatures in Python ✔.

**Manifest** (`…-manifest-signature/v1`, len 418), in order:
* u32-len domain, then `u16 version(1)`.
* str provider (`vector/private-hnsw-oram@v1`), str binding (`private-hnsw-oram/v1`), str collection_id, str vector_name, str key_id, str rk_id, `u64 rk_epoch`, `u32 dim`.
* str distance (`"cosine"|"dot"|"euclid"|"manhattan"`, `:113-121`).
* `u32 m`, `u32 ef_construction`, `u32 max_layers`, `u32 fixed_neighbor_slots`.
* str oram.kind (`"path_oram"`), `u32 bucket_size`, `u32 block_size_bytes`, `u32 tree_height`, `u32 path_batch_size`.
* `u8 fixed_budget.enabled`, `u32 upper_layer_steps`, `u32 base_layer_steps`, `u32 paths_per_round`, `u32 fixed_result_k`.
* `u64 index_epoch`, str root_hash, `u64 bucket_count`, `u64 logical_node_count`, `u64 dummy_node_count`.
* str result_privacy (`"ids_visible"|"private_payload_oram_required"`).
* **Not signed:** `owner_signing_key_id` and `created_at_unix`. These fields exist in the struct (`:212-234`) but are omitted from the message.

**Commit** (`…-commit-signature/v1`, len 460):
* domain, then str collection_id, vector_name, key_id, rk_id.
* `u64 rk_epoch`, `u64 old_epoch`, `u64 new_epoch` (must be old+1), str old_root_hash, str new_root_hash.
* `u32 N`, then N×(`u64 bucket_id`, str ciphertext_sha256). Bucket ids must be **unique**.
* str signature_alg, str signature_key_id.
* `private_hnsw_oram_writeback_digest` = b64url(SHA-256(commit message)) (`:1216-1221`).

**Read paths** (`…-read-paths-signature/v1`, len 330), with offsets verified (see dump):
* domain, then str collection_id, vector_name, key_id, rk_id.
* `u64 rk_epoch`, `u64 index_epoch`, str root_hash.
* `u32 N`, then N×str path. Each path is 11-char b64url of the 8-byte **u64 BE leaf index**: leaf 0 = `AAAAAAAAAAA`, leaf 1 = `AAAAAAAAAAE`.
* `u32 requested_paths`, `u8 dummy_paths_included`, str alg, str key_id.
* Rules: N must equal requested_paths, paths must be unique, and `dummy_paths_included` **must be true** (`:1134-1158`).

**Bucket commitment** (`private_hnsw_oram.rs:1318-1345`): `b64url(SHA-256( u32-len "qdrant-sec/private-hnsw-oram-bucket-commitment/v1" || u64-len collection_id || u64-len vector_name || u64-len key_id || u64-len rk_id || u64be rk_epoch || u64be bucket_id || u64be index_epoch || raw32 ciphertext_sha256 ))`. The ciphertext_sha256 is decoded to raw bytes here. **Correction to the header:** every string in this message uses `push_bucket_context_str`, which takes a **u32** length prefix (`:1806-1814`), not u64. The client-side twin `private_hnsw_bucket_commitment` (`private_hnsw_client.rs:4840-4862`) is identical: all u32 prefixes. The HNSW bucket AEAD AAD is `u32-len ctx-domain || u32-len collection_id || u32-len vector_name || u32-len key_id || u32-len rk_id || u64 rk_epoch || u64 bucket_id || u64 index_epoch` (`private_hnsw_client.rs:4864-4878`).

**Merkle root over bucket commitments** (`:1399-1408, 1766-1800`):
* Leaves are the raw 32-byte decoded commitments, with no leaf hashing.
* Leaves are zero-padded to the next power of two.
* parent = SHA-256(`0x01` || left || right).
* root = b64url(top).

---

## 8. `docs/qdrant-sec-private-result-oram-signature-test-vector.json` (family B)

* **Builders:** in `lib/crypto/src/private_result_oram.rs`. Manifest at `:3386-3431`, commit at `:3433-3479`, read_buckets at `:3513-3557`. Domains are at `:17-24`, helpers at `:4231-4263`.
* **Asserting test:** `signature_messages_match_sdk_test_vector` at `:8361-8446`. The fixture manifest is at `:4710-4734`, the seed is `[11;32]` (`:4736-4738`).

**Manifest** (len 387): domain, `u16 version`, str provider (`payload/private-result-oram@v1`), str binding (`private-result-oram/v1`), str collection_id, str key_id, str rk_id, `u64 rk_epoch`, str oram.kind, `u32 bucket_size`, `u32 block_size`, `u32 tree_height`, `u32 path_batch_size`, `u64 index_epoch`, str root_hash, `u64 bucket_count`, `u64 logical_result_count`, `u64 dummy_result_count`, **str owner_signing_key_id**.
* **Differs from HNSW:** the result manifest **does sign** owner_signing_key_id; created_at_unix is still unsigned.

**Commit** (len 454): the same as HNSW commit **without vector_name**. `private_result_oram_writeback_digest` = b64url(SHA-256(msg)) (`:3481-3486`).

**Read buckets** (len 339):
* domain, then str collection_id, key_id, rk_id.
* `u64 rk_epoch`, `u64 index_epoch`, str root_hash, `u64 bucket_count`.
* `u32 N`, then N×`u64 bucket_id`. Repeats are allowed; the fixture is `[0,1,3,0,1,4]`, i.e. paths of a height-2 tree.
* str alg, str key_id.

**Result bucket commitment** (`:3559-3576`): the same shape as HNSW but without vector_name. It uses the `u64`-len `push_bucket_context_str` (`:4192-4203`), which is consistent with family B.

---

## 9. `docs/qdrant-sec-private-oram-mutation-signature-test-vector.json` (v2 append contract, family B)

* **Builders:** in `lib/crypto/src/private_oram_mutation.rs`. Domains at `:24-37`. Helpers at `:2709-2773`: domain u32-len, str u64-len, `push_len` u32.
* **Asserting test:** `v2_contract_json_test_vector_matches_known_answers` at `lib/crypto/tests/private_oram_mutation.rs:771-1000+`.
  * It regenerates the entire JSON and requires `assert_eq!(vector, generated)`.
  * Setting the env var `QDRANT_SEC_UPDATE_PRIVATE_ORAM_MUTATION_KAT` rewrites the file (`:772-780`).
* Seed `0x25*32` → public key `vtfSq2aN…` ✔.

| case | builder (file:line) | layout |
|---|---|---|
| immutable_manifest_v2 (618 B, sig) | `try_private_oram_immutable_manifest_v2_signature_message` `:998-1027` | domain; `u16 version(2)`; str collection_id; str manifest_nonce; `u32 n`; n×[`u8 kind tag (hnsw=1,result=2)` `:126-131`; str index_name; params (below); capacity: `u64 bucket_count, u64 logical_capacity, u64 reserved_physical_slots, u32 max_client_stash_blocks, u32 fixed_append_read_path_count, u32 fixed_append_write_bucket_count` `:2537-2544`]; `u8 result_privacy (ids_visible=1, private_payload_oram_required=2)`; str owner_signing_key_id; `u64 created_at_unix` |
| HNSW params `:2459-2507` | | str provider, binding, key_id, rk_id; `u64 rk_epoch`; `u32 dim`; `u8 vector_encoding (f32_le=1,i8_quantized=2,pq_code=3,binary_quantized=4)`; `u8 distance (cosine=1,dot=2,euclid=3,manhattan=4)`; `u32 m, ef_construction, max_layers, fixed_neighbor_slots`; oram; `u8 enabled`; `u32 upper, base, paths_per_round, fixed_result_k`; `u32 max_neighbor_rewrites` |
| Result params `:2508-2521` | | str provider, binding, key_id, rk_id; `u64 rk_epoch`; oram |
| oram `:2529-2535` | | **`u8 1` (path_oram as tag, NOT a string as in the v1 manifests)**; `u32 bucket_size, block_size_bytes, tree_height, path_batch_size` |
| manifest_digest | `:1029-1035` | b64url(SHA-256(manifest msg)) = `eSae60f…` = the `signature_message_sha256_b64`, used as `manifest_digest` everywhere ✔ |
| signed_state_v2 (630 B, sig) | `:1037-1067` | domain `qdrant-sec/private-oram-signed-state/v2`; `u16 version(2)`; str collection_id; str manifest_digest; `u64 layout_generation`; str layout_digest; `u64 state_sequence`; `u32 n`; n×[`u8 kind`; str index_name; `u64 index_epoch`; str root_hash; `u64 logical_count`; `u64 dummy_count`; str last_writeback_digest]; str client_state_digest; opt-str last_mutation_id (0x01+u64-len str / 0x00); str owner_signing_key_id; `u64 signed_at_unix` |
| state digest | `:1069-1075` | b64url(SHA-256(state msg)), used as `old_state_digest` in transcripts ✔ |
| append_mutation_v1 (4122 B, sig) | `:1411-1446` | domain `qdrant-sec/private-oram-mutation/v1`; `u16 version(1)`; str mutation_id; str collection_id; str manifest_digest; `u64 layout_generation`; str writer_lease_digest; `u64 writer_fence`; `u64 issued_at_unix`; `u64 expires_at_unix`; str old_state_digest (computed); str new_state_digest (computed); `u8 point_operation_kind (visible_point_record=1, no_server_point_record=2` `:430-435`); str point_operation_digest; `u32 n`; n×[`u8 kind`; str index_name; `u32 read_path_count`; str read_transcript_digest; bucket_refs]; str owner_signing_key_id. **The embedded old/new state signatures are not in the message; only the state digests are.** |
| bucket_refs `:2546-2557` | | `u32 n`; n×[`u64 bucket_id`; str ciphertext_sha256; str bucket_commitment]. **Ordered occurrences; duplicates allowed** (fixture repeats bucket 0, 1, …; `validate_ordered_bucket_occurrences` `:2430-2449`) |
| append_read_transcript_v1 (digest) | `:1077-1186` | domain; str collection_id; str manifest_digest; str mutation_id; str old_state_digest; str writer_lease_digest; `u64 writer_fence` (≠0); `u32 paths_per_window`; `u32 tree_height` (1..62); `u8 kind`; str index_name; `u32 nwin`; nwin×[`u32 sequence` (must be 0,1,2…); `u32 npaths` (= paths_per_window); npaths×str path (11-char b64url of u64 BE leaf < 2^tree_height, unique within window)] |
| append_writeback_v1 (digest) | `:1226-1303` | domain; str collection_id; str manifest_digest; `u8 kind`; str index_name; `u64 old_epoch`; `u64 new_epoch` (=old+1); str old_root_hash; str new_root_hash; `u32 read_path_count` (≠0); str read_transcript_digest; bucket_refs. The digest equals `new_state.indexes[i].last_writeback_digest` ✔ |
| no_server_point_record_v1 (digest) | `:1366-1403` | domain; str collection_id; str manifest_digest; str mutation_id. The digest equals the mutation's `point_operation_digest` ✔ |
| visible_point_record_v1 (digest) | `:1305-1364` | domain; str collection_id; str manifest_digest; str mutation_id; str point_id; str staged_insert_sha256. The fixture uses a **different manifest_digest** (`yEmO…`) from a separate "visible" fixture. |

Canonical ordering rules:
* Manifest indexes, state indexes, and writebacks must be **strictly ascending by (kind tag, index_name bytes)** (`:2234-2275`).
* At most 1024 indexes, at most 65 536 bucket refs total, and mutation TTL at most 86 400 s (`:38-40`).

---

## 10. `lib/crypto/testdata/private_oram_activation_authority_v1.json` (family B)

* **Builders** (`lib/crypto/src/private_oram_activation_authority.rs`):
  * manifest message: `try_encode_manifest_message_without_shape_validation` at `:945-975`, via `try_private_oram_activation_authority_manifest_signature_message_v1` at `:601-608`.
  * digest: `:610-616`.
  * authority key id: `:420-428`.
  * cluster identity digest: `:478-500`.
  * peer URI digest: `:502-545`.
* **Asserting test:** `authority_manifest_and_successor_are_external_known_answers` at `:1283-1335`. `assert_kat_vector` is at `~:1255-1281`.
* **JSON quirk:** u64 fields are serialized as **decimal strings** (`#[serde(with = "decimal_u64")]`: `key_epoch`, `peer_id`, `registry_generation`, `cluster_first_voter_peer_id`, …) (`:166-222`).

Manifest message (domain `qdrant-sec/private-oram-activation-authority-manifest-signature/v1`):
* u32-len domain, `u16 version(1)`, str cluster_identity_nonce, str cluster_identity_digest, `u64 cluster_first_voter_peer_id`, `u64 registry_generation`, opt-str parent_manifest_digest.
* str required_capability (`"qdrant-sec/private-oram-consensus-wire/v2"`, `private_oram_peer_activation.rs:29-30`), str required_binary_capability_digest, `u64 authority_key_epoch`, str authority_key_id.
* `u32 n`, then n×[`u64 peer_id`; str peer_uri_digest; `u16 signer.version`; str signer.alg; `u64 signer.key_epoch`; str signer.key_id; str signer.public_key (b64url string)].
* manifest_digest = b64url(SHA-256(msg)). Genesis has `registry_generation=1` with parent None. A successor has generation > 1 with parent = the previous digest (`:563-573`).
* Both the genesis and successor canonical messages, digests, and signatures (authority seed `[10;32]`) verified ✔.

Derived ids:
* Authority key id = `b64url(SHA-256(u32-len "qdrant-sec/private-oram-activation-authority-key-id/v1" || pk32))` ✔.
* Peer signer key id uses a **different domain**: `b64url(SHA-256(u32-len "qdrant-sec/private-oram-peer-recovery-key-id/v1" || pk32))` (`private_oram_peer_recovery.rs:14-15, 529-540`) ✔. My first guess (authority domain) failed, and this resolved it. The peer seeds are `[21]`, `[22]`, `[23]`×32.
* Cluster identity digest = `b64url(SHA-256(u32-len domain || u16 1 || str nonce || u64 first_voter_peer_id))` ✔.
* Peer URI digest = `b64url(SHA-256(u32-len "qdrant-sec/private-oram-activation-peer-uri-digest/v1" || u8 scheme (http=1, https=2) || str canonical_host || u16be port))` ✔. The fixture hosts are `10.0.0.{11,13,17}:6335` over http. The host must be lowercase; IPv6 brackets are stripped (`:502-545, 977-1007`).

---

## 11. `docs/qdrant-sec-private-oram-append-checkpoint-test-vector.json` (family B)

* **Builder:** `try_private_oram_append_client_checkpoint_v2_digest_message` at `lib/crypto/src/private_oram_append_client.rs:1389-1405`. The digest is at `:1407-1413`, the domain at `:35-36`, and the helpers at `:2074-2088`.
* **Asserting test:** `checkpoint_digest_known_answer_is_stable` at `lib/crypto/tests/private_oram_append_client.rs:1126-1155`.

Layout (verified offsets):
* `@0 u32-len domain(58)`
* `@62 u16 version(2)`
* `@64 str collection_id`
* `@89 str manifest_digest`
* `@140 u64 layout_generation`
* `@148 u64 state_sequence`
* `@156 str ciphertext_sha256`
* total 207 ✔

**The ciphertext bytes are not included**, only their hash. state_digest is excluded to avoid circularity.

Fixture ciphertext raw = `01 | 000102…0b (nonce) | a0…af (16-byte tag, empty plaintext)`, and its SHA-256 matches ✔.

Binding rule: `bind_private_oram_append_client_checkpoint_v2` requires `digest == state.client_state_digest` along with matching collection, manifest, generation, and sequence (`:1415-1432`).

---

## 12. Signature-scheme / domain inventory (all Ed25519 or SHA-256 unless noted)

| Domain string | Family | Kind | Cite |
|---|---|---|---|
| `qdrant-sec/client-ckks-query-signature/v1\0` | C | sig | crypto.rs:7541 |
| `qdrant-sec/client-ckks-vector-signature/v1` | A (u8 ver) | sig | vector.rs:30 |
| `qdrant-sec/client-payload-signature/v1` | A (u16 ver) | sig | payload.rs:23 |
| `qdrant-sec/client-payload-blind-index/v1` | A | HMAC-SHA256 | test only |
| `qdrant-sec/client-payload-text/v1` | — | KDF label (client) | payload.rs:22 |
| `qdrant-sec/payload-text/v1`, `/metadata-value/v1`, `/vector-envelope/v1` | — | HKDF info | aead.rs:31-33 |
| `qdrant-sec-aead-master-key-v1` | — | HKDF salt | aead.rs:22 |
| `qdrant-sec/hkdf-context-info/v1` | u64-len fields | HKDF info prefix | aead.rs:23 |
| `qdrant-sec/aead-invocation-budget/v1` | raw | budget map key | aead.rs:497 |
| `qdrant-sec`/`v1`/`resource-key-wrap` | A | wrap AAD | crypto.rs:8855 |
| `qdrant-sec-openfhe-context-v1` | raw + u32/u64 | CKKS context digest | vector.rs:269 |
| `qdrant-sec/private-hnsw-oram-{manifest,commit,read-paths}-signature/v1`, `…-bucket-commitment/v1` | B | sig / digest | private_hnsw_oram.rs:13-20 |
| `qdrant-sec/private-result-oram-{manifest,commit,read-buckets}-signature/v1`, `…-bucket-commitment/v1`, `…-bucket-aead(-context)/v1`, `…-client-state-aead(-context)/v1`, `…-client-kdf-context/v1` | B | sig / digest / KDF / AAD | private_result_oram.rs:17-36 |
| `qdrant-sec/private-oram-v2-manifest-signature/v1`, `…-signed-state/v2`, `…-mutation/v1`, `…-append-writeback/v1`, `…-append-read-transcript/v1`, `…-no-server-point-record/v1`, `…-visible-point-record/v1` | B | sig / digest | private_oram_mutation.rs:24-37 |
| `qdrant-sec/private-oram-append-client-checkpoint-{digest/v2, aead/v2, aad/v2, kdf-context/v2, plaintext-digest/v3}` | B | digest / KDF / AAD | private_oram_append_client.rs:33-47 |
| `qdrant-sec/private-oram-activation-{authority-key-id, cluster-identity-digest, peer-uri-digest, authority-manifest-signature}/v1`, `qdrant-sec/private-oram-peer-recovery-key-id/v1` | B | id / digest / sig | private_oram_activation_authority.rs:34-41, private_oram_peer_recovery.rs:14 |

---

## 13. Extra KATs generated for v2 (Python, cross-checked against legacy Rust ✔)

Inputs: RK = `0x4d`×32 (`TU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU0`), nonce = `00 01 … 0b` (`AAECAwQFBgcICQoL`). Files (out-of-tree working copies, not kept in this repository): `verify/kat.json`, `verify/kat.py`, `xcheck/src/main.rs`. The KAT values themselves are reproduced below.

* `derive_subkey(RK, "qdrant-sec/payload-text/v1")` = `QfbtEx9h1Z_AeZRFWbWvAviu6HdFxSfSQjCDQd9LI04`
* `derive_subkey(RK, "qdrant-sec/metadata-value/v1")` = `_EzLV7sNzNIrNBzRmo7inroUsH0CSBO_zVv6SiRP2W8`
* `derive_subkey(RK, "qdrant-sec/vector-envelope/v1")` = `3I9i6k7jrfOmOdqN5RFwe0_TLpBiji1DTSzt2elw7kg`
* `derive_subkey(RK, "qdrant-sec/private-result-oram-bucket-aead/v1")` = `SL4hgm_EQ7-w00GpwvHy2KpxVgU5GWHukbBy5WjOXN4`
* `derive_subkey_with_context(RK, result-bucket-aead, result-client-kdf-context, ["collection-uuid-1","tenant-a/payload-private-rk", u64be 7])` = `zvYk7bGBFP9kV5xMN2XycW4OZ9KeU0KPvNSwyADJIy8`
* Server payload v2 marker. Inputs: collection `docs`, point `point-1`, field `body`, key_id `tenant-a:docs`, fp `tenant-a/payload@v1`, rk_id `tenant-a/payload-rk`, rk_epoch 3, schema 1, encryption_epoch 5, plaintext `hello world`.
  * ciphertext = `hfmeZlSNg4cPB780w3HQbh0n6IjTNwFOP4p-`
  * AAD b64 = `AAAACnFkcmFudC1zZWMAAAACdjIAAAAMcGF5bG9hZF90ZXh0AAAABGRvY3MAAAAHcG9pbnQtMQAAAARib2R5AAAAAAAAAAtBRVMtMjU2LUdDTQAAAA10ZW5hbnQtYTpkb2NzAAAAE3RlbmFudC1hL3BheWxvYWRAdjEAAAAQQUFFQ0F3UUZCZ2NJQ1FvTAAAABN0ZW5hbnQtYS9wYXlsb2FkLXJrAAAAATMBAAAAGgAAAAxwYXlsb2FkX3RleHQAAQAAAAAAAAAF`
  * Legacy `PayloadTextEncryptor::decrypt_selected_fields` → "hello world" ✔
* v1 AAD (no rk metadata, empty suffix; `AeadCipher::decrypt`): ciphertext = `hfmeZlSNg4cPB79xow8q_89UWarq_2jSd-P1` ✔. AAD ends `…QUFFQ0F3UUZCZ2NJQ1FvTAEAAAAA` (`0x01` version followed by `u32 0` suffix length).

---

## 14. Surprises / porting hazards

1. **Three length-prefix conventions.** u32 for envelope/client messages; u32 domain plus u64 strings for ORAM; a NUL-terminated domain plus u64 strings with numbers as decimal strings for the CKKS query. A single generic encoder will not be byte-compatible.
2. **Version width varies:** u8 in the CKKS vector signature, u16 in the payload signature and ORAM manifests, the string `"1"` in the CKKS query and blind index, and a u8 in the AEAD AAD.
3. **What gets signed:** the CKKS query signs **raw ciphertext bytes** plus a server-recomputed sha, whereas the vector and payload signatures sign the **b64 strings**. The query message also hard-codes version, scheme, and profile constants instead of taking them from the envelope (`crypto.rs:7542-7546`).
4. **Unsigned manifest fields:** the HNSW v1 manifest signs neither `owner_signing_key_id` nor `created_at_unix`. The result v1 manifest signs `owner_signing_key_id` but not `created_at_unix`. The v2 manifest signs both.
5. **ORAM kind encoding:** v1 encodes it as a string (`"path_oram"`); v2 encodes it as a `u8 1` tag. Distance is likewise a string in v1 and a u8 in v2.
6. **Blind index normalization:** the fixture claims NFC, but the test does not apply NFC. Blind-index key derivation is unspecified, and the client payload AEAD (key and AAD) is unspecified. All three must be designed in v2 and frozen with new KATs.
7. **AEAD nonce budget is process-local and in memory** (`aead.rs:495`). It resets on restart and is not cluster-wide. The ORAM client keys use per-instance budgets.
8. **AAD v1/v2 switch** depends on whether rk metadata is present (`aead.rs:291-296`). `material_fingerprint` is always required, even in v1.
9. **HNSW vs result ORAM length widths differ.**
   * HNSW bucket commitment and HNSW bucket AEAD AAD use **u32** lengths for the domain *and* every string: `private_hnsw_oram.rs:1806-1814`, and `private_hnsw_client.rs:4840-4878` via `append_len_prefixed` at `:5393-5398`.
   * The result-ORAM equivalents use a u32 domain with **u64** strings (`private_result_oram.rs:4179-4203`).
   * Neither appears in a repo test vector, so the asymmetry is easy to get wrong. Port each module's helper exactly and add KATs.
10. **Mutation bucket refs** allow duplicate bucket ids (ordered occurrences), while v1 commit messages reject duplicates.
11. **Activation-authority JSON** encodes u64 values as decimal strings, and its key-id derivations use two different domains (authority vs peer-recovery).
