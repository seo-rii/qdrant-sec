# 05 - Private ORAM V2: append/mutation, owner lifecycle, recovery

Source: legacy fork /home/user/qdrant-sec (Qdrant v1.17.1 fork). Read-only analysis; no repo file was changed.
All paths below are relative to /home/user/qdrant-sec. "L" = line number.

Target design (for the mapping section): new Rust workspace that talks to unmodified Qdrant v1.20.2 over the
public API; PostgreSQL holds sessions / operations / bucket versions; the client holds keys, position map,
stash and checkpoint.

---------------------------------------------------------------------------------------------------------

## 0. TL;DR

- One V2 mutation = append exactly one point to a paired topology (1 HNSW index + 1 Result ORAM index,
  result_privacy = PrivatePayloadOramRequired). Every index's epoch +1, logical_count +1, dummy_count -1,
  state_sequence +1. Fixed-capacity: dummies are pre-reserved at enrollment; dummy_count = 0 => CapacityExhausted.
- Access pattern is fixed per manifest: exactly `fixed_append_read_path_count` paths read and exactly
  `fixed_append_write_bucket_count = read_paths * (tree_height+1)` buckets written per index per mutation.
- Owner Ed25519 key signs: the immutable manifest, every signed state (genesis and each new state), the mutation
  record, the external recovery checkpoint, and owner-lifecycle genesis/status attestations.
- Client checkpoint (AES-256-GCM, HKDF subkey) is bound into the signed state via `client_state_digest`; the
  promotion rule is "new checkpoint seq = old seq + 1 and its digest is the new signed state's
  client_state_digest".
- Server side, the legacy fork uses Raft consensus ops + on-disk owner journal (phases Prepared/Finalized/AbortedOld)
  with a large append-job phase machine; crash tests assert "exactly old or exactly new" visible state.
- Several doc/code contradictions (section 10). The worst: the runbook gives the external recovery signature domain
  as `/v1`, code uses `/v2`; ckks.md says no enrollment route exists, but `/enroll` exists; example client derives
  the result `insert_eviction_leaf` deterministically from the point's `initial_leaf`, which the API doc comment
  explicitly forbids.

---------------------------------------------------------------------------------------------------------

## 1. Encoding conventions (byte-exact)

Several incompatible framings coexist. A reimplementation must reproduce each one per message type.

| Framing | Domain prefix | String/bytes len | List count | Where |
|---|---|---|---|---|
| M (mutation.rs) | u32 BE len + domain bytes | u64 BE len + bytes | u32 BE | lib/crypto/src/private_oram_mutation.rs helpers L2712-2773 |
| AC (append_client.rs push encoders) | u32 BE len + domain | u64 BE len + bytes | **u64 BE** | lib/crypto/src/private_oram_append_client.rs L1953-2123 |
| TX-V2 ("LegacyV2" digests) | u64 BE len + domain | u64 BE | u64 BE | lib/crypto/src/private_oram_append_transaction.rs L2504-2557 |
| TX-V3 ("CanonicalV3" digests, `update_digest_domain_v3`) | u32 BE len + domain | u64 BE | u64 BE | same file L2504-2557; result tx L1586-1683 |
| RI (recovery index-state digest) | **raw domain bytes, no prefix** | u64 BE | u64 BE | lib/crypto/src/private_oram_recovery.rs L263-325 |
| RS (recovery signature message) | u32 BE len + domain | u64 BE | u32 BE | private_oram_recovery.rs L327-367 |
| OL (owner lifecycle digests) | raw domain bytes, then u64 BE len(json) + canonical serde_json bytes | - | - | private_oram_owner_lifecycle.rs L670-791 |
| OL-sig (owner lifecycle signature msg) | u64 BE len + domain, then 32 raw digest bytes | - | - | private_oram_owner_lifecycle.rs L803-821 |

Common scalar rules (M): u8 tags, u16/u32/u64 big-endian; optional string = `0x00` | `0x01 || str`;
bool = u8 (0/1). Digest output = BASE64URL_NOPAD(SHA-256(message)) = 43 chars. Signatures = Ed25519 over the
**raw message** (not over the digest), encoded base64url-nopad (86 chars), `alg = "ed25519"`.

base64 inputs must be canonical (decode then re-encode must equal input): private_oram_recovery.rs L534-578;
mutation ids are base64url of exactly 32 bytes (private_oram_mutation.rs L2712-2773).

Resource-id charset `[A-Za-z0-9._:/@-]`, length 1..=256 (private_oram_mutation.rs L2600-2614).
Index name non-empty, <= 256 bytes, no control chars (L2616-2630). Checkpoint id <= 255 (append_client L1882-1895).

V2 REST JSON: every u64 field is a canonical decimal string (no leading zeros, no sign), including arrays
`bucket_ids`, `owner_peer_ids` (src/actix/api/private_oram_mutation_api.rs ~L180-230, L560-660).

HKDF subkeys (lib/crypto/src/aead.rs L18-23, L168-203): HKDF-SHA256, salt = `"qdrant-sec-aead-master-key-v1"`,
info = concat over [ "qdrant-sec/hkdf-context-info/v1", domain, context_domain, each context field ] of
(u64 BE len || bytes); output 32 bytes.

---------------------------------------------------------------------------------------------------------

## 2. Constants (private_oram_mutation.rs L16-47)

- Providers: `vector/private-hnsw-oram@v2`, `payload/private-result-oram@v2`.
- Bindings: `private-hnsw-oram/v2`, `private-result-oram/v2`.
- Versions: manifest 2, signed state 2, mutation 1.
- Domains:
  - manifest signature `qdrant-sec/private-oram-v2-manifest-signature/v1`
  - signed state `qdrant-sec/private-oram-signed-state/v2`
  - mutation `qdrant-sec/private-oram-mutation/v1`
  - writeback `qdrant-sec/private-oram-append-writeback/v1`
  - read transcript `qdrant-sec/private-oram-append-read-transcript/v1`
  - no-server point record `qdrant-sec/private-oram-no-server-point-record/v1`
  - visible point record `qdrant-sec/private-oram-visible-point-record/v1`
- Limits: MAX_INDEXES 1024, MAX_TOTAL_BUCKET_REFS 65536, MAX mutation TTL 86400 s.
- Tags: index kind Hnsw=1, Result=2 (L126-131); point op Visible=1, NoServer=2 (L430-435);
  result_privacy IdsVisible=1, PrivatePayloadOramRequired=2; vector encoding F32Le=1, I8Quantized=2, PqCode=3,
  BinaryQuantized=4; distance Cosine=1, Dot=2, Euclid=3, Manhattan=4.

Append-client checkpoint (private_oram_append_client.rs L31-52): checkpoint version 2; AEAD domain
`qdrant-sec/private-oram-append-client-checkpoint-aead/v2`; digest domain
`.../append-client-checkpoint-digest/v2`; plaintext digest `.../append-client-checkpoint-plaintext-digest/v3`;
HNSW client-state v3 and result client-state v3 domains; KDF ctx `.../append-client-checkpoint-kdf-context/v2`;
AAD `.../append-client-checkpoint-aad/v2`; AEAD version byte 0x01; nonce 12; tag 16; max 256 MiB.

Transaction digest domains: private_oram_append_transaction.rs L43-56; result tx
private_oram_append_result_transaction.rs L46-53 (`.../append-result-attempt/v3`,
`.../append-result-prepared-commit/v3`, `/v4`, `.../append-result-working-artifact/v3`).

Recovery: `qdrant-sec/private-oram-external-recovery-checkpoint-signature/v2` (prefix per code), version 2,
index-state digest `qdrant-sec/private-oram-index-state-digest/v1` (private_oram_recovery.rs L9-20).

Owner lifecycle (private_oram_owner_lifecycle.rs L24-40): genesis sig
`qdrant-sec/private-oram-owner-enrollment-genesis-signature/v1`, status sig
`qdrant-sec/private-oram-owner-lifecycle-status-signature/v1`, prepared digest `.../owner-enrollment-prepared/v1`,
commitment `.../owner-enrollment-genesis-commitment/v1`, status `.../owner-lifecycle-status/v1`; challenge 16 bytes;
max canonical JSON 64 KiB. Lifecycle genesis root domain `qdrant-sec/private-oram-owner-lifecycle-genesis-root/v1`
(private_oram_owner_cleanup.rs L664-681).

---------------------------------------------------------------------------------------------------------

## 3. Data model and byte layouts

### 3.1 Capacity (private_oram_mutation.rs L136-143; encoder L2537-2544)
`bucket_count u64, logical_capacity u64, reserved_physical_slots u64, max_client_stash_blocks u32,
fixed_append_read_path_count u32, fixed_append_write_bucket_count u32` -> encoded u64,u64,u64,u32,u32,u32.

### 3.2 ORAM params (encoder L2529-2535)
`u8 0x01 (constant scheme tag), u32 bucket_size, u32 block_size_bytes, u32 tree_height, u32 path_batch_size`.

### 3.3 Index params (serde tag "kind"; L164-189; encoder L2455-2527)
- Hnsw: str provider, str binding, str key_id, str rk_id, u64 rk_epoch, u32 dim, u8 vector_encoding,
  u8 distance, u32 m, u32 ef_construction, u32 max_layers, u32 fixed_neighbor_slots, ORAM params,
  [fixed_search_budget:] bool enabled, u32 upper_layer_steps, u32 base_layer_steps, u32 paths_per_round,
  u32 fixed_result_k, then u32 max_neighbor_rewrites.
- Result: str provider, str binding, str key_id, str rk_id, u64 rk_epoch, ORAM params.

### 3.4 Manifest (struct L281-289; message L998-1027)
```
u32 len + "qdrant-sec/private-oram-v2-manifest-signature/v1"
u16 version(=2)
str collection_id
str manifest_nonce            (base64url of 32 random bytes)
u32 index_count
  per index (canonical order by (kind tag, name), strictly increasing):
  u8 kind_tag, str index_name, params, capacity
u8 result_privacy
str owner_signing_key_id
u64 created_at_unix
```
manifest_digest = b64url(SHA256(message)).

### 3.5 Signed state (struct L367-379; message L1037-1067)
Fields: version, collection_id, manifest_digest, layout_generation, layout_digest, state_sequence,
indexes[IndexState], client_state_digest, last_mutation_id (Option), owner_signing_key_id, signed_at_unix.
IndexState (L341-349): kind, index_name, index_epoch, root_hash, logical_count, dummy_count,
last_writeback_digest.

### 3.6 Read transcript (L1077-1186)
```
domain(u32-len)
str collection_id, str manifest_digest, str mutation_id, str old_state_digest, str writer_lease_digest
u64 writer_fence
u32 paths_per_window, u32 tree_height
u8 kind, str index_name
u32 window_count
  per window: u32 sequence, u32 path_count, [str path_label]...
```
Path label = base64url-nopad(u64 BE leaf) = 11 chars. Path bucket ids for level 0..=h:
`(2^level - 1) + (leaf >> (h - level))`.

### 3.7 Writeback (struct L458-464; message L1226-1295)
```
domain, str collection_id, str manifest_digest, u8 kind, str index_name,
u64 old_epoch, u64 new_epoch, str old_root, str new_root,
u32 read_path_count, str read_transcript_digest,
u32 bucket_count, per bucket: u64 bucket_id, str ciphertext_sha256, str bucket_commitment
```
Writeback digest must equal new IndexState.last_writeback_digest.

### 3.8 Mutation (struct L480-496; message L1411-1446)
Fields: version, mutation_id, collection_id, manifest_digest, layout_generation, writer_lease_digest,
writer_fence, issued_at_unix, expires_at_unix, old_state bundle, new_state bundle, point_operation_kind,
point_operation_digest, writebacks, owner_signing_key_id. The signed message embeds the old/new state
**digests** (strings), not the states, and writebacks without epochs/roots (those live in the states).

### 3.9 Point records
- Visible (L603-606, L1305-1348): {point_id, staged_insert_sha256}.
- NoServer (L1366-1395): used by the finalizer (private_oram_append_finalizer.rs L243-392) - the server never
  learns a point id.

### 3.10 Merkle root over buckets
Leaf = bucket_commitment; tree padded to next_power_of_two(bucket_count); parent = SHA256(0x01 || L || R);
sibling is on the Right when index is even (private_oram_append_client.rs L440-728).

### 3.11 Client checkpoint seal (private_oram_append_client.rs L1326-1413)
- plaintext = serde_json(PrivateOramAppendClientCheckpointV2) (structs L290-427:
  {version, collection_id, manifest_digest, layout_generation, state_sequence, points, indexes[Hnsw{index_name,
  index_epoch, root_hash, entry_node_id?, state, records} | Result{...}]}).
- key = HKDF(checkpoint_key, AEAD domain, KDF ctx, [collection_id, manifest_digest]).
- AES-256-GCM, fresh random 12-byte nonce.
- AAD = u32-len AAD domain || u16 version || str collection_id || str manifest_digest || u64 layout_generation
  || u64 state_sequence.
- encoded = 0x01 || nonce(12) || ciphertext || tag(16); ciphertext = b64url(encoded);
  ciphertext_sha256 = b64url(SHA256(encoded)).
- digest (= signed state's client_state_digest) = SHA256(domain || u16 version || str collection_id ||
  str manifest_digest || u64 layout_generation || u64 state_sequence || str ciphertext_sha256).
- Plaintext v3 digest (L1216-1276) is a separate, deterministic digest used as `source_checkpoint_digest`.

### 3.12 Node block v3 (AC framing; L1953-2123)
`u16 version, [32] node_id, [32] point_token, u64 level_mask, u8 encoding, bytes vector (u64 len),
u64 neighbor_count + 32-byte neighbor ids, bytes neighbor_levels, u8 deleted, u64 generation,
optional 32-byte payload token`.

### 3.13 Recovery checkpoint (private_oram_recovery.rs L54-74, digest L263-325, sig L327-367)
Index-state digest: raw domain bytes, u64-len collection_id, u64 count, states sorted by (tag Hnsw=1 /
ResultPayload=2, name bytes); per state: u8 tag, u64-len name, u64 epoch, 32 raw root bytes,
`0x00 | 0x01 || 32 raw writeback digest`. HNSW names 1..=128; ResultPayload name must be **empty**.

### 3.14 Owner lifecycle digests (private_oram_owner_lifecycle.rs L670-791, L803-821)
digest = SHA256(raw domain || u64 BE len(json) || canonical serde_json of a "Core" struct);
signature message = u64 BE len(domain) || domain || 32 raw digest bytes. Record u64 fields are decimal strings
(`decimal_u64`), but inside Core structs `capability_epoch`, `membership_epoch`, `owner_peer_id` are JSON
numbers while nested signer `key_epoch` stays a decimal string. canonical_decode re-serializes and requires byte
equality, so field order and number/string choice are part of the format.

---------------------------------------------------------------------------------------------------------

## 4. Numbered invariants enforced by code

Manifest shape (private_oram_mutation.rs L736-831, params L2034-2121, oram L2146-2159, capacity L2161-2232):
- I1. >= 1 HNSW index; <= 1 Result index; IdsVisible => 0 Result; PrivatePayloadOramRequired => exactly 1 Result.
- I2. All indexes share the same logical_capacity; total bucket refs <= 65536; <= 1024 indexes.
- I3. Indexes in strict canonical order by (kind tag, name) (L2234-2302).
- I4. bucket_count == 2^(tree_height+1) - 1.
- I5. logical_capacity + reserved_physical_slots <= physical slots; reserved_physical_slots > 0.
- I6. fixed_append_write_bucket_count == fixed_append_read_path_count * (tree_height + 1).
- I7. HNSW: candidate_budget = fixed_read - (max_neighbor_rewrites + 1) >= path_batch_size; fixed search budget
  enabled; paths_per_round == path_batch_size; vector encoding F32Le only; block_size >= minimum.

Signed state shape (L833-918):
- I8. layout_generation != 0.
- I9. All indexes share (logical_count, dummy_count).
- I10. state_sequence == 0 <=> last_mutation_id is None.
- I11. Against manifest (L1858-1889): logical_count + dummy_count == logical_capacity.

Mutation validation (L1561-1617; context L1687-1723 -> StaleState; lifetime L1725-1745; transition L1747-1856):
- I12. Context fields (collection, manifest_digest, layout_generation, owner key, old state digest) match the
  server's current state, else StaleState.
- I13. ttl = expires - issued <= 86400 and issued <= now <= expires.
- I14. new.state_sequence = old + 1; new.last_mutation_id = mutation_id; old.last_mutation_id != mutation_id.
- I15. client_state_digest changes.
- I16. issued >= old.signed_at; new.signed_at in [issued, expires], >= old.signed_at, <= now.
- I17. Per index: epoch + 1, root changes, logical + 1, dummy - 1, dummy == 0 before => CapacityExhausted,
  last_writeback_digest changes.
- I18. Writeback (L1933-2032): read_path_count == fixed_append_read_path_count; transcript fields equal the
  mutation's; paths_per_window == path_batch_size; updated_buckets.len == fixed_write_bucket_count; each path's
  bucket ids match the path formula; writeback digest == new.last_writeback_digest.
- I19. Observed server transcripts are recomputed and digest-compared (L2304-2428).
- I20. Point op (L1891-1931) matches kind and digest.

Append transaction (private_oram_append_transaction.rs):
- I21. rewrite_remap_leaves.len == max_neighbor_rewrites; padding_leaves.len == fixed_read_path_count;
  candidate phase = ceil(candidates/ppw)*ppw <= fixed - (rewrites + 1) (begin L614-870).
- I22. Recovery marker must be persisted before a window is revealed to the server; next window requires the exact
  persisted marker (L920-992, L1037-1117).
- I23. accept_verified_window: sequence mismatch keeps waiting; any other failure restores snapshot; bucket epoch
  == old epoch, root == old root (L1119-1154, L1521-1553).
- I24. New buckets are sealed under new_epoch (L1708-1744).
- I25. requires_recovery <=> requested_window_count != 0 (L1283): once any window has been shown, abandoning
  silently is forbidden.

Result transaction (private_oram_append_result_transaction.rs):
- I26. insert_eviction_leaf != point.initial_leaf (L522-524); doc comment L81-83: must be an independent uniform
  sample. padding_leaves.len == fixed_read_path_count - 1 (L483-488); fixed_read % paths_per_window == 0
  (L459-461).

Checkpoint delta/reseal (private_oram_append_checkpoint.rs):
- I27. Paired topology only (L661-680); source_checkpoint_digest must match (plan delta L177-384); next
  checkpoint seq = old + 1; entry_node_id = next_entry_node_id.
- I28. New block generation 1, non-zero ids, payload token required (L682-719); neighbour rewrites generation + 1,
  level-0 neighbours only previous or new (L740-837).
- I29. Reseal (L389-456) is randomized; a retry must persist and reuse the returned ciphertext; reopened
  plaintext must round-trip; client_state_digest must change.
- I30. Checkpoint validation (append_client L1081-1214): points strictly sorted by point_token; points.len ==
  logical_count; per index epoch/root equal the signed state; stash <= max_client_stash_blocks.

Owner prepare (private_oram_append_owner_prepare.rs):
- I31. Server read evidence lives in an in-memory Arc capability, never client-carried (L168-249).
- I32. Buckets AEAD-validate at new epoch; refs match the writeback; proof leaves sorted == distinct updated
  bucket ids; Merkle patch root == new root (core L642-849).

Recovery checkpoint (private_oram_recovery.rs L187-248, L392-480):
- I33. source_peer in owner_peer_ids; owner_peer_ids strictly increasing; snapshot_sha256 lowercase hex 64;
  generation != 0; signature verifies over RS message.

Owner lifecycle (private_oram_owner_lifecycle.rs L508-667, L416-476):
- I34. Genesis generation 0; epochs non-zero.
- I35. Status attestation signing/validation requires mode ReadyExact and terminal_capacity_ready.

---------------------------------------------------------------------------------------------------------

## 5. Fixed-capacity append protocol (end to end)

1. Enrollment (docs/private-oram-v2-enrollment.md L80-127; example
   lib/crypto/examples/private_oram_v2_append_client.rs L584-773):
   - Build V1 HNSW/result ORAM, then `reserve_private_hnsw_oram_physical_slots` because V1 build marks all empty
     slots dummy (doc L131-136).
   - fixed_append_read_path_count = max_neighbor_rewrites + 1 + candidate_paths;
     logical_capacity = logical + dummy; reserved = slots - occupancy > 0.
   - Genesis signed state: state_sequence 0, last_mutation_id None, signed_at = created_at + 1,
     client_state_digest from sealed checkpoint seq 0.
   - REST: POST `enrollment-template`, POST `enroll` {client_id, vector_name, immutable_manifest, genesis_state}
     (api L505-520; untagged Collection vs Genesis bodies L328-381) -> dispatcher
     `EnrollPrivateOramMutationCollectionV2` (lib/storage/src/dispatcher.rs L764-786) or genesis-only
     `EnrollPrivateOramMutationStateV2` (L788+). Owner ceremony Prepare/Activate/Complete one owner at a time in
     peer-id order, TLS required (doc L105-123).
2. Open (src/common/private_oram_mutation_session.rs L193-199, L456-469): input {client_id, vector_name,
   mutation_id (random 32 B), immutable_manifest, old_state}; response gives session_id, old_state_digest,
   mutation_lease_generation, writer_lease_digest, writer_fence, issued_at_unix, lease_expires_unix, indexes.
   Stale old_state -> 400 (tests/.../test_private_oram_v2_append.py L367).
3. Begin client tx (transaction.rs L614-870): choose candidate leaves, rewrite remap leaves, padding leaves;
   persist recovery marker (WindowIssued) BEFORE revealing a window.
4. Read windows: POST `read` tagged `hnsw{session_id, paths, padding{requested_paths, dummy_paths_included},
   client_signature}` or `result{session_id, bucket_ids, read_signature}`; exactly
   fixed_append_read_path_count paths per index; test asserts reads == 10 for the example (test L267).
5. Client evicts and re-encrypts all buckets on read paths under new_epoch; builds writeback, Merkle patch proof,
   new IndexStates; finalize -> PreparedCommit marker with prepared_commit_digest V4 (L1159-1281).
6. Finalizer (private_oram_append_finalizer.rs L243-392): verify signatures, reseal checkpoint (seq+1),
   sign new state, build mutation with NoServerPointRecord, self-validate, reopen check.
7. Append: POST `append` {session_id, owner_prepare, staged_insert_frame_b64?} (session L391-395); server spawns a
   detached job and returns {accepted: true, phase: "prestage_pending"} (api L431-475). Client polls `status`.
8. Server job phases (session L1158-1182): PrestagePending -> Prestaging -> AdmissionReady -> AdmissionSubmitting
   -> (AdmissionUnknown) -> AdmittedAckPending -> AdmittedAckComplete | RejectedAckPending -> RejectedAckComplete |
   NotSubmitted; post-admission: ParentSequence1 -> OwnersAdopting -> ParentSequence2 -> PointsStaging ->
   (AdmittedRecovery) -> Deciding -> Finalizing -> Cleaning -> TerminalCommitted | TerminalAborted | Quarantined.
9. Close.

Session phases: Reading -> ReadComplete -> AppendInProgress (session L493-497). Lease 300 s (runbook L162-171).

---------------------------------------------------------------------------------------------------------

## 6. Nonce / epoch handling

- manifest_nonce: 32 random bytes, base64url, signed in manifest.
- mutation_id: 32 random bytes base64url (example L775-784); must differ from old.last_mutation_id (I14).
- Owner challenge: 16 bytes (owner_lifecycle L203-228; reservation challenge L77-139).
- AES-GCM: fresh random 12-byte nonce per seal (checkpoint) - therefore reseal is non-deterministic and the
  first returned ciphertext MUST be persisted and reused on retry (I29); otherwise client_state_digest differs
  between retries and the signed state would not match.
- Bucket epoch: every read during the mutation is served at old epoch; all rewritten buckets sealed under
  new_epoch = old + 1 (I23, I24); the owner validates bucket AEAD at the new epoch (I32). Crash tests assert
  BEFORE_CAS => old epoch served, AFTER_CAS => new epoch (test_private_oram_crash_matrix.py L46-61, L107-206).
- writer_fence / mutation_lease_generation: monotone per open; an expired lease leaves the owner in Preparing
  (no AbortDecided from expiry, enrollment doc L263-278; test L820-896: state_sequence 0, lease generation 1,
  phase preparing, both later opens return 4xx).

---------------------------------------------------------------------------------------------------------

## 7. State machines and who signs what

### 7.1 Signed state chain (client/owner)
seq 0 (genesis, owner signs) -> seq n+1 (owner signs new state + mutation). Promotion = server CAS that
old_state_digest matches current; on success the new signed state and checkpoint ciphertext digest are current.

### 7.2 Client append transaction
Ready -> MarkerPrepared -> Awaiting(window k) -> ... -> PreparedCommit; Poisoned on unrecoverable failure
(transaction.rs L380-384, L520-532). Recovery marker V2/V3 (V3 adds index_kind, index_name; L300-354).

### 7.3 Owner enrollment (docs/private-oram-v2-owner-lifecycle.md L100-122)
un_enrolled -> enrollment_prepared -> genesis_local_committed -> active. Code: prepare L310-319, sign genesis
L354-385, validate commitment L387-414 (private_oram_owner_lifecycle.rs). Owner tombstone 0 mandatory (doc L3-4).

### 7.4 Owner journal (lib/collection/src/private_oram_owner_journal.rs)
- Phase tags Prepared=1, Finalized=2, AbortedOld=3 (L90-231).
- Lifecycle markers Intent / AdoptionPending / Adopted / TombstonedAbsent / Quarantined (L659-691); local intent
  states incl. Absent (L710-717).
- Reservation fence / resolution Finalized | Cancelled (L757-800); resolution dispositions
  FinalizedInstalled=1, FinalizedReleasedAfterAbort=2, CancelledReleased=3
  (private_oram_owner_reservation_resolution.rs L76-91).
- Reservation status ReadyExact / ConflictingFence / RepairPending / CorruptOrForked
  (private_oram_owner_reservation_prepare.rs L142-147). Status attestation modes ready_exact /
  unreconciled_terminal / repair_pending / corrupt_or_forked (lifecycle doc L124-155).
- Key functions: install_genesis_enrollment_v2 L3371; require_ready_for_new_generation_v2 L3424;
  install_v2/v3_reserved L3673/L3694; adopt_for_parent_v2 L4054 (only after durable sequence-1 parent);
  ensure_lifecycle_state_v2 L4526; prepare_reservation_fence_v1 L4591; resolve L4690/L4700; confirm installed
  L4886; release after abort L4960; cleanup_with_authorization_v2 L5108.
- Lifecycle state {owner_store_incarnation_digest, generation (decimal), state_root, minimum_reader_version,
  capability} (owner_cleanup.rs L220-227); genesis root = b64(SHA256(domain || u64-len incarnation)),
  minimum_reader_version 1, capability `private-oram-owner-lifecycle-root-v1` (L664-681); root advance L1079-1107.
- Lock order: lifecycle root -> canonical journal -> HNSW store -> result store (lifecycle doc L221-225).

### 7.5 Signers
| Artifact | Signer | Domain |
|---|---|---|
| Manifest | owner key | manifest-signature/v1 |
| Signed state (genesis + each) | owner key | signed-state/v2 |
| Mutation | owner key | mutation/v1 |
| HNSW read request | client (client_signature) | - |
| Result read | client (read_signature) | - |
| External recovery checkpoint | owner key | external-recovery-checkpoint-signature/v2 |
| Owner enrollment genesis | owner (peer) | owner-enrollment-genesis-signature/v1 |
| Owner lifecycle status | owner (peer) | owner-lifecycle-status-signature/v1 |
Reservation resolution receipt is UNSIGNED (resolution.rs L94-128).

---------------------------------------------------------------------------------------------------------

## 8. Crash / recovery scenarios covered by tests

- tests/consensus_tests/test_private_oram_crash_matrix.py (L46-61, L107-206, L254-312): BEFORE_CAS
  (after_local_prepare, after_replica_prepare) -> old epoch served; AFTER_CAS (after_cas, after_replica_finalize)
  -> new epoch; RAFT_APPLY before/after save -> op replays; coordinator leader/follower crash; short lease 15 s.
- test_private_oram_v2_append.py: ADMITTED_HANDOFF_POINTS (L84-91) after_admission, after_parent_materialized,
  after_owner_adoption, readiness_after_capsules, before_outcome_acknowledgement, before_consensus_commit;
  real client run (L412); TLS heights 2/4 (L620); leader change via SIGSTOP (L647); repeated leader changes
  (L734); restart (L760); fault (L792); lease expiry stays fenced (L820-896); no plaintext leak via sentinels
  (example L860-880).
- test_private_oram_v2_enrollment.py (L266, L369).
- test_private_oram_durability.py: SIGKILL points post-admission-exact-old, post-consensus-pre-owner-reconcile-
  exact-old; filesystem points hnsw-temp-fsynced-pre-rename, hnsw-post-rename-pre-directory-fsync; dm-flakey ext4
  opt-in; asserts exactly old or exactly new, active mutation fails closed (L55-130, L440-560, L1019-1065).
- Enrollment doc crash point list L280-292.

---------------------------------------------------------------------------------------------------------

## 9. Checkpoint promotion rules

- Client checkpoint seq must equal signed state_sequence; next = +1 (I27); digest bound as client_state_digest
  (3.11). Validation of a candidate checkpoint against state: per index epoch/root equal (I30).
- source_checkpoint_digest (plaintext v3) chains plan -> prepared commit V4 (result tx L1637-1664).
- Owner checkpoint table keyed by (collection_incarnation_digest, owner_enrollment_id) (lifecycle doc L76-89);
  authority floor L91-96; recovery authority LegacyV1 vs MutationV2 cross-fenced (ckks.md L1150-1196).
- External backup: backup_generation strictly increasing, client_state_digest != client_recovery_state_digest
  (backup doc L142-148); generation pins L190-219; upload 8 MiB chunks, token header
  `x-qdrant-private-oram-recovery-token`, begin/upload/status/verify/commit/abort (L419-517).
- Owner-key / RK rotation requires a new lineage (backup doc L573-599).

---------------------------------------------------------------------------------------------------------

## 10. Contradictions and surprises

1. Runbook docs/private-oram-operations-runbook.md L27 says recovery signature domain `.../v1`; code uses `/v2`
   (private_oram_recovery.rs L9-10).
2. docs/ckks.md L6419-6439 says only tests construct InitializePrivateOramMutationState and no route exists; the
   `/enroll` route (private_oram_mutation_api.rs L510) and dispatcher L764-786 exist.
3. docs/private-oram-v2-enrollment.md L5-8 says "no production path creates ... open always fails" while its own
   status line says steps 1-3 implemented.
4. Two enroll consensus ops (CollectionV2 vs genesis-only StateV2, dispatcher L764/L788) - the enrollment doc
   describes only one.
5. Owner-lifecycle doc calls itself a "dormant design contract" while journal code implements the ceremony.
6. Framing widths differ across modules (section 1): u32 vs u64 list counts; raw vs prefixed domains.
7. checkpoint_id <= 255 vs resource id <= 256.
8. Recovery index-state digest requires empty ResultPayload name, while V2 manifests name the result index
   (example RESULT_INDEX_NAME = "payload", example L87).
9. Owner lifecycle Core digest structs mix numeric and decimal-string u64 encodings.
10. SECURITY: example client sets `insert_eviction_leaf = (result_initial_leaf + 1) % (1 << tree_height)`
    (lib/crypto/examples/private_oram_v2_append_client.rs L835), deterministically linked to initial_leaf; the
    API comment (result_transaction.rs L81-83) requires an independent uniform sample. The code check (L522-524)
    only forbids equality.
11. Lease expiry never produces AbortDecided; owners stay Preparing and the collection is fenced (enrollment doc
    L263-278, test L820-896) - effectively a liveness gap requiring operator action.
12. Owner eviction is still missing (lifecycle doc L262-282).

---------------------------------------------------------------------------------------------------------

## 11. Mapping to the v2 target (Postgres + client)

- Postgres `sessions`: session_id, collection, vector_name, mutation_id, old_state_digest, lease generation,
  writer_lease_digest, writer_fence, issued_at, lease_expires, phase (Reading/ReadComplete/AppendInProgress),
  read windows served (transcript reconstructable server-side, I19/I31).
- Postgres `operations`: append job phase machine (reduce the 21 phases to PREPARED / COMMITTED / ABORTED plus
  recovery), mutation record, signed old/new state, writebacks; CAS on current state digest replaces Raft
  consensus op.
- Postgres `bucket_versions`: (index, bucket_id, epoch) -> ciphertext_sha256, commitment, Qdrant point id;
  readers pinned at old epoch until CAS; garbage-collect old epoch after commit. This replaces the owner journal
  Prepared/Finalized/AbortedOld.
- Client: owner key (Ed25519), checkpoint key, position map / stash / HNSW graph in sealed checkpoint, persisted
  recovery marker before each window reveal (I22), persisted reseal output (I29).
- Must decide: whether to keep exact legacy byte formats (needed only for migration of existing signed states)
  or define one framing; whether lease expiry should auto-abort (fix item 11); fix item 10 in the new client.
