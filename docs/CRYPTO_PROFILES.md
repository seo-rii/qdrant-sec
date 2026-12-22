# qdrant-sec v2 암호 프로파일과 바이트 형식

이 문서는 v2의 모든 서명·digest·AAD·KDF 입력과 CKKS 프로파일을 바이트 단위로 정의한다. 규범은 코드이며,
이 문서는 코드를 옮긴 것이다. 각 절에 정의 위치를 적었다. 위협 모델과 누출 범위는 `docs/SECURITY_MODEL.md`,
서비스 라우트는 docs/SPEC.md 참조. 스펙 인용은 `docs/spec/qdrant-sec-vnext-spec.md`의 절 번호(스펙 §N),
설계 인용은 `docs/design/v2-architecture.md`(설계 §N)다.

알고리즘 요약:

| 용도 | 알고리즘 | 구현 |
| --- | --- | --- |
| 대칭 암호 | AES-256-GCM, 96-bit nonce, 128-bit tag | `ring` (`crates/sec-crypto/src/aead.rs`) |
| 서명 | Ed25519 (RFC 8032), 공개 키 32B, 서명 64B | `ring` (`crates/sec-crypto/src/sign.rs`) |
| 키 유도 | HKDF-SHA256, salt 없음(빈 salt) | `ring` (`crates/sec-crypto/src/kdf.rs`) |
| digest·commitment | SHA-256 | `sha2` (`crates/sec-protocol/src/digest.rs`), C++ worker는 자체 구현(`workers/openfhe-ckks/src/sha256.hpp`) |
| 결정적 난수 | ChaCha20 (`rand_chacha`), seed = HKDF 출력 | `crates/sec-private-index/src/rng.rs` |
| 동형 암호 | CKKS-RNS, OpenFHE v1.6.1 (`b59e1f291965f14fbee5172cd83a20f5b856204f`) | `workers/openfhe-ckks` |

## 1. canonical encoding v2

정의: `crates/sec-protocol/src/canonical.rs`(`CanonicalWriter`, `CanonicalReader`, `CanonicalEncode`).
C++ 동등 구현: `workers/openfhe-ckks/src/canonical.hpp`. 모든 서명·digest·AAD·KDF info 입력은 이 인코딩을 쓰며
JSON을 서명하지 않는다.

```text
message    := domain_tag field*
domain_tag := u32be(len(domain)) || utf8(domain)       // = str(domain). domain은 NUL 없음
u8         := 1 byte
u32 / u64  := big-endian 고정 폭
bool       := 0x00 | 0x01                              // 디코더는 다른 값을 거부
bytes, str := u32be(len) || raw                        // str은 UTF-8
option<T>  := 0x00 | 0x01 || T                         // 디코더는 0/1 외 태그를 거부
list<T>    := u32be(count) || T*
uuid       := 16 raw bytes (길이 prefix 없음)
digest32   := 32 raw bytes (길이 prefix 없음)
fixed(n)   := n raw bytes (길이 prefix 없음; nonce·RequestNonce 등 고정 폭 값 전용)
f32 / f64  := IEEE 754 비트의 big-endian; NaN·±Inf는 인코더와 디코더 모두 거부
nested     := bytes(내부 인코딩)                       // domain 없는 nested writer를 길이 prefix로 삽입
```

규칙:

- 필드 이름·타입 태그는 바이트에 들어가지 않는다. 구조는 domain과 필드 순서로만 결정된다. 따라서 **domain마다 필드
  순서가 고정**이며, 형식을 바꾸려면 새 domain 또는 schema version이 필요하다(`SCHEMA_VERSION = 2`,
  `crates/sec-protocol/src/lib.rs`).
- 열거형은 안정 `u8` 태그로 쓴다. 태그는 재사용하지 않는다(`crates/sec-protocol/src/profile.rs`):

  | 열거형 | 태그 |
  | --- | --- |
  | `Profile` | 1 managed_payload, 2 trusted_ckks, 3 client_ckks_storage, 4 private_ann_ids_visible, 5 private_ann_ids_hidden |
  | `Operation` | 1 create_collection … 28 rotate_key (정의 순서대로 1부터) |
  | `Permission` | 1 create … 9 delete |
  | `Distance` | 1 dot, 2 cosine |
  | `ResultPrivacy` | 1 ids_visible, 2 ids_hidden |
  | `PayloadProtection` | 0 none, 1 managed_aead, 2 client_aead |
  | `Consistency` | 1 authoritative, 2 eventual |
  | `PublicFieldKind` | 1 keyword, 2 integer, 3 float, 4 bool |
  | `SignatureAlgorithm` | 1 ed25519 |
  | `OperationStatus` | 1 prepared, 2 committed, 3 aborted (`request.rs`) |
  | `SessionKind` | 1 genesis, 2 search, 3 recovery(+ uuid original_session_id) (`wire.rs`) |
  | `PublicValue` | 1 bool(bool), 2 integer(u64 = i64 2의 보수), 3 float(u64 = f64 비트), 4 keyword(str) |
  | `AuthorityRef`(매니페스트 안) | 1 owner, 2 service(+ SigningKeyRef) |
  | envelope `ObjectRef` | 1 logical, 2 bucket |

- root set은 `list<(str index, digest32 root)>`이며 index 이름 오름차순, 중복 금지(`head.rs` `encode_root_set`,
  `validate_root_set`).
- 디코더(`CanonicalReader`)는 엄격하다: domain 불일치, 잘림, 길이 overflow, 호출자가 준 상한을 넘는 bytes/str 길이,
  상한(기본 `DEFAULT_MAX_LIST = 2^20`)을 넘는 list 개수, 잘못된 UTF-8·bool·option 태그, NaN/Inf, **남는 바이트**
  (`finish`)를 모두 거부한다. list 사전 할당은 남은 바이트 수로도 상한을 둔다.
- 바이너리 필드의 JSON 표현은 base64url no-pad 하나다(`crates/sec-protocol/src/b64.rs`). JSON은 전송 형식일 뿐
  서명 입력이 아니다.

## 2. domain 상수

정의: `crates/sec-protocol/src/domains.rs`. 모두 `qdrant-sec/v2/` 접두어이며 NUL이 없고 중복이 없음을 단위 시험이
확인한다(`domains_are_unique_and_prefixed`). 레거시 v1 domain(`qdrant-sec/<purpose>/v1` 등)은
`crates/sec-crypto/src/legacy`(`legacy` 기능, `sec-migrate`만 켠다)에만 있고 접두어가 달라 충돌하지 않는다(스펙 §20).

| 상수 | 문자열 | 용도 (정의 위치) |
| --- | --- | --- |
| `POLICY` | `qdrant-sec/v2/policy` | `policy_digest` (`manifest.rs` `SecurityManifest::policy_digest`) |
| `MANIFEST` | `qdrant-sec/v2/manifest` | `manifest_digest` = 매니페스트 전체의 canonical digest (`manifest.rs`) |
| `MANIFEST_SIGNATURE` | `qdrant-sec/v2/manifest-signature` | 매니페스트 서명 메시지 (`manifest_signing_message`) |
| `STATE_HEAD` | `qdrant-sec/v2/state-head` | `StateHead` canonical digest (`head.rs`) |
| `STATE_HEAD_SIGNATURE` | `qdrant-sec/v2/state-head-signature` | head 서명 메시지 (`head_signing_message`) |
| `REQUEST` | `qdrant-sec/v2/request` | 일반 요청 digest (`request.rs` `request_digest`) |
| `REQUEST_SIGNATURE` | `qdrant-sec/v2/request-signature` | 예약. 구현된 crate에서 사용처 없음 |
| `RECORD_WRITE` | `qdrant-sec/v2/record-write` | write 본문 digest, delete 본문 digest(하위 태그 `0xD0`) (`wire.rs`) |
| `RECORD_SIGNATURE` | `qdrant-sec/v2/record-signature` | owner 레코드 서명 메시지 (`record_signing_message`), owner record version이 없는 레코드(`trusted_ckks` client 암호문 ingest) |
| `RECORD_WRITE_V2` | `qdrant-sec/v2/record-write/2` | owner record version을 가진 레코드가 하나라도 있는 write 본문 digest (`WriteRecordsRequest::body_digest`) |
| `RECORD_SIGNATURE_V2` | `qdrant-sec/v2/record-signature/2` | owner record version을 묶는 레코드 서명 메시지(`client_ckks_storage`, `record_signing_message_parts`) |
| `ENVELOPE_AAD` | `qdrant-sec/v2/envelope-aad` | envelope·bucket AEAD AAD (`crates/sec-crypto/src/envelope.rs`) |
| `ENVELOPE` | `qdrant-sec/v2/envelope` | envelope의 자기 기술 저장 형식 (`SealedEnvelope::to_bytes`) |
| `KDF` | `qdrant-sec/v2/kdf` | HKDF info (`crates/sec-crypto/src/kdf.rs`) |
| `ORAM_NODE` | `qdrant-sec/v2/oram-node` | ORAM 트리 Merkle node hash (`crates/sec-crypto/src/merkle.rs`) |
| `READ_WINDOW` | `qdrant-sec/v2/read-window` | read window digest (`wire.rs` `window_digest`) |
| `READ_TRANSCRIPT` | `qdrant-sec/v2/read-transcript` | 세션 transcript digest (`read_transcript_digest`) |
| `PRIVATE_COMMIT` | `qdrant-sec/v2/private-commit` | `PrivateCommitBinding` digest(= private commit 요청 digest), `writeback_digest`(하위 태그 `0xB0`) |
| `PRIVATE_COMMIT_SIGNATURE` | `qdrant-sec/v2/private-commit-signature` | private commit 서명 메시지 |
| `RECOVERY_APPROVAL` | `qdrant-sec/v2/recovery-approval` | `SessionGrant` canonical digest — genesis·search·recovery **모든** grant 종류 (`wire.rs`) |
| `RECEIPT` | `qdrant-sec/v2/receipt` | `Receipt` canonical digest (`request.rs`) |
| `RECEIPT_SIGNATURE` | `qdrant-sec/v2/receipt-signature` | receipt 서명 메시지 (`sign.rs` `receipt_message`) |
| `SESSION_GRANT_SIGNATURE` | `qdrant-sec/v2/session-grant-signature` | grant 서명 메시지, 그리고 `signed_session_grant_digest`(= `recovery_grant_digest`) |
| `CHECKPOINT` | `qdrant-sec/v2/checkpoint` | checkpoint commitment (`crates/sec-private-index/src/checkpoint.rs`) |
| `CHECKPOINT_AAD` | `qdrant-sec/v2/checkpoint-aad` | checkpoint 헤더(kind 1)와 journal 헤더(kind 2) — 둘 다 AAD (`checkpoint.rs`, `journal.rs`) |
| `CKKS_QUERY` | `qdrant-sec/v2/ckks-query/2` | owner CKKS 질의 서명 메시지 (`ckks_query_signing_message`). `/2`는 filter·`with_public`·만료를 더한 형식 |
| `CKKS_WORKER_FRAME` | `qdrant-sec/v2/ckks-worker-frame` | worker frame payload (`crates/sec-ckks/src/protocol.rs`, `protocol.hpp`) |
| `CKKS_EVAL_PLAN` | `qdrant-sec/v2/ckks-eval-plan` | 예약. 사용처 없음(평가 plan은 frame 안의 필드로만 전달) |
| `CKKS_CONTEXT` | `qdrant-sec/v2/ckks-context` | CKKS `context_digest` (`crates/sec-ckks/src/profile.rs`) |
| `PROJECTION_POINT` | `qdrant-sec/v2/projection-point/2` | Qdrant point id 유도 (`crates/sec-qdrant-adapter/src/projection.rs`). `/2`는 tenant를 묶는 형식 |
| `PROJECTION_NAME` | `qdrant-sec/v2/projection-name` | projection 컬렉션 이름의 tenant tag (`projection.rs` `tenant_tag`) |
| `COMPAT_NAMESPACE` | `qdrant-sec/v2/compat-namespace` | compat passthrough의 tenant namespace (`crates/sec-service/src/compat.rs` `tenant_namespace`) |
| `PRIVATE_OPEN` | `qdrant-sec/v2/private-open` | owner의 private 세션 open 서명 메시지 (`private_open_signing_message`) |
| `PRIVATE_ABANDON` | `qdrant-sec/v2/private-abandon` | owner의 미해결 operation 포기 서명 메시지 (`private_abandon_signing_message`) |
| `EXPORT_ITEM` | `qdrant-sec/v2/export-item` | export item digest (`wire.rs` `export_item_digest`) |
| `PUBLIC_FILTER` | `qdrant-sec/v2/public-filter` | 공개 필터 digest (`wire.rs` `public_filter_digest`) |
| `EXPORT_MANIFEST` | `qdrant-sec/v2/export-manifest` | `ExportManifest` canonical digest (`wire.rs`) |
| `EXPORT_MANIFEST_SIGNATURE` | `qdrant-sec/v2/export-manifest-signature` | export 매니페스트 서명 메시지 |
| `MIGRATION_CERTIFICATE` | `qdrant-sec/v2/migration-certificate` | 이전 증명서의 owner 서명 메시지: `sec-migrate` `certificate.rs` `signing_message`가 만들고 `sec-client` `OwnerKeys::sign_migration_certificate`가 서명. 본문 형식 `qdrant-sec-migrate/certificate/v2`(version 2)는 원본 계보의 `dropped.plain_fields` 뒤에 `u8 trust_basis`(1 `legacy_decryption`, 2 `owner_attested_plaintext`), `option<digest32> plaintext_digest`, `bool source_rechecked`를 넣는다(MIGRATION §2.5). `plaintext_digest`는 평문 export를 domain 없는 nested canonical로 쓴 바이트(`u8 4, str format, str crypto_collection_id, option<checkpoint>, list<record>`, record는 id 오름차순)의 SHA-256(첫 태그 `4`가 구분자) |
| `BLIND_INDEX` | `qdrant-sec/v2/blind-index` | 예약. v2 blind index는 구현되지 않음 |

같은 domain을 두 구조가 공유하는 경우는 다음 다섯이며, 모두 첫 필드의 하위 태그나 고정 구조로 구분된다:
`RECORD_WRITE`(write 본문은 `list`로 시작, delete 본문은 `u8 0xD0`), `PRIVATE_COMMIT`(binding은 `str tenant`로
시작, writeback digest는 `u8 0xB0`), `SESSION_GRANT_SIGNATURE`(서명 메시지는 `digest32`만, signed grant digest는
`digest32 ‖ str key_id ‖ u8 alg ‖ bytes sig`), `CHECKPOINT_AAD`(첫 `u8` kind 1/2), `RECOVERY_APPROVAL`(grant 종류
태그가 본문 안에 있음).

## 3. digest 정의

| 값 | 정의 |
| --- | --- |
| `policy_digest` | `SHA256(POLICY; u8 profile, u32 dimension, u8 distance, option<digest32> context_digest, str key_id, u64 key_epoch, Limits(u32 ×13), u8 result_privacy, u8 payload_protection, list<(str path, u8 kind)> public_fields, option<CkksProfileRef>, option<PrivateIndexParams>)` |
| `manifest_digest` | `SHA256(MANIFEST; u32 schema_version, str tenant_id, uuid collection_id, uuid incarnation_id, str display_name, <policy 필드 전부, 위와 같은 순서>, list<SigningKeyRef> owner_signing_keys, AuthorityRef)` |
| `Limits` | `max_record_bytes, max_batch_records, max_request_bytes, max_response_bytes, max_ciphertext_bytes, max_public_context_bytes, max_eval_key_bytes, max_top_k, ckks_scan_batch, private_window_paths, private_rounds, private_writeback_bytes, max_stash_blocks` 순서의 u32 |
| `CkksProfileRef` | `str profile_name, digest32 context_digest, u8 packing(1 = OneVectorPerCiphertext), bool result_mask, bool trusted_plaintext_ingest` |
| `PrivateIndexParams` | `u32 m, ef_construction, ef_search, max_layers, fixed_neighbor_slots; OramParams hnsw(u32 tree_height, bucket_size, block_size_bytes); OramParams result; u32 capacity; SearchBudget(u32 upper_rounds, base_rounds, paths_per_round, result_rounds, result_paths_per_round, fixed_result_k)` |
| `SigningKeyRef` | `str key_id, u8 alg, bytes public_key` |
| head digest | `SHA256(STATE_HEAD; uuid collection, uuid incarnation, digest32 manifest_digest, u64 data_generation, u64 access_revision, root_set, option<digest32> client_checkpoint_commitment, option<digest32> last_request_digest)` |
| `request_digest` | `SHA256(REQUEST; u8 op, str tenant, uuid collection, str request_id, fixed16 request_nonce, option<u64> expected_revision, digest32 policy_digest, u64 expires_at_unix_ms, digest32 body_digest)` |
| write `body_digest` | `SHA256(RECORD_WRITE; list<record>)`, record = `str logical_id, option<list<f32>> vector, option<list<(str path, str plaintext)>> protected, list<(str, PublicValue)> public, option<(digest32 context, bytes ct)> ckks, option<(u32 version, str key_id, u64 key_epoch, u32 writer_epoch, bytes nonce, bytes ct)> client_payload, option<(str key_id, u8 alg, bytes sig)> signature` |
| write `body_digest` v2 | 레코드 중 하나라도 `owner_version`이 있으면 `SHA256(RECORD_WRITE_V2; list<record>)`, record = `str logical_id, option<u64> owner_version` 뒤에 위 record와 같은 필드. 없으면 위의 v1 그대로 |
| delete `body_digest` | `SHA256(RECORD_WRITE; u8 0xD0, list<str logical_id>)` |
| receipt digest | `SHA256(RECEIPT; str tenant, uuid collection, uuid incarnation, str request_id, digest32 request_digest, u8 operation, u8 status, u64 data_generation, u64 access_revision, root_set, option<digest32> checkpoint_commitment, u64 committed_at_unix_ms)` |
| `window_digest` | `SHA256(READ_WINDOW; uuid collection, uuid session, u32 seq, str index, list<u64> leaves)` — recovery 세션의 window도 **원래 세션 id**로 계산한다(클라이언트 `sec-private-index`와 `sec-state` `plan_window`가 같음). `sec-policy`는 window digest를 계산하지 않는다 |
| `read_transcript_digest` | `SHA256(READ_TRANSCRIPT; list<digest32 window_digest>)` |
| private commit 요청 digest | `PrivateCommitBinding::canonical_digest()` = `SHA256(PRIVATE_COMMIT; str tenant, uuid collection, uuid incarnation, str request_id, uuid session, SessionKind, u64 lease_generation, u64 fence, u64 old_access_revision, old_root_set, u64 new_access_revision, u64 new_data_generation, new_root_set, digest32 read_transcript_digest, digest32 writeback_digest, digest32 checkpoint_commitment, option<digest32> recovery_grant_digest)`. 멱등 키, receipt `request_digest`, 새 head `last_request_digest`에 공통 사용 |
| `writeback_digest` | `SHA256(PRIVATE_COMMIT; u8 0xB0, list<(str index, u64 bucket_id, digest32 SHA256(ciphertext))>)`, (index, bucket_id) 오름차순 |
| session grant digest | `SHA256(RECOVERY_APPROVAL; uuid session, uuid collection, uuid incarnation, SessionKind, u64 lease_generation, u64 fence, u64 baseline_revision, baseline_roots, u64 expires_at_unix_ms, list<(u32 seq, str index, digest32 window_digest)> recorded_windows, option<digest32> original_commit_digest)` |
| `recovery_grant_digest` | `SHA256(SESSION_GRANT_SIGNATURE; digest32 grant_digest, str sig.key_id, u8 sig.alg, bytes sig.bytes)` (`sign.rs` `signed_session_grant_digest`) |
| export item digest | 레코드: `SHA256(EXPORT_ITEM; u8 1, str logical_id, u64 version_revision, list<(str path, PublicValue)> public, option<list<u32 f32-bits>> vector, option<list<(str path, envelope)>> sealed, option<list<(str path, str)>> protected, option<(digest32 context, bytes ct)> ckks, option<envelope> client_payload, option<(str key_id, u8 alg, bytes sig)> signature)`, envelope = `u32 version, str key_id, u64 key_epoch, u32 writer_epoch, bytes nonce, bytes ct`. owner record version이 있는 레코드는 하위 태그 `u8 3`이고 `u64 version_revision` 뒤에 `u64 owner_version`이 온다(나머지 같음). bucket: `SHA256(EXPORT_ITEM; u8 2, str index, u64 bucket_id, u64 write_revision, bytes ciphertext)`. 모두 base64가 아닌 원 바이트 |
| export `content_digest` | `SHA256(EXPORT_MANIFEST; str "export-content", list<digest32 item_digest>)`(export 순서). 서비스가 계산해 export 매니페스트에 서명하고, SDK의 `create_export`가 모든 item에서 다시 계산해 비교한다(`crates/sec-client/src/verify.rs` `verify_export_content`, 불일치 `INTEGRITY_VIOLATION`) |
| public filter digest | `SHA256(PUBLIC_FILTER; option<filter>)`, filter = `u8 1 ‖ list<filter>`(And) \| `u8 2 ‖ list<filter>`(Or) \| `u8 3 ‖ filter`(Not) \| `u8 4 ‖ str path ‖ PublicValue`(Match) \| `u8 5 ‖ str path ‖ option<u64 f64-bits> gte ‖ option<u64 f64-bits> lte`(Range) |
| export manifest digest | `SHA256(EXPORT_MANIFEST; uuid export_id, str tenant, uuid collection, uuid incarnation, u8 profile, digest32 manifest_digest, digest32 policy_digest, u64 data_generation, u64 access_revision, root_set, str key_id, u64 key_epoch, option<digest32> context_digest, option<digest32> checkpoint_commitment, u64 item_count, digest32 content_digest, u64 created_at_unix_ms)` |
| checkpoint commitment | `SHA256(CHECKPOINT; bytes checkpoint_file)` |
| projection point id | `SHA256(PROJECTION_POINT/2; str tenant, uuid collection, uuid incarnation, str logical_id)[0..16]`, 그 뒤 RFC 9562 version 8(`b[6] = b[6]&0x0f \| 0x80`)과 variant(`b[8] = b[8]&0x3f \| 0x80`) 비트 설정 |
| projection 이름 | `secp_<tag>_<collection uuid simple>_g<generation>`, `tag` = `SHA256(PROJECTION_NAME; str tenant)`의 앞 8바이트 소문자 hex(16자) (`GenerationName`) |
| compat namespace | `t<hex(SHA256(COMPAT_NAMESPACE; str tenant)[0..8])>_`(18자), Qdrant 이름 = namespace ‖ 호출자가 쓴 이름 |

## 4. Ed25519 서명 메시지

정의: `crates/sec-crypto/src/sign.rs`. `Signature = { key_id, alg = ed25519, bytes(64) }`. 검증은 서명의
`key_id`·`alg`가 키 참조와 정확히 같아야 하고, 실패는 모두 `SIGNATURE_INVALID`다(`verify_message`).
서명 메시지는 두 형태다:

- **digest 감싸기**: `canonical(<X>_SIGNATURE; digest32 d)` — 메시지 길이가 고정(4 + len(domain) + 32)이다.
- **직접 메시지**: 레코드, CKKS 질의, private open·abandon은 서명 domain의 canonical 메시지 자체에 서명한다.

| 메시지 | 서명 입력 | 서명 주체 |
| --- | --- | --- |
| manifest | `canonical(MANIFEST_SIGNATURE; manifest_digest)` | client 키 프로파일: owner 키 중 하나(`verify_with_any`), 관리형: service authority(`verify_signed_manifest`). 서비스는 service 키를 설정 값에 고정 |
| state head | `canonical(STATE_HEAD_SIGNATURE; head_digest)` | 레코드 쓰기 head(private 이외 모든 프로파일, owner authority인 `client_ckks_storage` 포함): 서비스(`sec-state` `plan_write`의 `ReceiptSigner::sign_head`). private commit head: owner(`plan_commit`이 세션 `owner_key_id` 키로 검증). genesis head: 생성자가 제출하며 `verify_head_authority`는 Service authority일 때만 서명을 검증한다 |
| record | `canonical(RECORD_SIGNATURE; str tenant, uuid collection, uuid incarnation, str logical_id, option<(digest32 context_digest, digest32 SHA256(ckks ct))>, option<(u32 version, str key_id, u64 key_epoch, u32 writer_epoch, bytes nonce, digest32 SHA256(payload ct))>, list<(str, PublicValue)> public)` | owner (`trusted_ckks` client 암호문 ingest). 레코드의 `signature` 필드는 메시지에 없다 |
| record v2 | `canonical(RECORD_SIGNATURE_V2; str tenant, uuid collection, uuid incarnation, str logical_id, u64 owner_version, …)`, `…`는 record v1의 logical_id 뒤와 같음 | owner (`client_ckks_storage`는 v2만 받는다. 관리형·`trusted_ckks` 레코드에 `owner_version`이 있으면 `INVALID_ARGUMENT`). 서비스는 쓰기에서, SDK는 `records:get`·export 읽기에서 검증한다(`sec_crypto::sign::verify_record_view`). 저장소 codec은 version 있는 레코드를 format byte 2(끝에 `u64 owner_version`)로 쓰고 format 1도 읽는다 |
| CKKS query | `canonical(CKKS_QUERY/2; str tenant, uuid collection, uuid incarnation, str request_id, digest32 context_digest, digest32 SHA256(query ct), option<u64> revision, u32 limit, digest32 public_filter_digest, bool with_public, u64 expires_at_unix_ms)` | owner. 검증자는 암호문 digest와 filter digest를 요청에서 다시 계산한다. 만료 + skew가 지났거나 `now + max_request_ttl + skew`보다 늦으면 `INVALID_ARGUMENT`. 서비스는 같은 request id를 만료까지 한 번만 받는다(DB에 예약, SECURITY_MODEL §4) |
| private open | `canonical(PRIVATE_OPEN; str tenant, uuid collection, uuid incarnation, str request_id, SessionKind, u64 ttl_ms, u64 baseline_revision, u64 expires_at_unix_ms)`, SessionKind = `u8 1`(genesis) \| `u8 2`(search) \| `u8 3 ‖ uuid original_session`(recovery) | owner(`owner_key_id`, 매니페스트 owner 키). 서버는 `baseline_revision == head.access_revision`(`STALE_REVISION`)과 만료 창(`INVALID_ARGUMENT`)을 요구하고, 메시지 sha256(`private_open_request_digest`)을 만료까지 기록해 세션 하나에만 쓴다(`REPLAY_CONFLICT`) |
| private abandon | `canonical(PRIVATE_ABANDON; str tenant, uuid collection, uuid incarnation, str request_id, u64 baseline_revision, u64 expires_at_unix_ms)` | owner(매니페스트 owner 키 중 하나). 만료 창과 일회성(`private_abandon_request_digest`)은 open과 같다 |
| private commit | `canonical(PRIVATE_COMMIT_SIGNATURE; binding_digest)` | owner (매니페스트 owner 키 중 세션 open 때 지정한 `owner_key_id`) |
| session grant | `canonical(SESSION_GRANT_SIGNATURE; grant_digest)` | service authority |
| receipt | `canonical(RECEIPT_SIGNATURE; receipt_digest)` | service authority (`sec-state`의 `ReceiptSigner`) |
| export manifest | `canonical(EXPORT_MANIFEST_SIGNATURE; export_manifest_digest)` | service authority. import는 설정된 export authority 목록으로 검증 |

`REQUEST_SIGNATURE`는 예약만 돼 있고 일반 요청은 서명하지 않는다(인증은 bearer token, `crates/sec-service/src/auth.rs`).

## 5. AEAD

정의: `crates/sec-crypto/src/aead.rs`. 출력은 `ct || tag(16)`, nonce는 별도로 운반한다. 단일 평문 상한 64 MiB
(`MAX_PLAINTEXT_LEN`), 그 위에 매니페스트 한도가 적용된다. 키는 `Zeroizing<[u8;32]>`, 복호 버퍼도 zeroize된다.
인증 실패는 `INTEGRITY_VIOLATION`이며 오류에 입력 바이트가 들어가지 않는다.

### 5.1 nonce 배치

| 종류 | 12바이트 nonce | 유일성 근거 |
| --- | --- | --- |
| 관리형 (서비스 keyring, envelope v3) | `u32be(writer_epoch) ‖ u64be(counter)` (`nonce.rs` `managed_nonce`, `sec-service` `keyring.rs`) | writer epoch는 `(key_id, key_epoch)`별 DB 단조 할당(≥ 1), counter는 DB에 예약된 `[next, end)` lease에서만. DB 복원·외부 writer·실행 중 rollback은 nonce floor와 high water로 감지해 쓰기를 멈춘다(`RECOVERY.md` §8). 하위 키도 writer epoch마다 다름. 총 사용량 `(key_id, key_epoch)`당 기본 `2^32`(`DEFAULT_MANAGED_KEY_LIMIT`) |
| 클라이언트 random (`ClientNonceBudget::seal_random`, `aead::seal_random`) | OS CSPRNG 96bit | 키 epoch당 `HARD_LIMIT = 2^32 − 1`회. 카운터는 직렬화돼 checkpoint에 저장 |
| ORAM bucket·checkpoint | `ChaCha20Rng(HKDF(op_seed; OpSeed(purpose)))`의 12바이트 (`rng.rs` `nonce`) | `op_seed`는 operation마다 OS RNG 32B. purpose별 독립 stream(`writeback-nonces/hnsw`, `writeback-nonces/result`, `checkpoint-nonce`). 같은 operation 재실행은 같은 (키, nonce, AAD, 평문)을 재생성. 사용량은 각 키의 `ClientNonceBudget`에 계상 |
| journal | OS CSPRNG 96bit | operation별 하위 키로 소수 회만 사용 |

### 5.2 envelope AAD

정의: `crates/sec-crypto/src/envelope.rs`.

```text
AAD v2 = canonical(ENVELOPE_AAD;
           u32 version (= 2), u8 profile, uuid collection_id, uuid incarnation_id,
           object, str key_id, u64 key_epoch, u32 writer_epoch,
           option<digest32> context_digest, u32 plaintext_len)
AAD v3 = canonical(ENVELOPE_AAD;
           u32 version (= 3), str tenant_id, u8 profile, uuid collection_id, …v2와 같음…)
object = u8 1 ‖ str logical_id ‖ option<str field_path>                (Logical)
       | u8 2 ‖ str index_name ‖ u64 bucket_id ‖ u64 write_revision    (Bucket)
```

- **v3(tenant 결합)**: 서비스의 관리형 보호 필드는 v3로 seal되고 하위 키도 tenant를 묶어 유도한다(§6). 열 때
  v3는 요청 tenant와 같아야 하며, tenant 결합 이전에 쓰인 v2 관리형 envelope은 읽기만 허용한다
  (`SealedEnvelope::from_wire_tenant`). 클라이언트 키 envelope과 bucket은 v2 그대로다.
- `writer_epoch`는 관리형만 ≥ 1, 클라이언트 키 envelope과 bucket은 0. `sec-policy`는 client payload envelope이
  매니페스트의 key id·epoch와 `writer_epoch = 0`을 쓰는지 확인한다(`crates/sec-policy/src/records.rs`).
- AEAD tag 길이가 고정이므로 `plaintext_len`이 암호문 길이를 결정한다. 열 때 `ciphertext.len() == plaintext_len + 16`과
  상한을 decode 전·후에 모두 확인한다(스펙 §18). Qdrant offset은 AAD에 넣지 않는다.
- `open_expecting`은 바인딩이 기대값과 다르면 키를 쓰기 전에 `CONTEXT_MISMATCH`.
- wire 형식 `SealedEnvelopeWire`는 `{version, key_id, key_epoch, writer_epoch, nonce, ciphertext}`만 운반하고,
  profile·collection·incarnation·object·context는 수신 측이 문맥에서 채운다(`from_wire`).
- 저장 형식: `canonical(ENVELOPE; <AAD의 헤더 필드들(plaintext_len 제외)>, fixed12 nonce, u32 plaintext_len,
  bytes ct‖tag)`. 디코더는 전체 크기(헤더 상한 1024B + 평문 상한 + 16)를 먼저 검사한다.

### 5.3 ORAM bucket

```text
bucket 평문  = "QSB2" ‖ u32be Z ‖ u32be B ‖ Z × slot
slot         = u32be block_id (0xFFFF_FFFF = 빈 칸) ‖ u32be leaf ‖ data[B]   // 빈 칸은 leaf = 0, data = 0
평문 길이    = 12 + Z·(8 + B)
bucket 암호문 = nonce(12) ‖ AES-256-GCM(평문) ‖ tag(16)        // 정확히 28 + 12 + Z·(8 + B) 바이트
AAD          = envelope AAD (profile, collection, incarnation,
                 object = Bucket{index, bucket_id, write_revision},
                 key_id, key_epoch, writer_epoch = 0, context_digest = None, plaintext_len)
키           = HKDF(owner private-index master; purpose = OramBucket(index))
```

정의: `crates/sec-crypto/src/envelope.rs`(`BucketAad`, `seal_bucket`, `open_bucket`),
`crates/sec-private-index/src/bucket.rs`, `codec.rs`. 크기가 정확히 맞지 않으면 열기 전에 거부한다. 실제 블록과 dummy는
같은 경로·크기다.

### 5.4 checkpoint와 journal (클라이언트 로컬)

```text
checkpoint header = canonical(CHECKPOINT_AAD; u8 1, u32 version(=1), uuid collection, uuid incarnation,
                              digest32 manifest_digest, str key_id, u64 key_epoch, u64 access_revision)
checkpoint file   = u32be(len(header)) ‖ header ‖ nonce(12) ‖ AES-256-GCM(평문, AAD = header) ‖ tag
checkpoint key    = HKDF(master; purpose = Checkpoint)
commitment        = SHA256(CHECKPOINT; bytes file)

journal header    = canonical(CHECKPOINT_AAD; u8 2, u32 version(=1), uuid collection, uuid incarnation,
                              digest32 manifest_digest, str request_id)
journal key       = HKDF-SHA256(ikm = HKDF(master; purpose = Journal), info = journal header)
journal file      = u32be(len(header)) ‖ header ‖ nonce(12) ‖ AES-256-GCM(JSON, AAD = header) ‖ tag
```

checkpoint 평문은 position map 2개, stash 2개(각각 `max_stash_blocks`까지 패딩), entry node, root, revision,
세 `ClientNonceBudget`(HNSW bucket 키, 결과 bucket 키, checkpoint 키)을 담는다(`checkpoint.rs`, `journal.rs`).

## 6. HKDF

정의: `crates/sec-crypto/src/kdf.rs`. `HKDF-SHA256(IKM = master, salt = 빈 문자열, info, L)`.

```text
info = canonical(KDF; str purpose_label, uuid collection_id, uuid incarnation_id,
                      str key_id, u64 key_epoch, bytes extra)
tenant 결합 (관리형 AEAD, envelope v3):
info = canonical(KDF; str purpose_label ‖ "/tenant", str tenant_id, uuid collection_id,
                      uuid incarnation_id, str key_id, u64 key_epoch, bytes extra)
```

서비스의 관리형 하위 키는 `KdfContext::with_tenant`로 유도한다(`crates/sec-service/src/keyring.rs`). label이 달라
tenant 없는 유도와 충돌하지 않는다. `sec-crypto`의 `ManagedAead`(`nonce.rs`)는 v2·tenant 없는 유도를 쓰는
시험 전용 참조 모델(`#[cfg(test)]`)이고 출하되는 코드에는 없다. 관리형 열기 경로는 envelope v3만 받는다.

purpose는 닫힌 열거형 `KdfPurpose`라 호출자가 binding 필드를 빠뜨리거나 임의 label을 만들 수 없다.

| `KdfPurpose` | label | extra | IKM | 사용처 |
| --- | --- | --- | --- | --- |
| `OramBucket(index)` | `oram-bucket` | index 이름 UTF-8 (`hnsw`, `result`) | owner private-index master | bucket AEAD 키 (`crates/sec-private-index/src/keys.rs`) |
| `Checkpoint` | `checkpoint` | 빈 값 | owner private-index master | checkpoint AEAD 키 |
| `Journal` | `journal` | 빈 값 | owner private-index master | journal 상위 비밀(위 §5.4의 두 단계 유도) |
| `ClientPayload` | `client-payload` | 빈 값 | owner payload master | client payload AEAD 키(SDK가 사용) |
| `ManagedAead{writer_epoch}` | `managed-aead` (서비스는 `.with_tenant`로 `managed-aead/tenant`) | `u32be(writer_epoch)` | 관리형 master | 관리형 하위 키 (서비스 `keyring.rs`; `nonce.rs`의 `ManagedAead`는 tenant 없는 v2 시험 전용 모델) |
| `OpSeed(sub)` | `op-seed` | sub-purpose 바이트 | 32B `op_seed` | ChaCha20 seed (`rng.rs`): `access/hnsw`, `access/result`, `writeback-nonces/hnsw`, `writeback-nonces/result`, `checkpoint-nonce`, `genesis-leaves/hnsw`, `genesis-leaves/result`, `hnsw-build` |

`collection_id, incarnation_id, key_id, key_epoch`는 private index에서 매니페스트 값이다(`keys.rs` `kdf_context`).
incarnation 결합 때문에 새 incarnation은 하위 키를 재사용하지 않는다.

## 7. ORAM 트리 Merkle

정의: `crates/sec-crypto/src/merkle.rs`. 각 bucket이 Merkle 노드다.

```text
bucket id     : 힙 번호, root = 0, 자식(p) = 2p+1, 2p+2. 높이 h: 잎 2^h개, bucket 2^(h+1) − 1개 (h ≤ 48)
path(leaf)    : [(2^l − 1) + (leaf >> (h − l)) for l in 0..=h]   (root부터)
node_hash(b)  = SHA256(canonical(ORAM_NODE; str index, u64 bucket_id, u64 write_revision,
                                 digest32 SHA256(bucket ciphertext), digest32 left, digest32 right))
               잎 레벨 bucket의 left = right = 0^32
root          = node_hash(0)
```

- read window 응답 = 요청 leaf들의 path 합집합 bucket(id 오름차순) + frontier(합집합 bucket의 자식 중 합집합에 없는
  것의 `(bucket_id, node_hash)`, id 오름차순).
- `verify_window`: leaf 범위 → bucket id 목록이 기대 합집합과 정확히 같음(추가·누락·중복·순서) → frontier id 목록이
  정확히 같음 → 큰 id부터 node hash를 계산해 root를 재계산 → 신뢰 root와 비교. 사유는 정적 문자열.
- `recompute_root_with_updates`: commit 측(서버·클라이언트)이 새 bucket 내용과 건드리지 않은 형제의 저장 hash로 새 root와
  쓴 bucket들의 node hash를 계산한다. genesis는 `full_tree`. 서버는 bucket version마다 `node_hash`를 저장한다.
- 모든 writeback bucket의 `write_revision = new_access_revision = old + 1`이며 이 값은 node hash와 bucket AAD 양쪽에
  들어간다.

## 8. CKKS 프로파일

정의: `crates/sec-ckks/src/profile.rs`(Rust 표), `workers/openfhe-ckks/src/engine.cpp`(실제 파라미터 설정과 검증).
두 표는 서로를 반영해야 하며, worker의 자기 보고 `ContextInfo`는 이 표의 한 행과 일치하고 digest가 재계산과
같을 때만 받아들인다.

| 이름 | ring dim N | slots (= 최대 차원) | multDepth | scale / first mod | key switching | 보안 |
| --- | --- | --- | --- | --- | --- | --- |
| `ckks-v2-n16384-d2-s50` | 16384 | 8192 | 2 | 50 / 60 bit | HYBRID | `HEStd_128_classic` |
| `ckks-v2-n8192-d2-s50` | 8192 | 4096 | 2 | 50 / 60 bit | **BV** | `HEStd_128_classic` |

공통 설정: CKKS-RNS, `FLEXIBLEAUTO` scaling, batch size = N/2, uniform ternary 비밀 키, `PKE·KEYSWITCH·LEVELEDSHE·
ADVANCEDSHE` 활성화, 키 생성은 `KeyGen`, `EvalMultKeyGen`, `EvalSumKeyGen`.

- **깊이 2의 이유**: 내적(`EvalInnerProduct`의 곱 1회) + 결과 mask(one-hot plaintext 곱 1회). mask는 `result_mask`가
  켜졌을 때 비결과 slot이 복호 출력에 나오지 않게 한다(스펙 §12.3). modulus chain = 60bit 1개 + 50bit 2개.
- **BV vs HYBRID**: N=8192에서 HYBRID는 보조 modulus P 때문에 log2(QP) ≈ 280bit가 되어 128-bit classic 상한 218bit를
  넘고 OpenFHE가 생성을 거부한다. 그래서 N=8192는 보조 modulus가 없는 BV(log2 Q ≈ 161bit)를 쓴다. N=16384는 상한이
  넉넉해 HYBRID를 쓴다.
- **보안 수준 검증**: worker는 키를 읽을 때(그리고 keygen 직후) deserialize된 context에서 CKKS-RNS, ring dim,
  `GetStdLevel() == HEStd_128_classic`, FLEXIBLEAUTO, key switching 종류, 비밀 키 분포, batch size, tower 수
  (= multDepth + 1)와 각 modulus 크기를 확인하고, 자기 보고와 별개로 실제 log2(Q)(BV) 또는 log2(QP)(HYBRID)를
  OpenFHE HE 표준 표 `StdLatticeParm::FindMaxQ(HEStd_ternary, HEStd_128_classic, N)`와 비교한다. 하나라도 다르면
  시작하지 않는다. 비밀 키 모드에서는 시작 시 암호화 → `ScoreBatch` 회로 → 복호 자체 시험을 한다.
- **packing**: 한 암호문에 벡터 하나(`OneVectorPerCiphertext`), sparse packing `slots = max(2, 2^ceil(log2 dim))`.
  점수 = `EvalInnerProduct(query, record, slots)` → (mask) → 복호 → slot 0. 입력 벡터는 길이 1..=slots, 모두 유한,
  L2 norm ≤ 16(`MAX_VECTOR_NORM`; |score| ≤ 256으로 마지막 60bit modulus에서 scale 2^50 복호 범위 유지).
  `ScoreBatch`는 같은 context·key tag의 fresh 암호문(level 0, noise degree 1, fresh scaling factor)만 받는다.
- **metric**: 1 = dot, 2 = cosine(정규화 입력 전제의 내적). Euclid·Manhattan은 `Distance` 열거형에 없다.
- 레거시 `ckks-128-n16384-d4-scale50`은 표에 없으며 받아들이지 않는다(`profile.rs` 시험).

### 8.1 context digest

```text
context_digest = SHA256(canonical(CKKS_CONTEXT; str profile_name,
                                  digest32 SHA256(crypto_context bytes),
                                  digest32 SHA256(public_key bytes)))
query_digest   = SHA256(query ciphertext bytes)
```

`crypto_context`·`public_key`는 OpenFHE BINARY 직렬화 바이트(`ExportPublic` 응답, 키 디렉터리의
`crypto_context.bin`, `public_key.bin`). 서비스는 `OpenFheWorkerBackend::connect`에서 이를 재계산해 worker 보고값과
비교하고 설정된 digest에 고정한다. 매니페스트의 `context_digest`는 `CkksProfileRef.context_digest`와 같아야 한다
(`SecurityManifest::validate`). 평가 키(eval mult/sum)는 digest에 포함되지 않는다(§10).

`client_ckks_storage`의 context digest는 같은 식으로 owner의 클라이언트 context(`ClientCkksContext`, 키 디렉터리의
`crypto_context.bin`·`public_key.bin`)에서 SDK가 계산한다. 서비스는 이 digest가 설정된 서비스 context digest와 같으면
거부한다(SECURITY_MODEL §2.3).

### 8.2 측정값

CKKS 구현 보고서(`sec-ckks`·worker 구현자 보고)와 `workers/openfhe-ckks/README.md`의 측정. x86_64, OpenFHE
`WITH_OPENMP=OFF`, 단일 스레드. 스펙 §22의 최초 목표는 정규화 cosine 고정 corpus에서 최대 절대 오차 ≤ `1e-4`이며
`crates/sec-ckks/tests/real_openfhe.rs`가 이 한도(`MAX_ABS_ERROR = 1e-4`)로 시험한다.

| 항목 | n8192 | n16384 |
| --- | --- | --- |
| 최대 절대 오차 (보고서) | dim 8 ≈ 2.9e-9, dim 128 ≈ 4e-8, dim 768 ≈ 5.4e-7 | dim 768 ≈ 7e-11 |
| 최대 절대 오차 (README, dim 768, mask) | ≈ 4e-7 | ≈ 6e-11 |
| keygen | ≈ 0.2 s | ≈ 0.5 s |
| worker 시작 + handshake + 검증 | ≈ 0.2 s | ≈ 0.43 s |
| `ScoreBatch` 1건 (dim 768, mask, README) | ≈ 25 ms | ≈ 75 ms |
| 공개 키 / 암호문 1개 | 394 KB / 394 KB | 787 KB / 788 KB |
| eval mult / eval sum 키 | 1.2 MB / 21 MB | 2.6 MB / 50 MB |
| worker 최대 RSS (16개 배치) | ≈ 77 MB | ≈ 168 MB |

보고서의 추가 값(프로파일 표기 없음): 벡터 81개 암호화 ≈ 0.45 s, 레코드 80개 점수 계산(dim 8/128/768)
1.2/1.7/1.9 s, 같은 조건 전체 스캔 1.1/1.6/1.9 s. 순위: 80벡터 corpus(near-tie·중복 포함)에서 전체 스캔 결과는 CKKS
점수의 독립 top-k와 일치했고, 평문 top-10과의 차이는 평문 점수 차 ≈ 1e-12 이하인 near-tie 간 교환뿐이었다(보고만,
실패 아님; 스펙 §22). 이 값은 수학적 전 입력 보장이 아니라 해당 corpus의 결과다.

## 9. CKKS worker frame 프로토콜 v1

정의: `crates/sec-ckks/src/protocol.rs`, `workers/openfhe-ckks/src/protocol.hpp`, 상세는 `workers/openfhe-ckks/README.md`.

```text
frame    := u32be(len) ‖ payload                 (len ≤ --max-frame-bytes, 기본 64 MiB, 상한 1 GiB)
request  := canonical(CKKS_WORKER_FRAME; u8 msg_type, fields...)
response := canonical(CKKS_WORKER_FRAME; u8 msg_type(echo), u8 status,
                      status 0: fields... | status 1: u16be error_code)
```

| type | 요청 | 성공 응답 |
| --- | --- | --- |
| 1 Hello | `u32 protocol_version (= 1)` | `u32 protocol_version, str build_id, str openfhe_version("1.6.1+<commit>")` |
| 2 ContextInfo | - | `digest32 context_digest, str profile_name, u32 ring_dim, u32 slots, u32 mult_depth, u32 scale_bits, u32 security_level_bits, bool has_secret_key` |
| 3 ExportPublic | - | `bytes crypto_context, bytes public_key` |
| 4 Encrypt | `list<list<f64>> vectors` | `list<bytes> ciphertexts` |
| 5 ScoreBatch | `str operation_id, digest32 query_digest, digest32 context_digest, u64 revision, u8 metric, u32 expected_count, bool result_mask, bytes query_ct, list<bytes> record_cts` | `list<f64> scores` |
| 6 Shutdown | - | - (응답 후 종료) |

- worker 검사: `plan.context_digest == 로드한 context`, `SHA256(query_ct) == query_digest`,
  `len(record_cts) == expected_count`(1..=4096, `MAX_BATCH`), metric ∈ {1, 2}, 암호문 신선도·모양. `operation_id`와
  `revision`은 전달·binding되지만 worker가 의미 검증하지는 않는다(서비스가 검증).
- 오류 코드(u16): 1 malformed frame, 2 unsupported message, 3 protocol version, 4 frame too large, 5 context mismatch,
  6 query digest mismatch, 7 count mismatch, 8 invalid vector, 9 invalid ciphertext, 10 not permitted(public-only),
  11 eval failed, 12 non-finite result, 13 limit exceeded, 14 internal, 15 unsupported metric. Rust에서
  `WorkerErrorCode::to_sec_error`가 정적 메시지의 `SecError`로 바꾸고, 1·2·3·4·14와 알 수 없는 코드는 worker를
  폐기한다(`poisons_worker`).
- frame 오류 응답의 type byte (`workers/openfhe-ckks/src/main.cpp`):
  - 요청 frame 길이가 한도를 넘으면 type 0 / code 4를 쓰고 종료한다(재동기화 불가).
  - payload 버퍼 할당 실패는 type 0 / code 13을 쓰고 종료한다.
  - 디코드 실패(malformed)는 code 1이다. type byte를 읽을 수 있으면 그 값을 echo하고, 아니면 0이다.
  - 응답이 한도를 넘으면 그 응답의 type byte와 code 13으로 바꾼다.
- **임의 암호문 복호 명령은 없다.** 비밀 키·평가 키는 worker가 `--key-dir`에서 읽고 서비스 프로세스로 보내지 않는다.
  `--public-only`는 `ScoreBatch`를 거부한다. 이 성질의 실제 범위는 `docs/SECURITY_MODEL.md` §2.6.
- 설계 §6의 `LoadContext`(키를 frame으로 전달)는 구현하지 않았다. 키는 keygen이 만든 디렉터리에서만 읽는다.

## 10. 시험 vector와 재생성

| 위치 | 내용 | 검사 명령 | 재생성 |
| --- | --- | --- | --- |
| `crates/sec-protocol/testdata/v2-vectors.json` | canonical bytes(base64url)와 SHA-256: manifest, policy digest, state head, request digest, receipt, private commit, window digest, transcript digest, record 서명 메시지(`record_signature`), write/delete `body_digest`, manifest·state head·private commit 서명 메시지 | `cargo test -p sec-protocol --test vectors` | `SEC_REGENERATE_VECTORS=1 cargo test -p sec-protocol --test vectors` |
| `crates/sec-crypto/testdata/v2-crypto-vectors.json` | KDF info·키(purpose 6종), envelope AAD·bytes·ciphertext, bucket AAD·framed, Merkle node hash·높이 2 root, managed nonce, receipt·session grant 서명 메시지·서명·signed digest, record 서명 메시지·Ed25519 서명·공개키 | `cargo test -p sec-crypto --test v2_vectors` | `SEC_REGENERATE_VECTORS=1 cargo test -p sec-crypto --test v2_vectors` |
| `workers/openfhe-ckks/testdata/frame-fixtures.txt` | worker frame payload(요청·응답 각 6종 + 오류), SHA-256 KAT, `context_digest_example` | Rust: `cargo test -p sec-ckks protocol::tests`, C++: worker 빌드 디렉터리에서 `ctest` | `python3 -I tools/gen-frame-fixtures.py > workers/openfhe-ckks/testdata/frame-fixtures.txt`. 생성기는 표준 라이브러리(`struct`, `hashlib`)만 쓰는 독립 구현이며(Rust·C++ 코드를 쓰지 않음), 입력값은 `fixtures_test.cpp` 머리 주석과 같다. CI `core` 잡이 생성 결과와 저장된 파일이 바이트 단위로 같은지 `diff`로 확인한다 |
| `testdata/legacy/*.json` | 레거시 v1 test vector 원본 복사본(10개) | `cargo test -p sec-crypto --test legacy_vectors`(`legacy-vectors` 기능을 dev-dependency로 켜므로 별도 옵션은 필요 없다) | 재생성 금지(바이트 회귀 기준, 스펙 §20) |
| `tools/check-v2-vectors.py` | 위 두 JSON의 record 서명·body digest·서명 메시지 wrapper·managed nonce·tenant KDF info·record Ed25519 서명, 그리고 `sec-migrate` certificate 서명 메시지 digest를 Rust 코드 없이 다시 계산(독립 구현) | `python3 -I tools/check-v2-vectors.py`(CI `core` 잡, `cargo test -p sec-protocol --test vectors`도 python3가 있으면 실행). Ed25519는 `cryptography`가 없으면 건너뛴다 | - |
| `crates/sec-migrate/src/certificate.rs` 단위 시험 | migration certificate 서명 메시지의 SHA-256 고정(`signing_message_is_pinned`) | `cargo test -p sec-migrate --lib certificate` | - |
| `crates/sec-protocol/src/canonical.rs` 단위 시험 | 손으로 쓴 canonical 레이아웃, 엄격 디코더 | `cargo test -p sec-protocol` | - |
| `crates/sec-crypto/src/kdf.rs` 단위 시험 | RFC 5869 A.3(빈 salt·info) KAT, info 레이아웃 | `cargo test -p sec-crypto` | - |
| 실제 CKKS | keygen·encrypt·eval·decrypt, 오차 ≤ 1e-4, plan binding, 다른 키 집합 거부, public-only, garbage frame, n16384 | `SEC_OPENFHE_WORKER=<worker> SEC_REQUIRE_OPENFHE=1 cargo test -p sec-ckks --test real_openfhe` (선택: `SEC_OPENFHE_KEY_DIR`) | worker 빌드: `tools/build-openfhe-worker.sh --openfhe-prefix <prefix>`(실행 파일 SHA-256 출력 = pool pin 값). OpenFHE repo·tag·commit·CMake 옵션은 `deploy/lock.toml`에서 읽고, 빌드한 라이브러리·worker의 SHA-256을 `build-record.json`으로 남겨 lock의 기준 빌드 digest와 비교한다(`LOCK_STRICT=1`이면 불일치 시 실패) |
| worker 재현 빌드 | 정적 OpenFHE·worker의 SHA-256이 빌드 디렉터리와 무관하게 `deploy/lock.toml` `[openfhe.reference_build]`와 같다(prefix map, RUNPATH 없음). 예시 설정의 `worker_sha256`도 같은 값이다 | `LOCK_STRICT=1 tools/build-openfhe-worker.sh --openfhe-prefix <임의 디렉터리>`(lock의 `toolchain`과 같은 g++·cmake), 또는 `docker build -f deploy/docker/Dockerfile .`(build stage가 `LOCK_STRICT=1`) | 기준 빌드 digest는 OpenFHE commit·`cmake_flags`·toolchain이 바뀔 때만 갱신한다. 서로 다른 두 디렉터리에서 빌드해 같은 digest를 확인한 뒤 `[openfhe.reference_build]`와 `deploy/qdrant-sec.example.toml`을 함께 고치고 `python3 -I tools/lock.py check`로 확인한다 |

재생성 원칙: v2 vector는 의도한 프로토콜 변경에서만 재생성하며, 그런 변경은 새 domain 또는 schema version을
동반해야 한다(`crates/sec-protocol/tests/vectors.rs` 머리 주석).

## 11. 스펙·설계와의 차이

| 항목 | 기준 | 구현 | 이유 |
| --- | --- | --- | --- |
| N=8192 key switching | 설계 §13: 공통 파라미터 나열(기법 명시 없음), 스펙 §12.2: 실제 회로와 함께 고정 | n8192는 BV, n16384는 HYBRID | HYBRID는 N=8192에서 128-bit 상한을 넘어 OpenFHE가 거부(§8) |
| 키 전달 | 설계 §6: `LoadContext` frame으로 키 전달 | 키 디렉터리에서만 로드, `LoadContext` 없음 | 비밀 키가 서비스 프로세스를 거치지 않게 함(설계 §13과 일치) |
| packing | `CkksPacking::OneVectorPerCiphertext` 문서 주석(`crates/sec-protocol/src/manifest.rs`): `[0, dimension)` slot, 나머지 0 | sparse packing, slots = 2의 거듭제곱(최소 2) | `EvalInnerProduct`의 합산 폭을 2의 거듭제곱으로 고정 |
| 입력 범위 | 스펙 §12.2: 범위 초과 거부 | L2 norm ≤ 16, fresh level 0 암호문만 | 마지막 modulus에서 복호 범위 유지 |
| plan binding | 스펙 §12.3, ADR-0005: operation id·revision에 binding된 결과만 | worker는 context·query digest·개수·metric만 검증 | worker는 owner 키·DB revision을 모름. 서비스가 검증 |
| context digest 범위 | 스펙 §12.1: 파라미터·public context를 같은 digest로 검증 | crypto context + public key만 포함, 평가 키 미포함 | 평가 키 정합성은 worker 시작 자체 시험으로만 확인 |
| KDF 필드 순서 | 설계 §12.1은 index 이름을 key_id 앞에 표기 | 설계 §3 순서(purpose, collection, incarnation, key_id, key_epoch, extra=index) | 하나의 규칙으로 통일 |
| journal 키 | 설계 §3: HKDF info는 `KDF` domain의 닫힌 purpose | 2단계: `KdfPurpose::Journal` 뒤 info = journal header(`CHECKPOINT_AAD` domain)로 한 번 더 HKDF | operation별 키 분리 |
| domain 공유 | 설계 §2.1: 용도별 domain | 5개 domain을 두 구조가 공유(§2 끝) | 하위 태그·고정 구조로 구분되어 모호성은 없음 |
| 미사용 domain | - | `REQUEST_SIGNATURE`, `CKKS_EVAL_PLAN`, `BLIND_INDEX` 사용처 없음 | 예약(`MIGRATION_CERTIFICATE`는 이전 증명서가 사용, §2) |
| 프로파일별 바이트 한도 | 스펙 §12.2·§18: 실제 측정으로 프로파일별 고정 | 매니페스트 `Limits` 기본값은 프로파일과 무관한 공통값(암호문 4 MiB, public context 8 MiB, 평가 키 256 MiB) | 측정값(§8.2)보다 크므로 동작에는 문제가 없지만 프로파일별 고정은 아님 |
| supply-chain lock | 스펙 §12.1·§4.2·§14.1: OpenFHE commit·빌드 옵션·digest와 검증된 PostgreSQL image digest를 한 manifest에 | `deploy/lock.toml`(OpenFHE repo/tag/commit/CMake 옵션, 기준 빌드의 `libOPENFHE*`·worker SHA-256과 툴체인, Qdrant v1.20.2 checksum, `postgres:18@sha256:…` image digest). `tools/lock.py check`가 빌드 스크립트·`tools/dev/qdrant.sh`·CI image와의 어긋남을 CI에서 검사 | 기준 빌드 digest는 같은 툴체인(g++ 13.3.0, cmake 3.28.3)에서만 재현된다(빌드 경로와는 무관하다. §10 "worker 재현 빌드"). 다른 툴체인에서는 `build-record.json`을 기록하고 `LOCK_STRICT=1`을 쓰지 않는다 |
