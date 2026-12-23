# qdrant-sec v2 보안 모델

이 문서는 qdrant-sec v2가 **현재 구현된 코드 기준으로** 누구를 신뢰하고, 각 구성요소가 무엇을 알게 되며,
무엇을 막고 무엇을 막지 않는지를 정리한다. 근거의 우선순위는 구현된 crate 소스(`crates/*`,
`workers/openfhe-ckks`) → 설계 문서 `docs/design/v2-architecture.md`(이하 "설계") → 제품 스펙
`docs/spec/qdrant-sec-vnext-spec.md`(이하 "스펙 §N")이다. 암호 형식의 바이트 단위 정의는
`docs/CRYPTO_PROFILES.md`에 있다. 서비스 라우트는 docs/SPEC.md 참조.

모든 crate(`sec-service`, `sec-client`, `sec-migrate` 포함)가 구현돼 있다. 인증 토큰 처리
(`crates/sec-service/src/auth.rs`), 감사 로그(`audit.rs`), leakage sentinel 시험(`crates/sec-service/tests/leakage.rs`),
floor 파일(`nonce_floor.rs`)은 각 절에서 해당 소스를 근거로 든다.

## 1. 행위자와 신뢰 경계

| 행위자 | 보유 재료 | 신뢰 수준 |
| --- | --- | --- |
| owner / 클라이언트 (SDK, `sec-private-index`) | owner Ed25519 서명 키, private index master(32B), client payload AEAD 키, checkpoint·journal | 클라이언트 키 프로파일의 유일한 신뢰 기준. checkpoint가 최신 상태의 신뢰 기준점(trust root)이다 |
| qdrant-sec 서비스 (게이트웨이 프로세스) | service authority Ed25519 키, managed AEAD master, bearer token 표, DB·Qdrant 자격 증명, CKKS worker 실행 설정 | 관리형 프로파일(`managed_payload`, `trusted_ckks`)에서는 **완전 신뢰**. 클라이언트 키 프로파일에서는 가용성만 신뢰(무결성·기밀성은 클라이언트가 검증). 단 `client_ckks_storage`의 읽기 무결성은 클라이언트가 owner 키를 고정했거나(`SecClientBuilder::owner_key`) 기준점이 매니페스트를 고정했을 때만 운영자에 대해 성립한다(§2.3) |
| PostgreSQL (`sec-state`) | 매니페스트, head, 레코드 version(암호문·공개 필드), ORAM bucket version, read window 기록, nonce 할당, receipt | 저장소. crash consistency는 신뢰하지만 악의적 rollback·변조는 private 프로파일과 `client_ckks_storage`(레코드 단위, §2.3)에서만 클라이언트가 탐지한다(§4) |
| Qdrant v1.20.2 (`sec-qdrant-adapter`) | `managed_payload`의 공개 projection(공개 벡터·allowlist 공개 필드·논리 ID) | 파생 데이터. 원본이 아니며 보안 판단에 쓰지 않는다(스펙 §16) |
| CKKS worker (`workers/openfhe-ckks`) | CKKS 비밀 키·평가 키(`--key-dir`), 공개 context | `trusted_ckks`의 신뢰 복호자. private 프로파일은 worker를 만들거나 호출하지 않는다(스펙 §12.4) |
| 운영자 | 위 서비스 재료 전부, DB·Qdrant·worker 호스트 접근 | 관리형 프로파일에서는 서비스와 동일하게 신뢰. private 프로파일에서는 비신뢰(transcript 메타데이터와 가용성만 통제) |

경계 요약:

- 클라이언트 키 프로파일(`client_ckks_storage`, `private_ann_*`)의 매니페스트는 owner가 서명한다
  (`AuthorityRef::Owner`, `crates/sec-protocol/src/manifest.rs`의 `SecurityManifest::validate`).
  관리형 프로파일은 service authority가 서명한다(`AuthorityRef::Service`). 이 대응이 어긋나면 `POLICY_MISMATCH`.
- `sec-policy`의 `CollectionContext::verify`는 매니페스트 서명을 검증하고 service authority를 설정된(또는 retired)
  서비스 키에 고정한다(`crates/sec-policy/src/context.rs`). head 서명은 policy 단계에서 검증하지 않는다.
  저장 경계(`sec-state`, `crates/sec-state/src/logic.rs`)의 처리는 다음과 같다.
  - genesis head: `plan_create`가 `verify_head_authority`로 검증한다. 단 Service authority일 때만 서명을
    확인하고, Owner authority이면 서명을 확인하지 않는다.
  - 레코드 쓰기(private 이외 프로파일, `client_ckks_storage` 포함): 새 head는 외부에서 받지 않는다.
    `plan_write`가 저장소의 서비스 서명자(`ReceiptSigner::sign_head`)로 직접 서명한다.
  - private commit: owner가 서명한 새 head를 `plan_commit`이 세션의 `owner_key_id` 키로 검증한다.
- owner 서명은 인증을 대신하지 않는다(스펙 §11). 모든 요청은 먼저 principal(tenant + permission 집합)로
  인가된다(`crates/sec-policy/src/lib.rs` `validate`). 토큰 → principal 변환은 `crates/sec-service/src/auth.rs`가 한다(설정의 `sha256(token)` 표와
  상수 시간 비교).
- 한 private 컬렉션에는 **하나의 논리 checkpoint owner**만 있다(스펙 §13.2). 기기 간 checkpoint 동기화는 없다.
- 서비스와 저장소 사이 링크: PostgreSQL 연결은 `database.tls`(기본 `auto`)로 정한다. `auto`는 loopback 주소·Unix
  socket이 아니거나(`hostaddr`가 있으면 그 주소도 loopback이어야 한다) `sslmode=require`이면 TLS `verify_full`(인증서 체인과 호스트 이름 검증, 평문으로 떨어지지 않음)을
  쓰고, 사설 CA는 `database.ca_file`로 준다(`crates/sec-state/src/pg/tls.rs`, `config.rs` `database_connect_options`).
  TLS connector 없이(`database.tls = "disable"`, 라이브러리 `PgStore::connect`) `sslmode=require` URL로 연결하면 평문으로
  낮추지 않고 `INVALID_ARGUMENT`로 거부한다.
  Qdrant·compat upstream은 `http://`를 loopback 호스트에만 허용하고, 그 밖에는 `qdrant.allow_insecure_http = true`를
  명시해야 한다. 사설 CA는 `qdrant.ca_file`(`crates/sec-qdrant-adapter/src/transport.rs`). 같은 규칙이 SDK
  (`SEC_CA_FILE`, `SEC_ALLOW_INSECURE_HTTP`)와 이전 도구의 legacy scroll(`SEC_LEGACY_CA_FILE`,
  `SEC_LEGACY_ALLOW_INSECURE_HTTP`)에도 적용된다. 이 HTTP client들은 모두 redirect를 따르지 않으므로(SDK는 3xx를
  `OUTCOME_PENDING`으로 돌려준다) 허용된 endpoint가 평문·원격 URL로 redirect해도 본문과 bearer token이 따라가지
  않는다. 링크 위의 공격자는 관리형 프로파일의 공개 projection과
  DB 자격 증명을 볼 수 있으므로 이 링크는 운영자가 신뢰하는 망이거나 TLS여야 한다.

## 2. 프로파일별로 각 당사자가 알게 되는 것

표기: **O** = 평문으로 앎, **C** = 암호문·digest만 봄, **X** = 보지 않음.
"서비스"는 게이트웨이 프로세스 메모리를 포함한다. 운영자는 서비스와 같은 열로 본다.
"개수·크기·시각"은 요청 수, 배치 크기, 레코드·암호문 크기, 요청 시각과 처리 시간을 뜻한다.

### 2.1 `managed_payload`

| 당사자 | 평문 payload | 벡터 | 쿼리 | 결과 ID | 접근 패턴 | 개수·크기·시각 |
| --- | --- | --- | --- | --- | --- | --- |
| 서비스 | O (보호 필드는 첫 durable 쓰기 전에 seal, `managed_decrypt` 권한 읽기에서 복호) | O (공개 벡터) | O | O | O | O |
| PostgreSQL | 보호 필드 C, 공개 필드 O | O | X | X | 레코드 쓰기·ID 조회 O | O |
| Qdrant | 보호 필드 X, 공개 필드 O | O | O (평문 질의 벡터) | O (point id + `_sec_lid`) | O | O |
| CKKS worker | X | X | X | X | X | X |

- 보호 필드는 서비스 keyring(`crates/sec-service/src/keyring.rs`)이 envelope v3으로 암호화한다(nonce 형식은 `sec-crypto`의 `nonce.rs`, 키 유도는 아래). 신뢰 게이트웨이 모델이며
  게이트웨이 비신뢰를 주장하지 않는다(스펙 §9). trusted process memory에 평문이 존재하는 사실 자체가 계약이다(스펙 §17).
- 보호 필드 envelope은 v3이며 AAD와 하위 키 유도(KDF `ManagedAead/tenant`)에 tenant id가 들어간다
  (CRYPTO_PROFILES §5.2, §6). 다른 tenant의 같은 collection id로 옮긴 암호문은 열리지 않는다.
- projection payload에는 allowlist 공개 필드, `_sec_rev`, `_sec_lid`(논리 ID 평문)가 들어간다
  (`crates/sec-qdrant-adapter/src/projection.rs`, `payload.rs`). point id는
  `SHA256(PROJECTION_POINT/2; tenant, collection, incarnation, logical_id)`의 앞 16바이트(UUID v8)라 Qdrant가
  역산할 필요조차 없이 `_sec_lid`로 논리 ID를 본다. `_sec_lid`를 남기는 결정과 이유는 설계 §8에 기록돼 있다.
- 검색 결과는 `consistency: eventual`과 적용 revision을 표시한다(스펙 §16).

### 2.2 `trusted_ckks`

| 당사자 | 평문 payload | 벡터 | 쿼리 | 결과 ID | 접근 패턴 | 개수·크기·시각 |
| --- | --- | --- | --- | --- | --- | --- |
| 서비스 | 보호 payload 없음(`protected`·`client_payload`는 거부, `sec-policy/src/records.rs`의 `trusted_record`), 공개 필드 O | trusted plaintext ingest면 O, client 암호문 ingest면 C (단 §2.6: 서비스와 같은 context의 쓰기·검색 권한자는 복원 가능) | `Vector` 질의면 O, `Ckks` 질의면 C | O | O (전체 스캔이라 모든 레코드를 매 질의마다 읽음) | O, 복호된 점수 O |
| PostgreSQL | 보호 payload 없음, 공개 필드 O | C | X | X | 스캔 lease·revision O | O |
| Qdrant | X | X | X | X | X | X |
| CKKS worker | X | `Encrypt` 요청의 평문 벡터 O | 질의 암호문 C, 복호 결과 점수 O | X (frame에 논리 ID 없음, `operation_id`만) | 배치 단위 O | O |

- 점수·후보·결과 ID·접근 패턴은 서버에 보인다(스펙 §9). 검색은 authoritative revision 전체 스캔이다
  (`crates/sec-ckks/src/scan.rs` `full_scan_top_k`).
- Qdrant projection은 `managed_payload`에만 만든다(`ProjectionTarget::validate`). trusted CKKS의 공개 필드 필터는
  같은 authoritative revision에서 서비스가 적용한다.

### 2.3 `client_ckks_storage`

| 당사자 | 평문 payload | 벡터 | 쿼리 | 결과 ID | 접근 패턴 | 개수·크기·시각 |
| --- | --- | --- | --- | --- | --- | --- |
| 서비스 | C (client AEAD), 공개 필드 O | C (owner 서명된 CKKS 암호문) | 검색 없음 (`opaque_storage_only`) | ID별 조회 O | 쓰기·조회 O | O |
| PostgreSQL | C / 공개 필드 O | C | X | X | O | O |
| Qdrant | X | X | X | X | X | X |
| CKKS worker | X | X | X | X | X | X |

- 서버는 envelope 메타데이터(key id·epoch, `writer_epoch == 0`, 길이)와 owner 레코드 서명(v2, owner record
  version 포함)만 검증한다(`crates/sec-policy/src/records.rs`). 레코드 쓰기 후의 state head는 owner가 아니라
  서비스 authority가 서명한다(§9 "client_ckks_storage state head"). 따라서 head 자체는 owner에게 서비스 서명 이상의
  freshness를 주지 않으며, 레코드 단위 freshness는 아래의 owner record version과 클라이언트 기준점이 맡는다.
- **context 소유**: 이 프로파일의 CKKS 암호문은 클라이언트가 비밀 키를 가진 자신의 context로 만든다. 매니페스트의
  `ckks_context_digest`는 `ClientCkksContext`(공개 재료만: profile·context·공개 키)의 digest이고, 서비스는 그
  digest가 설정된 서비스 context(`[[ckks.contexts]]`, `trusted_ckks` worker 키)와 같거나, profile을 모르거나,
  dimension이 slot 수를 넘으면 컬렉션 생성을 `CONTEXT_MISMATCH`/`INVALID_ARGUMENT`로 거부한다
  (`crates/sec-policy/src/checks.rs` `check_client_ckks_context`). SDK도 service context 출처의 encryptor로는 이
  프로파일의 레코드를 만들지 않는다(`ContextOrigin::ServiceContext`면 `CONTEXT_MISMATCH`). 시험 목적으로만
  `LocalCkksEncryptor::allow_service_context_for_storage()`로 풀 수 있고, 그 경우 기밀성은 성립하지 않는다.
- **owner record version**: 레코드마다 owner가 고른 `owner_version`(u64)을 owner 서명(`record-signature/2`)이
  묶는다. 서비스는 version 없는 레코드를 `INVALID_ARGUMENT`로, 그 논리 ID에 지금까지 쓰인 가장 높은 version 이하의
  재제출을 `STALE_REVISION`으로 거부하고 `expected_revision`이 현재 revision과 같아야 쓴다. 가장 높은 version은
  상태 저장소가 논리 ID별로 따로 보관하며(`record_owner_marks`, migration 0005) 삭제와 레코드 버전 GC 뒤에도
  남는다(컬렉션 purge 때만 지운다). 따라서 `write_data` 권한자가 과거에 서명된 레코드를 새 `request_id`로 재제출해
  되돌릴 수 없고, owner가 지운 레코드를 옛 서명 레코드로 되살릴 수도 없다(conformance
  `owner_version_marks_survive_delete_and_gc`). owner가 지운 ID를 다시 쓰려면 지운 version보다 높은 version으로
  서명한다(SDK 기본값 `owner_version_now()`는 현재 시각 µs라 보통 그렇다).
- **읽기 검증과 freshness 기준점**: SDK는 `records:get`과 export 응답의 레코드마다 owner 서명을 다시 검증한다
  (`sec_crypto::sign::verify_record_view`). 검증에 쓰는 owner 공개키는 서비스가 준 매니페스트에 있으므로, 서비스
  authority 키를 가진 운영자는 자기 owner 키를 적은 대체 매니페스트(owner 매니페스트는 그 안의 owner 키로 자기
  서명된다)와 그 키로 서명한 위조 레코드를 낼 수 있다. 이를 막으려면 SDK에 owner 공개키를 고정한다
  (`SecClientBuilder::owner_key`, `SEC_OWNER_KEY`, Python `Client(owner_keys=[...])`). 고정하면 `records:get`과
  export 읽기는 매니페스트가 고정된 키 중 하나로 서명되어야 받아들이고, 아니면 `SIGNATURE_INVALID`다
  (`crates/sec-client/tests/ckks_profiles.rs` `owner_pins_and_manifest_anchor_bind_reads`). 고정하지 않으면 매니페스트의
  owner 키를 서비스가 준 대로 믿으므로 운영자에 대한 읽기 무결성은 아래 기준점의 매니페스트 고정(처음 사용 때 고정,
  TOFU)에만 기댄다. `SecClient::record_freshness`를 켜면 owner 키 옆의 `0600` JSON
  기준점(`RecordFreshness`, `crates/sec-client/src/freshness.rs`)이 논리 ID별 최고 version과 owner의 삭제를 기록하고,
  최신 revision 읽기에서 더 낮은 version(rollback), 삭제 뒤 같거나 낮은 version의 재등장(부활), 다른 매니페스트를
  `INTEGRITY_VIOLATION`으로 거부한다. 삭제는 기준점이 본 최고 version과 삭제 시각(µs) 중 큰 값으로 기록하므로 기준점이
  쓰기를 보지 못한 레코드의 옛 version도 되살릴 수 없고, 지운 ID를 다시 쓰는 version은 그보다 높아야 한다
  (`RecordFreshness::next_version`, `owner_version_now()`). 명시적 `revision`을 준 읽기에도 매니페스트 고정은 적용한다
  (`RecordFreshness::check_manifest`).
- **남는 위험**: 서버가 레코드를 숨기거나 없다고 답하는 것(가용성)은 탐지하지 않는다. 기준점이 보지 못한 상태(새 기기,
  기준점 파일 손실, 기준점을 공유하지 않는 다른 writer)는 판단할 수 없다. 명시적 `revision`을 준 읽기는 과거 상태
  조회이므로 version freshness 검사를 하지 않는다(서명 검증과 owner 키·매니페스트 고정은 한다). owner 키도 기준점도
  없는 클라이언트는 운영자가 바꾼 매니페스트를 알아채지 못한다. 프로파일도 서비스가 준 매니페스트에서 오므로, 기준점이
  고정한 컬렉션 ID를 다른 프로파일의 매니페스트로 내면 `INTEGRITY_VIOLATION`이고 다른 프로파일 컬렉션의 레코드에
  owner version이나 client payload가 있어도 그렇다. owner 키 고정은 컬렉션별이 아니어서, 기준점이 아직 고정하지 않은
  컬렉션 ID를 서비스 서명의 다른 프로파일 매니페스트로 바꿔 내는 것은 구별하지 못한다(기준점을 함께 쓴다).

### 2.4 `private_ann_ids_visible` / `private_ann_ids_hidden`

| 당사자 | 평문 payload | 벡터 | 쿼리 | 결과 ID | 접근 패턴 | 개수·크기·시각 |
| --- | --- | --- | --- | --- | --- | --- |
| 서비스 | X | X | X | X | 물리 접근만: window마다 leaf 목록(균일 무작위), path 합집합 bucket id | 세션 open/read/commit/abort/recovery 횟수와 시각, 고정 크기 bucket·writeback, 매니페스트 파라미터 O |
| PostgreSQL | X | X | X | X | 같음 (read window가 durable 기록됨) | 같음 |
| Qdrant | X | X | X | X | X | X |
| CKKS worker | X | X | X | X | X | X |

- 논리 ID, 벡터, payload는 HNSW node block과 결과 block 안에만 있고, 이 블록은 클라이언트 키로 암호화된 고정
  크기 bucket에 들어간다(`crates/sec-private-index/src/codec.rs`, `bucket.rs`). DB에는 checkpoint 본문이 아니라
  commitment만 저장된다(스펙 §14.1).
- 공개되는 정보(스펙 §9): 차원, capacity, 트리 높이·bucket 크기·block 크기, 고정 검색 예산(round·path 수,
  `fixed_result_k`), owner 키 id, 세션 시각·결과(성공/실패/abort/recovery). 이들은 서명된 매니페스트에
  평문으로 있다.
- 결과 단계도 항상 결과 ORAM에서 정확히 `result_rounds × result_paths_per_round` path를 읽는다.
  **구현상 `ids_visible`과 `ids_hidden`의 wire 동작은 같다**: `sec-private-index` 클라이언트는 프로파일과
  무관하게 결과 ORAM을 쓰며(`crates/sec-private-index/tests/e2e.rs`가 ids_visible 조합도 실행), private
  프로파일에는 레코드 쓰기·projection 경로가 없다(`crates/sec-policy/src/records.rs`, capability 표).
  `ids_visible`은 "결과 ID가 공개될 수 있다"는 **계약상의 허용**일 뿐, 현재 결과 ID를 서버에 보내는 코드는 없다.
  `ids_hidden`만 매니페스트에 공개 필드를 금지한다(`SecurityManifest::validate`).
- 물리 접근은 query와 무관하게 만든다(§6). 다만 window의 합집합·frontier 크기는 무작위 leaf에 따라 달라지고,
  JSON 인코딩된 leaf 숫자의 자릿수도 달라 메시지 크기가 몇 바이트씩 변한다. 이 변동은 query가 아니라 leaf
  난수의 함수다(`sec-private-index` 보고서의 알려진 한계).

### 2.5 공통으로 보이는 것

- 모든 프로파일에서 서비스와 DB는 tenant, collection UUID, incarnation, 매니페스트 전체(정책, 공개 필드 이름,
  키 id·epoch, owner 공개 키)와 head(revision, root set, checkpoint commitment)를 본다.
- 요청 시각, 처리 시간, 응답 크기는 어떤 프로파일에서도 숨기지 않는다.

### 2.6 `trusted_ckks`에서 "복호 oracle 없음"의 실제 범위

worker에는 임의 암호문을 복호해 돌려주는 명령이 없다(`workers/openfhe-ckks/README.md`,
`crates/sec-ckks/src/protocol.rs`). 그러나 `ScoreBatch`는 `EvalInnerProduct(query, record)`의 slot 0을 복호해
**평문 점수로** 돌려주고, worker 키는 context마다 하나(배포 전역)다. 따라서 "임의 암호문 복호 명령이 없다"는
것은 "복호 oracle이 없다"는 뜻이 아니다. 두 수준의 oracle이 있다.

1. **worker 수준(서비스·운영자)**: worker를 직접 호출할 수 있는 주체는 단위 벡터 `e_i`를 record 또는 질의로 넣어
   임의의 fresh 암호문의 slot i를 하나씩 얻는다. worker가 검사하는 것은 context digest,
   `SHA256(query_ct) == query_digest`, 기대 개수, metric, 암호문 신선도(level 0)뿐이며 owner 질의 서명·operation
   id·revision은 검증하지 않는다(`workers/openfhe-ckks/src/engine.cpp` ScoreBatch 검사부).
2. **API 수준(일반 호출자)**: 같은 CKKS context를 쓰는 `trusted_ckks` 컬렉션에 `write_data`와 `search` 권한이
   있는 호출자는 서비스를 거쳐 같은 일을 할 수 있다. 다른 컬렉션의 레코드 암호문(`read_ciphertext` 권한 읽기,
   export, DB·백업 덤프 등으로 얻은 것)을 자기 컬렉션에 client 암호문 ingest로 넣고, 평문 질의 `e_i`(서비스가
   암호화) 또는 서비스가 공개하는 public key로 만든 `Enc(e_i)` 질의(자기 owner 키로 서명)로 검색하면 점수가 곧
   `v_i`다. d번 질의하면 벡터 전체가 복원된다. owner 질의 서명 검증(`sec-policy`의 `verify_ckks_query`)은 이것을
   막지 못한다. 공격자는 자기 컬렉션의 정당한 owner이기 때문이다.

**완화(구현됨): context의 tenant 범위.** `[[ckks.contexts]]`에 `tenants = ["tenant-a", ...]`를 두면 그 context(=그
worker 키)는 나열된 tenant에게만 제공된다(`crates/sec-service/src/config.rs` `CkksContextConfig::tenant_scope`,
`crates/sec-service/src/ckks.rs`, `crates/sec-policy/src/checks.rs` `check_ckks_worker`). 범위 밖 tenant의
컬렉션 생성·import·쓰기·검색(평문·암호문 질의)·암호문 ingest는 모두 `CONTEXT_MISMATCH`("no configured CKKS
worker serves this context")로 거부되고, `capabilities`와 `GET /sec/v1/ckks/{digest}/public`도 범위 밖 tenant에게
그 context를 보여주지 않는다(시험: `crates/sec-policy/tests/rules.rs`
`ckks_context_scoped_to_other_tenants_is_refused`, `crates/sec-service/tests/routes_mem.rs`
`tenant_scoped_ckks_context_is_refused_to_other_tenants`). tenant마다 별도 context(별도 `keygen` 키 디렉터리)를
두면 한 tenant의 CKKS 암호문은 다른 tenant의 API 호출로 복호되지 않는다.

남는 범위(막지 않음):

- `tenants`를 생략한 context는 모든 tenant에게 제공된다(기존 동작). 여러 tenant가 한 context를 공유하면 위
  2번 oracle이 tenant 경계를 넘는다. 다중 tenant 배포에서는 context마다 `tenants`를 지정해야 한다.
- 같은 context를 쓰는 **같은 tenant 안**에서는, 한 컬렉션에 `write_data`+`search` 권한이 있는 principal이 그
  tenant의 다른 컬렉션 암호문을 복원할 수 있다. 컬렉션별 키(컬렉션마다 별도 worker 키)는 worker·`sec-ckks`
  프로토콜 변경이 필요해 구현하지 않았다.
- `[ckks.query_budget]`(`max_queries`, `window_ms`)은 컬렉션마다 고정 창 안의 채점 질의 수를 제한한다(`search`는 1,
  `search:batch`는 검색 수만큼. 모든 인스턴스를 합쳐 DB에서 세고, 스캔이 실패해도 센다). 넘으면 `BUDGET_EXCEEDED`다. 벡터
  하나의 복원에는 적어도 차원만큼의 질의가 들므로 속도를 묶을 뿐 oracle을 닫지는 않는다. 기본은 제한 없음이다. 공격자가 tenant 안에
  컬렉션을 여러 개 만들면 예산도 그만큼 생기므로 `quotas.max_collections_per_tenant`와 함께 쓴다.
- 평문 질의 모드와 암호문 질의 모드를 상호 배타로 만드는 것은 oracle을 닫지 못한다(암호문 질의 `Enc(e_i)`도
  평문 점수를 돌려받는다). 그래서 그 방식은 택하지 않았다.
- 1번(worker 수준)은 서비스·운영자가 완전 신뢰인 `trusted_ckks` 계약(스펙 §9) 안이다.

**키 수준의 결과(chosen-ciphertext).** 위 2번의 호출자는 record 쪽과 query 쪽 암호문을 **둘 다** 자기가 고른
바이트로 제출할 수 있다(client 암호문 ingest + 서명된 암호문 질의). `ScoreBatch`는 두 암호문의 함수를 복호해 반올림하지
않은 f64로 돌려주므로 이것은 CKKS에 대한 선택 암호문 복호 oracle이다. CKKS는 이런 공격에 안전하지 않다(복호 출력이
잡음 정보를 드러내며, 선택 암호문으로 비밀 키 복원이 알려져 있다). 따라서 **그 context의 비밀 키 자체가, record와
query 암호문을 모두 제출할 수 있는 모든 principal에게 노출된 것으로 간주해야 한다.** 결과는 벡터 몇 개의 노출보다
크다.

- 키를 얻은 principal은 그 context의 과거·미래 암호문(`read_ciphertext`, export, 백업에서 얻은 것)을 서비스 없이
  오프라인으로 복호한다. 권한 회수·tenant 범위 지정은 이미 얻은 키에 대해 아무것도 되돌리지 못한다.
- 그런 principal을 회수했다면 기밀성을 되찾는 방법은 새 `keygen`(새 context)과 재-ingest뿐이다.
- worker의 구조 검사(아래)는 위생 검사일 뿐 oracle을 닫지 않는다. 잡음 범람(noise flooding) 복호, 점수 반올림,
  컬렉션별 질의 예산, client 암호문 ingest와 client 암호문 질의를 신뢰 경계를 넘어 함께 허용하지 않는 정책은
  구현하지 않았다. 신뢰할 수 없는 principal에게는 client 암호문 ingest 또는 암호문 질의 중 적어도 하나를 주지 말고,
  다중 tenant 배포에서는 context마다 `tenants`를 지정한다.

worker는 점수 계산 전에 암호문의 구조를 검사한다(`workers/openfhe-ckks/src/engine.cpp` `parse_ciphertext`):
context 포인터·key tag·encoding·원소 수 2·level 0·noise degree 1·scaling factor·slot 수(2의 거듭제곱, 범위 안)에 더해,
각 다항식이 EVALUATION 형식이고 ring dimension·tower 수·tower별 modulus·root of unity·cyclotomic order가 context와
같으며 **모든 계수가 tower modulus로 축약되어 있는지**(`v[j] < q`) 확인한다. 축약되지 않은 계수를 가진 암호문은 평가
전에 `INVALID_ARGUMENT`로 거부된다(시험 `crates/sec-ckks/tests/real_openfhe.rs`
`unreduced_ciphertext_coefficients_are_rejected`).

따라서 `trusted_ckks`에서 client 암호문으로 ingest한 레코드 벡터는 서비스(운영자)와, 같은 context를 쓰는 컬렉션에
쓰기·검색 권한이 있는 호출자에게 비밀이 아니다. 보장되는 것은 (a) 서비스 프로세스 메모리에 CKKS 비밀 키가
없고(위 chosen-ciphertext 문단대로, 이것이 키가 호출자에게 비밀이라는 뜻은 아니다), (b) 결과 mask(`result_mask`)가 켜지면 비결과 slot이 복호 출력에 나오지 않으며, (c) tenant 범위가 지정된
context는 범위 밖 tenant의 어떤 요청으로도 worker에 도달하지 않는다는 것이다.

## 3. 무엇을 막는가

### 3.1 악의적 저장소: 변조·rollback·fork (private 프로파일)

private 프로파일에서 클라이언트는 서버가 준 어떤 것도 신뢰 root 없이 쓰지 않는다.

- **변조**: 모든 read window는 `sec_crypto::merkle::verify_window`로 검증된다. 반환 bucket id 집합이 요청 leaf
  path의 합집합과 정확히(순서·개수·중복 포함) 일치해야 하고, frontier도 정확해야 하며, 재계산한 root가
  **클라이언트 checkpoint의 root**와 같아야 한다. 그 뒤에만 복호한다(`crates/sec-private-index/src/client.rs`
  read window 처리, `crates/sec-crypto/src/merkle.rs`). bucket 크기와 `write_revision <= baseline`도 확인한다.
  node hash는 index 이름·bucket id·write revision·암호문 digest를 묶으므로 index 간·위치 간 교체가 불가능하고,
  bucket AEAD AAD도 index·bucket id·write revision을 묶는다.
  `crates/sec-private-index/tests/integrity.rs`가 13종 window 변조 모두 `INTEGRITY_VIOLATION`이고 변조된
  window에서는 아무것도 복호하지 않음을 확인한다(그 앞의 정상 window는 이미 복호되었을 수 있다).
- **rollback**: session grant의 baseline revision이 checkpoint보다 오래됐거나 root가 다르면
  `INTEGRITY_VIOLATION`, 더 새로우면 `STALE_REVISION`(`check_grant`). receipt는 서명뿐 아니라 요청 digest,
  새 revision, 새 root set, checkpoint commitment가 클라이언트가 준비한 commit과 같아야 승격한다(`check_receipt`).
  서버가 제시한 root를 서명하지 않는다: 새 root는 클라이언트가 writeback과 검증된 frontier로 계산한다.
- **fork**: 한 checkpoint owner 안에서는 위 검사로 탐지된다. 여러 기기가 각자 checkpoint를 가진 경우는 §4 참조.
- **commit 무결성(서버 측)**: `sec-state`는 한 트랜잭션에서 fence·lease·expected revision/root·transcript shape·
  transcript digest·writeback 집합(=read 합집합)·writeback digest·node hash 재계산·owner 서명(binding과 new head)을
  확인한 뒤에만 head를 전진시킨다(설계 §12.5, `crates/sec-state/src/logic.rs`). conformance 시험
  `commit_validations_leave_no_partial_state`가 23종 변조 commit이 부분 상태를 남기지 않음을 확인한다.

### 3.2 악의적 저장소: 관리형·스토리지 프로파일

- 레코드 envelope은 AES-256-GCM AAD로 버전·프로파일·collection·incarnation·논리 객체(논리 ID, field path)·
  key id·epoch·writer epoch·context digest·평문 길이를 묶는다(`crates/sec-crypto/src/envelope.rs`).
  다른 레코드·필드·컬렉션·incarnation·키 epoch의 암호문으로 바꿔치기하면 `INTEGRITY_VIOLATION`.
- client 키 레코드는 owner 서명(`RECORD_SIGNATURE_V2`)이 tenant·collection·incarnation·논리 ID·owner record
  version·CKKS 암호문 digest·payload envelope 메타데이터와 digest·공개 필드를 묶는다(`crates/sec-protocol/src/wire.rs`
  `record_signing_message_parts`). SDK는 읽기 응답의 서명도 검증한다(§2.3).
- 매니페스트는 authority 서명을 갖는다. 레코드 쓰기 후의 head는 authority와 무관하게 서비스 서명자가 서명한다
  (`client_ckks_storage`처럼 owner authority인 경우도 같다, §1). head는 `manifest_digest`를 참조한다.
- 관리형 프로파일의 **상태 rollback(DB 백업 복원, 같은 레코드의 옛 version 되돌리기)은 탐지하지 않는다**(§4).
  `client_ckks_storage`는 owner record version과 클라이언트 freshness 기준점으로 기준점이 본 레코드의 rollback·부활을
  탐지한다(§2.3). 숨김·누락은 탐지하지 않는다.

### 3.3 재전송(replay)과 재시도

- 상태 변경 요청은 `request_digest = SHA256(REQUEST; op, RequestMeta, body_digest)`로 정의되고
  (`crates/sec-protocol/src/request.rs`), `(tenant, collection, request_id)`로 조회한다
  (`sec-state`의 `operations` PK가 `(tenant_id, collection_id, request_id)`). 같은 id + 같은 digest → 원래 결과/
  receipt(만료 후에도), 같은 id + 다른 digest → `REPLAY_CONFLICT`(`crates/sec-policy/src/lib.rs` 모듈 문서).
- 신규 실행은 `expires_at_unix_ms`가 `(now − skew, now + max_request_ttl + skew]` 안이어야 하고
  (`crates/sec-policy/src/checks.rs` `check_expiry`), `policy_digest`가 현재 정책과 같아야 한다.
- private commit의 요청 digest는 `PrivateCommitBinding::canonical_digest()`이며 멱등 키, receipt의
  `request_digest`, 새 head의 `last_request_digest`에 공통으로 쓰인다(`wire::private_commit_request_digest`).
- read window는 `(seq, window_digest)`로 멱등이다: 같은 seq + 같은 digest는 같은 응답, 다른 digest는
  `REPLAY_CONFLICT`, 예산 초과는 `BUDGET_EXCEEDED`(`sec-state` conformance `window_idempotency_and_shape`).
- 오래된 fence는 기록·commit할 수 없다(`LEASE_FENCED`, conformance `one_active_session_and_fences`).

### 3.4 테넌트 간 격리

- 컬렉션 범위 명령은 capability 검사 **전에** scope를 확인한다. 다른 tenant·없음·삭제된 컬렉션은 모두
  `NOT_FOUND`이므로 다른 tenant의 프로파일조차 알 수 없다(`crates/sec-policy/src/lib.rs` `resolve_scope`).
  본문의 tenant가 principal과 다르면 거부한다.
- 모든 DB row key에 `tenant_id, collection_id`가 들어간다(설계 §5, `crates/sec-state/migrations/0001_init.sql`).
  예외: managed nonce 계보는 `(key_id, key_epoch)` 단위이며 컬렉션 범위가 아니다(같은 마이그레이션 파일 주석).
- **collection id는 tenant를 가로질러 전역 유일**이다(`0002_hardening.sql`의 `collections_global_id` unique
  index, MemStore도 같은 검사, conformance `collection_ids_are_global`). 다른 tenant가 이미 쓰는 collection id로
  만들거나 import하면 `ALREADY_EXISTS`이며 그 tenant의 존재 외에는 아무것도 드러나지 않는다.
- 암호 binding: KDF info와 AAD가 tenant·collection·incarnation을 묶고(envelope v3, CRYPTO_PROFILES §5.2·§6),
  서명 메시지가 tenant·collection·incarnation을 묶는다.
- Qdrant projection 이름은 `secp_<tenant tag 16 hex>_<collection_uuid_simple>_g<generation>`이고 tenant tag는
  `SHA256(canonical(PROJECTION_NAME; tenant))`의 앞 8바이트다. point id도 tenant를 묶는다(§2.1). 같은
  collection id가 (전역 유일성을 우회해) 두 tenant에 존재하더라도 projection과 point는 겹치지 않는다
  (`crates/sec-qdrant-adapter/tests/qdrant_live.rs` 격리 시험). compat 계층은 `secp_` 접두어 컬렉션을 거부한다
  (`crates/sec-qdrant-adapter/src/compat.rs`).
- compat passthrough(`[compat] passthrough`, 기본 꺼짐)는 평문 Qdrant 컬렉션 이름을 호출자 tenant의
  namespace `t<16 hex>_<name>`(`SHA256(canonical(COMPAT_NAMESPACE; tenant))`)로 바꿔 전달한다. 경로·본문의
  컬렉션 참조(`lookup_from`·`with_lookup`·`init_from` 등)·`GET /collections` 목록·Qdrant 오류 본문에 모두
  적용되므로 다른 tenant의 평문 컬렉션을 나열·읽기·쓰기·삭제할 수 없다(`crates/sec-service/src/compat.rs`,
  `tests/compat_proxy.rs`). Qdrant에 직접 만든(접두어 없는) 컬렉션은 compat 계층으로 보이지 않는다.

## 4. 명시적으로 막지 않는 것

- **timing·크기·빈도**: 요청 시각, 처리 시간, 응답 크기, 세션 수는 숨기지 않는다. private 검색의 클라이언트 측
  계산 시간(복호한 bucket 수 등)도 query에 따라 달라질 수 있다. 고정 예산은 round·path 수와 bucket 크기만 고정한다(스펙 §13.1).
- **관리형 프로파일의 서비스 키를 가진 운영자**: managed master로 보호 필드를 복호하고, service authority 키로
  매니페스트·head·receipt·export 매니페스트를 위조할 수 있다. `trusted_ckks`에서는 §2.6의 방법으로 벡터와 질의를
  복원할 수 있다. 관리형 프로파일은 운영자를 신뢰하는 모델이다.
- **private 프로파일의 service authority 키를 가진 운영자**: receipt·session grant를 위조할 수 있다. 클라이언트는
  receipt가 자신이 준비한 commit과 같을 때만 승격하므로 위조 receipt로 잘못된 root를 승격시키지는 못하지만,
  실제로 저장되지 않은 commit을 "완료"로 믿게 만들어 다음 read에서 무결성 오류(가용성 손실)를 일으킬 수는 있다.
- **다중 기기 fork**: 같은 owner의 기기 A가 commit한 뒤, 악의적 서버는 오래된 checkpoint를 가진 기기 B에게 그
  checkpoint와 일치하는 옛 상태를 보여 줄 수 있고 B는 이를 탐지하지 못한다. 정직한 서버는 `STALE_REVISION`으로
  거부한다. 다중 owner 합의는 별도 기능이다(스펙 §15). checkpoint를 잃은 새 클라이언트는 서버의 오래된 유효
  서명만으로 최신성을 판단할 수 없다.
- **관리형 프로파일의 저장소 rollback**: DB를 옛 백업으로 되돌리면 옛 head와 레코드가 모두 유효한 서명을 가진다.
  서비스만으로는 이를 알 수 없다. SDK의 선택적 컬렉션 기준점 `HeadFreshness`(`SecClientBuilder::head_freshness`, `0600`
  JSON 파일)를 쓰면, 클라이언트가 본 가장 높은 revision과 매니페스트보다 오래된 응답, 삭제를 확인한 컬렉션(처음 보는 컬렉션 포함)의 재등장, 정당한
  키 회전이 아닌 매니페스트 교체가 `INTEGRITY_VIOLATION`이다(비교 기준은 요청을 보내기 전에 읽으므로 동시 요청이 거짓
  양성을 만들지 않는다. `crates/sec-client/tests/freshness_export.rs`). 기준점을 쓰지 않는 클라이언트, 기준점이 보지 못한
  상태(새 기기·기준점 손실), 명시적 `revision` 읽기는 탐지하지 못한다. 공지된 복원 뒤에는 `forget`으로 새 상태를 받아들인다.
  또한 envelope AAD에는 레코드 version이 없으므로, 같은 논리 객체(같은 ID·field path·키 epoch)의 **옛 암호문으로
  되돌리면서 head는 그대로 두는 것**은 AEAD로도 `HeadFreshness`로도 탐지되지 않는다.
  `client_ckks_storage`는 owner record version(owner 서명)으로 재제출을 서버가 거부하고, SDK의 freshness 기준점이
  기준점이 본 레코드의 rollback·부활을 탐지한다(§2.3). 남는 것: 레코드 숨김·누락, 기준점이 보지 못한 상태(새 기기·
  기준점 손실·기준점을 공유하지 않는 다른 writer), 명시적 `revision` 읽기.
- **단일 사용 키의 범위**: `CKKS_QUERY/2` 서명은 request id·filter digest·`with_public`·만료 시각을 묶고(CRYPTO_PROFILES
  §4), `RequestMeta.request_nonce`(16B)는 요청 digest에 묶인다. 서비스는 서명된 질의의 `(tenant, collection, request_id)`와
  쓰기·삭제의 `(tenant, collection, nonce)`를 만료 + skew까지 **DB에** 예약해(`single_use_keys`, `0006`) 두 번째 사용을
  `REPLAY_CONFLICT`로 거부한다. nonce는 쓰기와 같은 트랜잭션에서, 질의는 채점 전에 예약하므로 재시작과 여러 인스턴스를
  넘어 한 번만 받는다(`crates/sec-service/tests/batch_export_replay.rs` `single_use_survives_a_restart_*`, conformance).
  같은 request id·digest의 정확한 쓰기 재시도는 통과한다. 예약한 뒤 스캔이 실패한 질의는 다시 쓸 수 없으므로 클라이언트가
  새 request id로 서명한다. 앞에는 인스턴스별 메모리 표(`ReplayCache`)가 있어 대부분의 재사용을 DB 왕복 없이 거부한다.
  이 표의 예약은 인가·정책 검사(`sec_policy::validate`)를 통과한 요청만 하고, 크기는 `limits.max_replay_entries`(기본
  `2^20`)와 tenant별 `limits.max_replay_entries_per_tenant`(기본 전체의 3/4)로 제한되며 가득 차면 `UNAVAILABLE`이다
  (`tests/transport_limits.rs` `refused_writes_do_not_fill_the_replay_cache`, `app.rs` `per_tenant_bound_isolates_tenants`).
  남는 것: DB를 만료 전의 백업으로 되돌리면 그 사이의 예약도 사라지고, 평문 질의에는 단일 사용이 없다(상태를 바꾸지 않는다).
- **요청 수준 자원 고갈**: 인증 전에는 본문을 읽지 않는다. REST와 gRPC 모두 전역 permit → bearer 인증 → tenant
  permit(`limits.tenant_concurrency`, 기본 전역의 3/4) 순서로 받아들인 뒤에야 본문을 `body_read_timeout_ms`(기본
  30초) 안에서 route 한도까지 읽는다. 요청 전체는 `request_timeout_ms`(기본 300초)로 끊기며, 실행 중에 끊긴 요청은
  결과를 알 수 없으므로 `OUTCOME_PENDING`이다. 끊기거나 클라이언트 연결이 끊겨 명령이 중간에 버려져도 감사
  이벤트는 남는다(`result = "OUTCOME_PENDING"`, `detail = "cut_off"`, `audit.rs` `PendingAudit`,
  `tests/routes_mem.rs` `request_cut_off_by_the_deadline_is_audited`). PostgreSQL 세션에는 `statement_timeout`·`lock_timeout`·
  `idle_in_transaction_session_timeout`이 걸리고 pool 대기는 `pool_wait_timeout_ms`로 끝나며, 이 시한들은
  `UNAVAILABLE`이다. `/readyz`는 인증이 없으므로 backend 검사를 1초 동안 캐시하고 한 번에 하나만 실행한다(각 검사
  2초 제한). 남는 것: tenant 몫은 정적 비율이며 가중 공정성은 없다. 인증된 tenant는 자기 몫 안에서 전역 permit을
  다른 tenant와 경쟁한다. HTTP/2 연결 수 자체의 제한은 앞단(로드 밸런서)의 몫이다.
- **감사 로그의 실패 정책**: 감사 이벤트는 bounded queue(8192)를 거쳐 별도 스레드가 쓰고 묶음마다 `sync_data`한다.
  `audit.on_failure = "fail_open"`(기본)은 쓰기 실패·queue 포화 때 요청을 계속 처리하고 오류 로그와 유실 수만
  남긴다. `"fail_closed"`는 첫 실패 뒤 모든 인증된 요청을 `UNAVAILABLE`로 거부하고 `/readyz`의 `audit`이 `false`가
  된다(`tests/transport_limits.rs` `audit_failure_fails_closed`). 실패를 감지하기 전에 이미 응답한 요청의 이벤트는
  잃을 수 있다. `fail_closed`는 `audit.path` 없이는 설정 오류다. 종료 시 drain 시한이 지나 버려진 요청의 이벤트도 감사
  로그를 닫기 전에 파일에 쓴다. permit 사용량·감사 유실 수는 `/metrics`로 보인다(아래). projection 지연은 로그로만 보인다.
- **`/metrics`가 드러내는 것**: `listen.metrics`(기본 꺼짐)의 Prometheus 리스너는 인증이 없다. 연산 이름, 결과 코드, 굵은
  소요 시간 구간, permit 사용량, 구성 요소 상태의 합계만 내보내며 tenant·subject·collection·id·revision label은 없다
  (`tests/leakage.rs`가 확인). 그래도 서비스 전체의 사용량과 오류율은 드러나므로 loopback이나 감시 전용 주소에 둔다.
- **레코드 owner 서명의 수명**: owner 레코드 서명은 쓰기(ingest) 시점에만 검증된다. `admin reincarnate`는
  `trusted_ckks` 레코드를 새 incarnation으로 옮길 때 옛 incarnation을 묶은 서명을 **제거**한다(새 identity에 대해
  유효하지 않으므로). 따라서 재구성된 컬렉션의 export에는 그 레코드들의 owner 서명이 없고, 원본 서명 계보는
  옛 컬렉션(동결 상태로 남음)과 운영 기록으로만 추적된다.
- **OpenFHE 내부 키 사본**: worker는 파일에서 읽은 비밀 키 버퍼만 지운다. OpenFHE 객체 안의 비밀 키·평가 중간값은
  zeroize되지 않는다(`workers/openfhe-ckks/README.md` 알려진 한계). Rust 쪽 비밀 재료는 `Zeroizing`이다.
- **CKKS worker의 신뢰할 수 없는 입력 파싱**: 비밀 키를 가진 worker는 `write_data`·`search` principal이 보낸
  암호문 바이트를 OpenFHE/cereal `Serial::Deserialize`로 읽는다(질의 암호문, `trusted_ckks` client 암호문 ingest의
  모든 레코드 암호문). 이 파서는 적대적 입력을 위해 설계되지 않았다. 서비스 쪽 사전 검사는 context digest·비어
  있지 않음·`max_ciphertext_bytes`뿐이다. 파서의 메모리 안전성 버그는 worker 안의 코드 실행으로 이어질 수 있고,
  그러면 worker 메모리의 CKKS 비밀 키가 노출된다. 완화(§7): worker는 키를 읽은 뒤 Landlock과 seccomp로 파일
  열기·네트워크·exec·다른 프로세스 접근을 스스로 막으므로, 그 코드 실행이 서비스의 0600 키 파일(authority 서명
  키, managed master, DB 자격 증명)을 읽거나 밖으로 보내지는 못한다. 남는 것: (1) worker 메모리의 CKKS 비밀 키와
  stdout 응답 채널, (2) Landlock·seccomp를 쓸 수 없는 커널에서는 그 층이 빠진다(worker stderr에 표시), (3) uid
  분리는 없다. 서비스 uid가 `--key-dir`의 비밀 키 파일을 읽는 것도 파일 권한만으로는 막히지 않는다(0600, 같은
  소유자). 별도 uid·컨테이너로 실행하면 더 좁힐 수 있다. 파서 fuzzing은 하지 않았다.
- **정규화 검증**: 암호문 입력이 정규화됐는지 서버가 확인할 수 없다(스펙 §12.2). cosine은 정규화 전제의 내적이다.
- **CKKS chosen-ciphertext·반복 질의 위험**: 적응적 반복 질의와 결과 공개의 위험은 별도 정책 대상이다(스펙 §12.3).
  구현에 질의 횟수 한도·잡음 범람·점수 반올림은 없다. record와 query 암호문을 모두 제출할 수 있는 principal에게는
  context 비밀 키가 노출된 것으로 본다(§2.6 "키 수준의 결과").
- **소유자 키 유실과 가용성 공격**: 암호화로 복구하거나 막지 않는다(스펙 §17). 검색 중 stash가 `max_stash_blocks`를
  넘는 것은 오류가 아니며(§6.5) 로컬 checkpoint 크기로만 드러난다.

## 5. 누출 규칙(스펙 §17)과 집행 방식

스펙 §17: 평문과 비밀 키를 request log·trace span·panic·worker stderr·임시 파일·일반 metrics label에 기록하지
않는다. 감사 이벤트는 principal·operation 종류·결과·coarse timing만. strict 모드에서 query별 point ID·path·root·
ciphertext hash를 telemetry label로 내보내지 않는다. 0건의 sentinel 발견은 필요 조건이지만 증명은 아니다.

구현된 crate에서의 집행:

| 규칙 | 집행 위치 |
| --- | --- |
| 공개 오류 메시지에 비밀·평문·bucket path·checkpoint 내용·하위 라이브러리 원문 금지(스펙 §11) | `SecError`는 안정 코드 + 메시지(`crates/sec-protocol/src/error.rs`). `CryptoError → SecError` 변환은 정적 메시지만 쓴다(`crates/sec-crypto/src/error.rs`). Merkle 오류 사유는 `&'static str`(`merkle.rs` `IntegrityViolation`). worker 오류 코드는 `WorkerErrorCode::to_sec_error`가 정적 메시지로 바꾼다(`crates/sec-ckks/src/protocol.rs`) |
| `Debug`에 키·평문 금지 | `AeadKey`, `SigningKey`, `SecretBytes`, `SecretKey32`, `ManagedAead`(master, 시험 전용), `OpSeed`, `OwnerSecrets`, `ClientState`, `SealedEnvelope`(암호문 바이트 대신 길이), `SealedCheckpoint`(길이·commitment만), worker `Request`/`Response`(`Encrypt` 벡터·`ScoreBatch` 점수 redacted), `WorkerPoolConfig`(경로 redacted), Qdrant API key, wire `RecordWrite`/`RecordView`(payload·vector·보호 필드 대신 길이·개수, `crates/sec-protocol/tests/debug_redaction.rs`) |
| 비밀 비교 | `AeadKey`, `SecretBytes`, `SecretKey32`의 `PartialEq`는 첫 차이에서 멈추지 않는 비교다(`crates/sec-crypto/src/secret.rs` `ct_eq`, 길이는 비밀로 다루지 않음, 시험 `equality_is_by_content`) |
| 비밀 재료 zeroize | `Zeroizing` 사용: AEAD 키, Ed25519 seed, HKDF 출력, op seed, AEAD 복호 버퍼(`aead::open`) |
| worker stderr | worker는 정적 진단 문자열만 쓴다(README). pool은 stderr를 bounded drain하며 **바이트 수만** 세고 내용은 저장·로그하지 않는다. 한도 초과 시 worker 교체(`pool.rs` `drain_stderr`) |
| 임시 파일·core dump | worker에 `RLIMIT_FSIZE=0`, `RLIMIT_CORE=0`, umask 077(`crates/sec-ckks/src/sandbox.rs`) |
| Qdrant 오류 | 전송 오류 원문(URL 포함 가능)을 로그·반환하지 않고 종류(timeout/connect)와 상태 코드만 기록(`crates/sec-qdrant-adapter/src/errors.rs`) |
| 감사 로그의 연산 이름 | `wire::audit_operation_name`은 연산 이름만 반환한다. compat 이벤트는 연산 분류(`compat.passthrough.{read,write,create_collection,delete_collection}`, `compat.secure.{query,retrieve}`, `compat.rejected`)와 대상 pseudonym(Qdrant 컬렉션 이름의 SHA-256 앞 16 hex, `audit.rs` `target_digest`)만 남기고 컬렉션 이름 자체는 남기지 않는다. 감사 이벤트는 `crates/sec-service/src/audit.rs`, 로그 redaction은 `telemetry.rs`가 쓰고, sentinel 시험은 `crates/sec-service/tests/leakage.rs`(§9 leakage sentinel 행) |
| checkpoint 크기로 stash 크기 누출 방지 | checkpoint 평문의 stash는 `max_stash_blocks`까지 패딩(`crates/sec-private-index/src/checkpoint.rs`). 검색 뒤 stash가 한도를 넘은 경우(§6.5)에만 패딩 없이 실제 개수로 저장되어 checkpoint 파일 크기가 stash 크기를 드러낸다. checkpoint는 클라이언트 로컬이며 서버는 commitment만 봄 |

한계: `SecError.message`는 `String`이므로 동적 문자열을 넣는 것이 타입으로 막히지 않는다. 규칙 준수는 코드 리뷰와
서비스의 leakage 시험에 달려 있다. 로그에는 projection generation 이름(컬렉션 UUID 포함)이 남을 수 있다
(`projection.rs`의 `tracing` 호출). 컬렉션 UUID는 query별 정보가 아니므로 §17 금지 대상은 아니다.

## 6. private ANN의 위협 모델 가정

### 6.1 고정 transcript shape

- search 세션의 window 순서는 고정이다: seq `0..R_h`는 `hnsw` index에서 각 정확히 `paths_per_round` leaf,
  이어서 `R_r`개는 `result` index에서 각 정확히 `result_paths_per_round` leaf(`R_h = upper_rounds + base_rounds`,
  `R_r = result_rounds`; 설계 §12.2). 서버는 commit 시 기록된 window의 수·순서·shape가 매니페스트 예산과 정확히
  같은지 검사한다(`crates/sec-state/src/logic.rs`, "read transcript has the wrong shape").
- early return이 없다. 표준 종료 조건 이후의 round는 dummy만 접근하고, 실제 접근이 P보다 적으면 dummy로 채운다
  (`crates/sec-private-index/src/search.rs`). 결과 fetch는 정확히 `R_r × result_paths_per_round`개 path를 접근한다(`client.rs` 결과 round 루프: round마다
  최대 `result_paths_per_round`개의 실제 결과 블록, 부족분은 dummy leaf).
- 실제 블록은 블록이 어디에 있든(bucket, stash, 이번 세션에 이미 읽은 경로) 항상 `pos[block]` leaf를 읽고, 접근한
  블록은 새 균일 leaf로 재배치된다(Path ORAM, eviction은 세션 끝에 한 번). dummy는 균일 무작위 leaf다. `pos[block]`은
  블록의 마지막 접근 때 균일하게 뽑혔고 그 뒤 공개된 적이 없으므로, 앞서 공개된 모든 leaf와 독립이다. 따라서 real과
  dummy 칸은 **함께(조건부로)** 구별되지 않는다. 예전 규칙(stash에 있거나 이번 세션에 접근한 블록은 균일 leaf로
  대체)은 각 칸의 주변 분포는 균일했지만, 같은 세션 안에서 앞서 공개된 leaf를 다시 여는 비율이 real 칸에서 dummy의
  약 0.2배로 낮아 반복 횟수만으로 real fetch 수를 추정할 수 있었다(관측: 분류기 정확도 0.71, 반복 비율 real 0.21배 /
  dummy 1.02배). 모든 난수는 `ChaCha20Rng(HKDF(op_seed, purpose))`에서 나온다(`crates/sec-private-index/src/rng.rs`).
- 시험: `crates/sec-private-index/tests/transcript.rs`가 서로 다른 k·조기 종료·전체 예산 질의 21개에서 같은 shape,
  bucket·frontier 개수가 leaf에만 의존함, write set = read 합집합, leaf 균일성(카이제곱), genesis shape의 데이터
  독립성을 확인한다. `real_and_dummy_slots_are_jointly_indistinguishable`(N=1000, 질의 48개)은 같은 세션의 앞선
  leaf를 다시 여는 비율이 real과 dummy 칸에서 같고(비 0.85~1.15), 반복 횟수로 real fetch 수를 맞히는 분류기가
  우연 수준(정확도 < 0.68)임을 확인한다. `oram.rs`의 `real_and_dummy_slots_repeat_earlier_leaves_at_the_same_rate`도
  같은 성질을 단위 수준에서 본다. 두 시험 모두 예전 규칙에서 실패한다.
- read window 응답은 같은 transcript의 앞선 window가 이미 보낸 bucket을 생략한다(PRIVATE_INDEX §14.1). 생략 집합은
  공개된 leaf만의 결정적 함수이므로 새 누출이 없고, 클라이언트는 보관한 (write revision, ciphertext hash)로 root까지
  다시 계산해 생략된 bucket도 검증한다.
- 범위 밖(스펙 §13.1): 오류·취소·재전송·복구가 만드는 추가 transcript는 별도 누출이다. abort, `RECOVERY_REQUIRED`,
  recovery 세션의 존재 자체가 서버에 보인다.

### 6.2 write set = read set

세션 종료 시 각 index에 대해 모든 window path의 합집합을 정확히 다시 쓴다. 서버는 writeback bucket 집합이 window
path 합집합과 같은지(genesis는 전체 bucket), 각 bucket 크기가 고정인지, `write_revision == new_access_revision`인지
확인한다(설계 §12.5 5단계). 따라서 writeback 크기는 read에서 이미 공개된 정보의 함수다.

### 6.3 클라이언트 checkpoint가 trust root

- 신뢰 root는 클라이언트 checkpoint의 root set과 revision이다. checkpoint는 AES-256-GCM으로 암호화된 로컬 파일이고
  서버에는 `commitment = SHA256(CHECKPOINT; file)`만 간다.
- 결과는 receipt 검증 → checkpoint 원자 승격(rename) → ACK 이후에만 애플리케이션에 공개된다(스펙 §13.3 6,
  `client.rs` `finish_after_receipt`).
- journal(첫 read 전 intent, 각 window 전 leaves, commit 전 정확한 commit bytes와 새 checkpoint)은 fsync된다.
  복구는 같은 op seed로 같은 window·같은 암호문을 재현하며 새 난수로 다시 만들지 않는다(스펙 §15).
  `crates/sec-private-index/tests/durability.rs`의 검색 crash 시나리오 23개(별도로 bulk load 8개)가 각각 정확히 한 번의 commit과 같은
  암호문 digest로 끝남을 확인한다.
- 서버의 recovery grant는 service authority가 서명하고 원 세션의 기록된 window를 binding한다. 클라이언트는 grant의
  window가 자기 journal과 정확히 같을 때만 진행한다(`check_grant`). grant 형식에는 원 prepared commit digest
  (`original_commit_digest`)도 있지만 **현재 서비스는 prepared commit을 기록하지 않으므로 이 값은 항상 비어 있고**,
  recovery commit이 원 commit과 같은 writeback·root·checkpoint인지 서버가 검사하지 않는다(RECOVERY.md §4.4, §6).
  recovery가 같은 operation을 같은 암호문으로 끝내는 것은 클라이언트의 결정적 `op_seed` replay와 journal의
  `prepared`가 보장한다(§9). 이 차이로 다른 writeback을 보낼 수 있는 것은 owner 서명을 가진 owner 자신의 클라이언트뿐이다.
- Recovery commit은 서버가 그 세션에 발급해 digest를 기록한 grant를 참조해야 한다. digest가 기록되지 않은 세션(open과
  기록 사이 crash)의 commit은 `LEASE_FENCED`로 거부된다.
- abandon(RECOVERY.md §7.1) 뒤에는 포기한 operation이 공개한 leaf의 블록을 refresh로 새 균일 위치에 옮긴 뒤에야 다음
  검색을 시작한다(RECOVERY.md §7.2). 그렇지 않으면 다음 검색이 같은 leaf를 같은 window 위치에서 다시 열어 포기한
  query와 연결된다.

### 6.4 단일 active session과 fence

- 컬렉션당 active session은 하나다. 이미 열려 있으면 `LEASE_FENCED`. read가 있었던 미해결 세션이 있거나 컬렉션이
  `recovery_required`이면 새 Search/Genesis는 `RECOVERY_REQUIRED`(`logic.rs` `plan_open`).
- `lease_generation`과 `fence`는 open마다 단조 증가한다. commit binding은 lease·fence를 owner 서명으로 묶는다.
- read 이후에는 같은 operation을 recovery로 끝내기 전에는 다른 query를 시작할 수 없다. read 전 abort는 허용, read
  이후나 prepared commit 이후의 abort는 `RECOVERY_REQUIRED`(durability 시험).
- 여러 클라이언트 애플리케이션은 owner 측 coordinator가 직렬화해야 한다. 서버에 private 키를 넘겨 동시성을
  해결하지 않는다(스펙 §13.2).

### 6.5 stash 한도

`max_stash_blocks`는 **genesis(bulk load)에서만 강제**된다(초과하면 genesis를 만들지 않음). 검색 뒤에는 read가
이미 서버에 공개되었으므로 stash가 한도를 넘어도 commit을 거부하지 않는다. 거부하면 같은 op seed의 결정적
재실행도 같은 overflow를 만나 컬렉션이 영구히 recovery 상태에 갇히기 때문이다. 대신:

- checkpoint는 한도를 넘은 stash를 패딩 없이 실제 개수로 저장한다(형식은 stash ≤ 한도일 때와 바이트 단위로 같다,
  `checkpoint.rs`). 그 경우 로컬 checkpoint 파일 크기가 stash 크기를 드러낸다(§5). 서버에는 commitment만 가므로
  서버 transcript는 바뀌지 않는다. stash는 이후 검색의 writeback에서 다시 경로로 내려가며 줄어든다.
- `PrivateIndexClient::stash_over_bound()`로 상태를 볼 수 있고, `sec_client::private_index_advice`가 위험한
  파라미터(Z < 4, `max_stash_blocks` < 64, write-back 한도 < 최악값)를 경고한다.
- 시험: `crates/sec-private-index/tests/stash.rs`
  `stash_overflow_after_reads_commits_and_survives_a_reopen`(Z=1, 한도 1에서 200회 중 다수가 한도 초과 → 모두
  commit, audit 통과, 디스크에서 다시 열어 20회 더 검색).

관측값: Z=2, `max_stash=16`에서 2000회 검색 최대 3, Z=2·3에서 약 79k 접근 최대 5·1
(`crates/sec-private-index/tests/stash.rs`). 통계적 보장이 아니라 실험값이므로 한도는 넉넉히 잡는다.

## 7. CKKS worker sandbox

`crates/sec-ckks/src/pool.rs`, `sandbox.rs`(워크스페이스에서 `unsafe`가 허용되는 유일한 모듈):

- **실행 파일 pin**: `O_NOFOLLOW | O_CLOEXEC`로 한 번 열고, 일반 파일·실행 가능·group/other 쓰기 금지·소유자가
  root 또는 서비스 euid인지 확인한 뒤 같은 fd를 해시해 설정된 SHA-256과 상수 시간 비교하고,
  `/proc/self/fd/N`으로 exec한다(해시한 바이트가 실행되는 바이트). 부모 디렉터리는 pin하지 않는다. 배포 빌드
  (`tools/build-openfhe-worker.sh`, `deploy/docker/Dockerfile`)는 OpenFHE를 정적으로 링크해 RUNPATH가 없으므로 pin이
  CKKS 코드 전체를 덮는다. 공유 라이브러리 OpenFHE로 빌드한 개발용 worker에서는 `libOPENFHE*.so`가 pin 밖이다(worker README).
- **실행 환경**: 고정 인자, 빈 환경 변수, cwd `/`, stdin/stdout pipe, stderr bounded drain.
- **pre_exec**: `PR_SET_NO_NEW_PRIVS`, `setsid`, fd 3 이상 CLOEXEC(`close_range`), `RLIMIT_CORE=0`, `RLIMIT_FSIZE=0`,
  `RLIMIT_NOFILE`(기본 64), `RLIMIT_AS`(기본 4 GiB), `RLIMIT_CPU`(기본 3600 s, soft 후 1초 뒤 hard), umask 077.
  Linux 외에서는 pool 시작을 거부한다(fail closed). `RLIMIT_CPU`는 worker 수명 전체 누적이라 장수 worker가
  이 한도로 죽을 수 있다.
- **pool 동작**: worker당 in-flight 1, bounded 큐(가득 차면 즉시 `BUDGET_EXCEEDED`), 요청 timeout·취소 시 kill 후
  교체하고 context cache를 버린다. 교체된 worker는 Hello/ContextInfo handshake에서 pin된 context digest를 다시
  제시해야 한다. malformed frame 등 일부 오류 코드는 worker를 폐기한다(`WorkerErrorCode::poisons_worker`).
- **context 검증**: `OpenFheWorkerBackend::connect`가 `ExportPublic`의 crypto context·public key로 digest를 재계산해
  worker의 자기 보고와 비교하고, 설정된 digest와 다르면 `CONTEXT_MISMATCH`(`crates/sec-ckks/src/backend.rs`).
  worker도 시작 시 deserialize된 context의 보안 수준·modulus를 HE 표준 표와 독립 비교한다(`docs/CRYPTO_PROFILES.md`).
- **복호 oracle 없음**: worker 명령은 Hello, ContextInfo, ExportPublic, Encrypt, ScoreBatch, Shutdown뿐이다.
  `--public-only` 모드는 비밀·평가 키를 읽지 않고 `ScoreBatch`를 거부한다. 실제 범위는 §2.6.
- **키 파일**: keygen은 0700 디렉터리에 `O_EXCL`·0600으로 쓴다(이미 있는 디렉터리는 worker 사용자 소유일 때만 받아 0700으로 좁힌다). serve는 키 디렉터리를 `O_NOFOLLOW|O_DIRECTORY`로
  한 번 열고 그 fd를 검사한다(디렉터리, 소유자가 worker euid 또는 root, 비밀 키를 읽을 때는 group/other 권한 없음 =
  0700, `--public-only`면 group/other 쓰기 금지). 키 파일은 그 fd 기준 `openat(O_NOFOLLOW)`로 열어 fd를 검사한다(일반
  파일, 소유자, 비밀·평가 키는 group/other 권한 없음, 크기 상한). 경로 구성 요소를 바꿔치기해 다른 파일을 읽게 할 수
  없다(시험 `real_openfhe.rs` `key_directory_must_be_private`).
- **로드 후 자기 격리(`workers/openfhe-ckks/src/confine.cpp`)**: `serve`는 키 디렉터리를 메모리에 읽은 직후, 첫 요청을
  받기 전에 두 층을 적용한다. 이후 worker가 하는 일은 stdin에서 frame을 읽고 계산해 stdout에 쓰는 것뿐이다.
  - Landlock(Linux 5.13 이상, LSM 활성): 실행 중 커널 ABI의 모든 파일시스템 권한(ABI 4부터 TCP bind/connect, ABI 6부터
    abstract unix socket·signal scope)을 다루고 허용 규칙이 없는 ruleset. 어떤 경로도 열기·만들기·지우기·실행할 수
    없다. Landlock은 호출 스레드와 그 뒤 만든 스레드에 적용된다. 격리 시점에 이미 있던 스레드(OpenMP 빌드)는 덮지 않으므로
    상태 줄에 그때의 스레드 수(`threads=N`)를 쓴다. 잠긴 빌드(`WITH_OPENMP=OFF`)는 `threads=1`이다.
  - seccomp-bpf(`SECCOMP_FILTER_FLAG_TSYNC`로 모든 스레드, TSYNC가 실패하면 `unavailable`): socket·socketpair·connect·
    bind·listen·accept, execve·execveat, ptrace·process_vm_*·pidfd_open·pidfd_getfd·kcmp, open·openat·openat2·creat·
    open_by_handle_at와 모든 생성·삭제·이름 바꾸기·링크·권한(chmod류와 `fchmodat2`)·소유자·확장 속성(POSIX ACL 포함,
    `setxattr`·`removexattr`류와 `setxattrat`·`removexattrat`) 변경, 다른 프로세스로의 signal(`kill`·`tgkill`·
    `rt_sigqueueinfo`·`rt_tgsigqueueinfo`는 worker 자신에게만 허용, `tkill`·`pidfd_send_signal`, fd owner를 정하는
    `F_SETOWN`·`F_SETOWN_EX`·`FIOSETOWN`·`SIOCSPGRP`), mount·pivot_root·chroot·unshare·setns, keyctl류, bpf,
    perf_event_open, userfaultfd, io_uring, memfd_create, personality가 `EPERM`이다. Landlock에는 권한·확장 속성 변경을
    다루는 권리가 없고 signal 범위는 ABI 6(Linux 6.12)부터라 이 항목들은 seccomp가 맡는다. 다른 syscall ABI(x86_64의
    x32·i386)는 프로세스를 죽인다. 이미 열린 fd의 read/write와 메모리 할당은 허용된다.
  - 각 층은 따로 실패할 수 있다. 쓸 수 없는 층은 stderr 한 줄(`confinement: landlock=abi-N|unavailable
    seccomp=on|unavailable threads=N|unknown`)로 보고하고 worker는 나머지 층과 rlimit으로 계속 동작한다(문서화된 graceful fallback).
    `openfhe-ckks-worker confinement-selftest`가 같은 격리를 적용한 뒤 파일 열기·디렉터리 열기·inet/unix socket·exec,
    자기 파일의 chmod·확장 속성 변경, 다른 프로세스로의 signal·`F_SETOWN`을 시도해 모두 거부되고 자기 자신에게는 signal을
    보낼 수 있는지 출력한다(시험 `real_openfhe.rs` `worker_confines_itself_after_load`).
  - 빌드는 `-fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=2 -fPIE -pie`, `-z relro -z now
    -z noexecstack`, x86_64에서 `-fcf-protection=full`을 쓴다(`workers/openfhe-ckks/CMakeLists.txt`).
  - 네트워크 namespace(`unshare(CLONE_NEWNET)`)는 쓰지 않는다. 비특권 user namespace가 필요하고 배포마다 허용 여부가
    다르다. seccomp가 socket 생성을 막아 같은 효과를 낸다.
- **fake backend 분리**: `FakeBackend`(feature `testing`)는 `real_backend=false`와 "FAKE-plaintext-NOT-ENCRYPTED"
  표식을 가진다. `ensure_backend_allowed`(RealOnly)와 `sec-policy`의 `allow_fake_ckks=false` 기본값이 운영에서
  fake 결과를 거부한다(`crates/sec-policy/src/checks.rs`).

## 8. nonce 안전성

### 8.1 관리형 AEAD (`managed_payload`)

- nonce = `u32be(writer_epoch) || u64be(base + counter mod 2^64)`, 하위 키 = `HKDF(managed master; purpose=ManagedAead{writer_epoch},
  collection, incarnation, key_id, key_epoch)`에 tenant를 결합한 것(`with_tenant`, `crates/sec-service/src/keyring.rs`. nonce 형식은 `crates/sec-crypto/src/nonce.rs`). 서로 다른 writer epoch는 서로 다른
  하위 키와 다른 nonce prefix를 쓴다. `writer_epoch = 0`은 클라이언트 키 envelope 전용이며 서비스 keyring은 writer epoch 0을 `INTERNAL`로 거부한다.
  `base`는 writer epoch를 등록할 때마다 OS CSPRNG로 새로 뽑는 64비트 값이다(아래 8.2의 2차 방어선).
- writer epoch는 그 키를 처음 봉인할 때 DB에서 `(key_id, key_epoch)`별로 durable 할당되고, 항상 DB 최대값과 nonce floor 최대값보다 크다(`register_writer_above`, `nonce_usage.max_writer_epoch`,
  `nonce_writers`). counter 범위는 `nonce_ranges`에 예약된 뒤에만 쓴다(`crates/sec-state/src/pg/mod.rs`,
  `nonce_alloc.rs`). 봉인하는 프로세스마다 새 writer epoch를 등록하므로 재시작 후 같은
  `(writer_epoch, counter)`가 나오지 않는다(conformance `nonce_ranges_survive_restart`, `writer_epoch_above_floor`). 봉인하지 않는 관리 명령은 writer epoch를 등록하지 않는다.
- `(key_id, key_epoch)`별 총 사용량은 DB에서 집계해 기본 `2^32`로 제한한다(`DEFAULT_MANAGED_KEY_LIMIT`, 초과 시
  `BUDGET_EXCEEDED`). 이 계수는 같은 key id를 쓰는 모든 tenant·collection이 공유한다(§3.4, RECOVERY.md §8).
- 관리형 열기는 tenant를 binding한 envelope v3만 받는다. tenant 없는 v2 관리형 envelope은 이 코드베이스에서 만들어진 적이 없으므로 받아들이지 않는다(downgrade 경로 제거). v2를 봉인하던 `ManagedAead`는 시험 전용 참조 모델이다.

### 8.2 백업 복원과 새 incarnation

- DB 복원은 writer 표와 사용량을 과거로 되돌린다. 같은 incarnation에서 같은 writer epoch로 암호화를 재개하면 같은 하위 키·같은 nonce가
  다른 평문에 다시 쓰일 수 있다. 방어는 네 겹이다.
  (a) KDF info에 `incarnation_id`를 묶는다.
  (b) export에서의 import는 새 collection과 새 incarnation을 요구한다(`crates/sec-policy/src/collection.rs` `check_import_source`: 원본과
  collection_id 또는 incarnation_id가 같으면 거부, `restore` 권한 필요).
  (c) DB 밖 append-only nonce floor 파일(`nonce_floor_path`, `crates/sec-service/src/nonce_floor.rs`)이 사용한 writer epoch를 기록하고, 새 writer epoch는 항상 그 위에서 할당된다. 따라서 floor가 남아 있는 한 **어떤 백업을 몇 번 복원해도** floor에 기록된 (하위 키, nonce)는 다시 쓰이지 않는다. 동시에 floor는 복원(DB < floor), 외부 writer(DB > floor + 진행 중 등록), floor 손실(floor에 기록 없음 + DB에 writer 있음), 실행 중 rollback(lease 시작 < high water)을 감지해 그 키의 관리형 쓰기를 durable하게 정지한다(`RECOVERY_REQUIRED`, fail closed). 정지는 재시작으로 풀리지 않는다.
  (d) 등록마다 무작위 counter base: floor가 볼 수 없는 경우(floor 파일이 DB와 함께 같은 snapshot으로 복원됨, 또는 floor를 잃고 DB도 복원된 상태에서 운영자가 승인함)에 같은 writer epoch가 두 번 발급되어도, 두 등록의 nonce 구간이 겹칠 확률은 약 (n1 + n2) / 2^64다(n1, n2는 각 등록의 봉인 수, 둘의 합은 키 한도 `2^32` 이하이므로 최악 약 2^-32).
- 정지 해제는 `qdrant-sec admin reincarnate`(새 무작위 collection·incarnation id, 새 하위 키, RECOVERY.md §9) 또는 `qdrant-sec admin nonce-anchor --acknowledge-suspension`(운영자 승인: floor·DB 위의 writer epoch를 등록한 뒤 해제)이다.
  reincarnate가 만든 incarnation의 면제는 그 키의 다음 정지가 기록되면 사라진다. 그 identity는 무작위이므로 같은 백업을 다시 복원하고 다시 reincarnate해도 재현되지 않는다(시험 `keyring.rs` `double_restore_never_reuses_a_nonce`).
  관리 명령은 별도 프로세스지만 실행 중인 서비스가 floor를 이어 읽으므로 재시작 없이 반영된다(`admin_floor_changes_reach_a_running_service`).
- 관리형 키가 설정되면 `dev_mode`가 아닌 한 `nonce_floor_path`는 필수다(`config.rs` 검증). 정지 상태는 `GET /readyz`의 `managed_writes`(관리형 키가 있을 때만, 정지되면 `false`)로 보인다. `ready`는 바뀌지
  않는다. 평문·private·클라이언트 프로파일은 계속 동작하므로 서비스를 트래픽에서 빼지 않는다(`ManagedSealer::restore_detected`).
- **남는 위험:** floor는 한 호스트의 파일이다. 여러 호스트의 인스턴스가 같은 DB로 관리형 쓰기를 하면 서로를 외부 writer로 감지해 멈춘다(안전 쪽 실패). floor를 DB와 함께 snapshot 복원하면 감지하지 못하며 nonce 분리는 (d)의 확률적 보장뿐이고, 서버 head rollback도 감지되지 않는다. floor는 DB 백업과 분리된, 호스트 손실에도 남는 저장소에 둔다. 비어 있는 DB(관리형 writer 없음)와 빈 floor의 조합은 새 배포와 구별되지 않는다.

### 8.3 클라이언트 키

- client payload와 일반 seal은 OS CSPRNG의 96-bit random nonce를 쓴다. 키 epoch당 사용량은
  `ClientNonceBudget`(한도 `2^32 − 1`, 초과 시 `BUDGET_EXCEEDED`)로 세고, private index에서는 HNSW bucket 키·결과
  bucket 키·checkpoint 키 각각의 카운터를 checkpoint 평문에 저장한다(`crates/sec-crypto/src/aead.rs`,
  `crates/sec-private-index/src/checkpoint.rs`).
- ORAM bucket과 checkpoint nonce는 operation마다 OS RNG로 뽑은 32바이트 `op_seed`에서
  `ChaCha20Rng(HKDF(op_seed; OpSeed(purpose)))`로 만든다. 같은 operation의 재실행은 같은 (키, nonce, AAD, 평문)을
  다시 만들므로 같은 암호문이 나온다(nonce 재사용이 아님). 다른 operation은 독립 op seed를 쓴다.
- journal은 operation마다 `HKDF(journal 키, header)`로 별도 키를 만들고 random nonce로 몇 번만 seal한다.
- 오래된 checkpoint로 되돌린 클라이언트는 카운터가 과거로 가지만, 서버 head의 checkpoint commitment·revision과
  맞지 않아 `STALE_REVISION`/`INTEGRITY_VIOLATION`으로 진행하지 못한다(설계 §14).

## 9. 스펙과의 차이

| 항목 | 스펙 | 구현 | 이유·상태 |
| --- | --- | --- | --- |
| 복원 감지 floor | 스펙 §19: owner가 보관한 freshness floor와 비교, §17: 복원 후 새 writer epoch 확보 | DB 밖 floor 파일(`nonce_floor_path`), writer epoch를 DB·floor 최대값 위에서 할당, 복원·다른 인스턴스 writer·floor 분실(`unanchored`) 감지와 `suspend` 기록(fail closed), 등록마다 무작위 counter base, 해제는 `admin reincarnate`·`admin nonce-anchor --acknowledge-suspension`(§8.2) | floor는 호스트 로컬 파일이라 여러 호스트의 관리형 writer는 서로 `foreign`으로 멈춘다(공유 floor 미구현). floor를 DB와 함께 복원하면 감지하지 못하고 nonce 분리는 무작위 counter base의 확률적 보장뿐이다. 범위 끝은 floor에 기록하지 않음(writer epoch 비재사용으로 충분) |
| 요청 nonce | 스펙 §11: 요청 nonce와 idempotency key를 별도 필드로 | 별도 필드로 digest에 결합되고, 쓰기와 같은 트랜잭션에서 만료 + skew까지 DB에 예약(§4). 앞에 인스턴스별 메모리 표(상한 `max_replay_entries`, tenant별 `max_replay_entries_per_tenant`) | 재시작·다중 인스턴스를 넘어 한 번만 받는다 |
| 요청 binding | 스펙 §11: 일반 요청이 tenant·collection·request_id·expected revision·policy digest를 묶고, 커밋된 요청의 정확한 재시도는 만료 뒤에도 원래 receipt | `RequestMeta`(만료·nonce·policy digest·expected revision)는 `write_records`·`delete_records`와 private 경로만 받는다. `delete_collection`·`create_export`·`rotate_key`는 binding이 없다. `create_export`는 `request_id`와 요청 digest로 멱등이고(SPEC.md), `delete_collection`은 `request_id`로 멱등이고 `rotate_key`는 같은 `request_id`의 재시도가 이어서 수렴한다(SPEC.md "request_id 멱등성", RECOVERY.md §11.3). 비-private 관리형 operation의 receipt는 `history_retention_ms` 뒤 GC되므로 그 뒤의 재시도는 receipt 대신 만료 오류다(RECOVERY.md §11.2, §14) | 관리 연산은 관리 권한 principal만 부르며 응답 유실 시 상태 조회(`GET`)로 결과를 확인한다. 이 연산들에 `RequestMeta`를 넣는 것은 wire 변경이라 보류 |
| 저장소 링크 TLS | 스펙 §16: 저장소·projection은 파생·비신뢰 | PostgreSQL은 `database.tls`(`auto`·`verify_full`·`disable`), Qdrant·compat upstream·SDK·legacy scroll은 원격 `http://` 거부와 사설 CA(§1) | `verify_full`로 실제 TLS 연결을 맺는 시험은 개발 PG에 TLS가 없어 없다. 평문으로 떨어지지 않음만 시험(`postgres_verify_full_never_falls_back_to_plaintext`). PG channel binding은 쓰지 않는다 |
| 감사·관측 | 스펙 §17: 감사 이벤트 | 비동기 bounded writer, `audit.on_failure`(fail_open·fail_closed), compat 이벤트에 연산 분류와 대상 pseudonym(컬렉션 이름 SHA-256 앞 16 hex) | `/metrics`는 별도 리스너로 선택(§4). fail_open이 기본이다. projection 지연 메트릭은 없다 |
| `client_ckks_storage` state head | 스펙 §10: owner 서명 또는 프로파일 관리 authority | 레코드 쓰기 head는 서비스 authority가 서명(owner 서명 head 없음). 레코드는 owner record version을 묶은 owner 서명(v2)이고, SDK가 읽기에서 서명과 `RecordFreshness` 기준점으로 rollback·부활을 검사(§2.3). 서명 검증의 owner 키는 SDK의 owner 키 고정(`owner_key`)이나 기준점의 매니페스트 고정으로만 운영자와 독립이다 | owner 서명 head는 쓰기마다 owner 왕복 필요. head로만 탐지할 수 있는 레코드 숨김·누락과 기준점이 보지 못한 상태는 남는다 |
| 레코드 서명의 수명 | 스펙 §10: owner 서명 레코드 | 쓰기 시에만 검증. `admin reincarnate`는 `trusted_ckks` 레코드의 옛 서명을 제거하고 계보 표시를 넣지 않음 | 계보 표시는 레코드 형식 변경이 필요해 보류(§4) |
| key rotation과 매니페스트 | 스펙 §19: key epoch는 매니페스트에 고정 | `RotateKey`는 설정의 최신 epoch로 새 authority 서명 매니페스트(manifest·policy revision +1)를 먼저 저장한 뒤 재암호화. 쓰기는 매니페스트의 epoch로만 seal하고, 계획한 매니페스트가 commit 시점의 head와 다르면 `STALE_REVISION`(`WriteOp::manifest_digest`) | 매니페스트와 envelope의 epoch가 항상 일치 |
| 응답 크기와 export | 스펙 §18: `max_response_bytes`, 큰 export는 paging | 컬렉션 범위 응답(레코드·검색·export·window)이 manifest `max_response_bytes`를 넘으면 `LIMIT_EXCEEDED`. 큰 컬렉션은 `paged: true` export로 받는다: 서명된 매니페스트가 먼저 오고, 고정된 상태를 응답 한도 안의 쪽으로 읽은 뒤 `finish`로 끝낸다. SDK는 모든 쪽의 항목 수와 content digest가 매니페스트와 같을 때만 완료로 본다. 서버는 레코드를 `max_response_bytes / max_record_bytes`(8~256) 단위 쪽으로 읽으며 항목마다 JSON 크기를 누적해, 한도를 넘는 즉시 중단한다(서버 메모리는 응답 한도 + 한 쪽). 중단된 export는 동결을 푼다 | 한 응답 export는 큰 컬렉션에서 `LIMIT_EXCEEDED`이고 paged export를 쓴다(`batch_export_replay.rs` `paged_export_*`). 한도 시험은 `routes_mem.rs` `response_limit_and_admin_operations` |
| CKKS 공개 재료 한도 | 스펙 §18: `max_public_context_bytes`, `max_eval_key_bytes` | 컬렉션 생성·import·reincarnate에서 매니페스트의 context가 worker에 load된 실제 크기를 넘지 않는지 검사: 공개 context(`export_public` 바이트) > `max_public_context_bytes`, 또는 평가 키(`eval_mult_key.bin`+`eval_sum_key.bin` 파일 크기) > `max_eval_key_bytes`이면 `LIMIT_EXCEEDED`(`ckks.rs` `check_manifest_limits`) | 평가 키 크기는 시작 시 `key_dir`의 파일 크기로 잰다. 서비스가 읽지 못하는 파일은 0으로 세고, key 디렉터리 없이 주입된 backend는 이 검사를 생략한다. context 재료는 설정에서 오므로 요청 decode 한도가 아니라 수용 한도다(`routes_mem.rs` `ckks_public_context_limit_is_enforced_at_create`) |
| 할당량 | 스펙 §18: 준비 데이터·보존 receipt·export quota(저장소 고갈) | `[quotas]`가 tenant별로 컬렉션 수(기본 10,000, 삭제 뒤 정리 전까지 포함), 보존 operation 행 수(기본 무제한), 동시 export 수(기본 8)를 제한한다. DB에서 모든 인스턴스를 합쳐 검사하고 넘으면 `BUDGET_EXCEEDED`다. 재시도·private commit·복구·abort·abandon·삭제는 할당량으로 거부하지 않는다. 컬렉션마다의 구조적 상한도 그대로다: (1) 준비 데이터: 컬렉션당 열린 private 세션은 하나이고, staged bucket은 index tree의 bucket 수 × 고정 bucket 크기를 넘을 수 없으며, 검색 writeback은 `private_writeback_bytes`로 제한, 끝난 세션의 staged 데이터는 commit·abort·GC로 지운다. (2) 끝난 operation(aborted, 세션 없는 비-private commit)·read window·export 기록·outbox·owner 요청 기록은 `history_retention_ms`·`outbox_retention_ms`로 시간 상한이 있다(RECOVERY.md §11.2). (3) export: private 컬렉션은 동시에 하나(동결), 응답 메모리는 `max_response_bytes` 안. 동시성은 전역·tenant permit으로 제한한다 | committed private operation의 compact receipt는 스펙 §15대로 incarnation 수명 동안 남으므로 보존 operation 할당량을 주면 오래 쓴 private 컬렉션이 새 세션을 거부당한다(컬렉션 교체가 필요). 그래서 기본은 무제한이다. import와 키 회전은 할당량에서 멈추고 같은 요청을 다시 보내면 이어진다 |
| owner open·abandon 재전송 | 스펙 §13·§15: owner가 operation 시작·포기를 결정 | 서명 메시지에 `expires_at_unix_ms`(요청 TTL + skew 이내)를 넣고, 서버가 메시지 digest를 만료 + skew까지 컬렉션별로 durable하게 기록한다. open 서명 하나는 세션 하나만 열고, abandon 서명은 한 번만 실행된다(RECOVERY.md §4.2, §7.1) | 가로챈 owner 요청으로 컬렉션을 `RECOVERY_REQUIRED`로 되돌리거나 나중의 미해결 operation을 포기시킬 수 없다 |
| import 계보 | 스펙 §19·§21: export manifest로 계보 기록 | 서버는 `source`(서명된 export manifest)의 서명(export authority)·tenant·profile·새 collection/incarnation만 검사한다. 응답의 `source_export_id`·`source_collection_id`·`source_incarnation_id`·`source_content_digest`는 그 manifest를 그대로 옮긴 것이다 | **검증되지 않은 주장이다.** 가져온 레코드는 새 identity로 다시 묶이거나 재암호화되므로 서버는 그것이 그 export(content digest)에서 왔는지 확인하지 않는다(확인할 수도 없다). 계보는 owner가 export 항목 digest를 검증하고 서명하는 마이그레이션 인증서(MIGRATION.md §2.5)로만 주장한다 |
| compat passthrough | 스펙 §16: Qdrant 호환 경로 | 기본 꺼짐. 켜면 평문 컬렉션을 tenant namespace로 바꿔 전달(§3.4) | namespace 밖의 기존 Qdrant 컬렉션은 보이지 않음 |
| 복호 authority의 plan binding | 스펙 §12.3: 승인된 operation ID·query 서명·context·revision·기대 개수에 binding된 결과만 처리 | worker는 context digest·query digest·기대 개수·metric만 검사. owner 질의 서명은 `sec-policy`가 검증하고 operation id·revision은 worker가 검증하지 않음 | worker는 owner 키를 모른다. 결과적으로 서비스가 신뢰 경계 안에 있다(§2.6) |
| CKKS API 수준 oracle | 스펙 §4.2·§12: 복호 권한을 승인된 plan으로 제한 | 같은 context의 컬렉션에 쓰기·검색 권한이 있으면 훔친 암호문을 ingest하고 `e_i` 질의로 평문 점수를 받아 복원 가능. 완화: `[[ckks.contexts]] tenants`로 context를 tenant에 한정 | tenant 범위 밖은 차단, 같은 tenant 안은 남음. 컬렉션별 키는 미구현(§2.6) |
| worker 격리 | 스펙 §12.4: 네트워크·파일 접근 제한을 가능한 한 유지 | rlimit·no_new_privs·fd 정리·exe pin, 키 로드 후 Landlock + seccomp 자기 격리(파일 열기·네트워크·exec 금지, §7) | uid 분리는 없다(worker는 서비스와 같은 uid로 실행된다). 커널이 Landlock·seccomp를 지원하지 않으면 그 층이 빠진다(stderr에 표시). 배포 예시는 서비스와 worker 전체를 non-root 컨테이너(`deploy/docker/Dockerfile`, `deploy/compose/compose.yaml`: 읽기 전용 root, `cap_drop: ALL`, `no-new-privileges`) 또는 sandbox된 systemd unit(`deploy/systemd/qdrant-sec.service`)으로 가둔다(`docs/OPERATIONS.md` §1) |
| `ids_visible` | 스펙 §9: 결과 ID가 서버에 공개될 수 있다는 별도 계약 | 결과 ORAM을 항상 사용, 결과 ID를 보내는 경로 없음 | 계약보다 강함. 향후 ID 공개 최적화를 넣으면 이 문서를 고친다 |
| managed projection의 논리 ID | 설계 §8: payload = 공개 필드 + `_sec_rev` | `_sec_lid`(논리 ID 평문)도 저장 | 검색 결과의 point→논리 ID 검증용. Qdrant가 논리 ID를 봄(§2.1) |
| 비-private 상태 rollback | 스펙 §15·§19: 클라이언트 또는 owner의 외부 기준점으로 rollback 감지 | private 프로파일은 checkpoint로 감지. `client_ckks_storage`는 owner record version(서명 v2)과 SDK `RecordFreshness` 기준점으로 기준점이 본 레코드의 rollback·부활을 감지(§2.3). 비-private 컬렉션의 head rollback·삭제 부활은 SDK의 선택적 `HeadFreshness` 기준점이 본 상태에 대해 감지(§4). envelope AAD에는 version 없음 | 기준점은 클라이언트가 켜야 하고, head를 그대로 둔 채 옛 관리형 암호문으로 바꾸는 것은 미탐지(§4). `client_ckks_storage`의 숨김·누락은 미탐지 |
| 서버 prepared 단계와 recovery binding | 스펙 §14.2 4단계, §15: 서버가 prepared commit을 기록하고 recovery 승인이 원 요청·ciphertext digest를 binding | 서비스는 `prepare_commit`을 부르지 않는다. grant의 `original_commit_digest`는 비어 있고 recovery commit의 원본 일치 검사는 실행되지 않는다. recovery의 같은-writeback은 클라이언트 전용 보장이다(§6.3) | 검증 전 prepared 기록은 서명은 맞지만 잘못된 commit이 정상 commit을 `REPLAY_CONFLICT`로 막게 하므로, 검증을 마친 commit만 prepared로 남기는 commit마다 트랜잭션이 둘이 된다. 막을 상대가 owner 자신뿐이어서 도입하지 않는다. |
| 세션 lease | 스펙 §13.2: 세션 lease | 고정 기한이 아니라 진행 기준: read window·stage가 받아들여질 때마다 세션 자신의 TTL(서비스 `max_session_ttl_ms` 이하)만큼 다시 시작(RECOVERY.md §4.1) | 느린 링크에서 큰 index(N=10k)의 검색·recovery replay가 lease 하나에 끝나지 않아도 진행하는 동안은 살아 있다. 진행이 멈춘 세션은 TTL 뒤 만료 |
| stash 초과 처리 | 스펙 §13.2: 데이터를 버리지 않고 연산을 안전한 상태로 정리한 뒤 오류 | genesis에서만 오류. 검색 뒤 초과는 commit하고 checkpoint에 패딩 없이 저장(soft bound, §6.5) | read 이후 거부하면 결정적 재실행이 같은 overflow를 만나 컬렉션이 갇힘. 대가로 로컬 checkpoint 크기가 stash 크기를 드러냄 |
| leakage sentinel | 스펙 §22: WAL·DB dump·Qdrant storage·로그·worker stderr에 평문 sentinel 0건 | `sec-service/tests/leakage.rs`: DB row 전체, `pg_dump`(`SEC_REQUIRE_PG`면 필수), 클러스터 WAL(SQL `pg_read_binary_file` 또는 데이터 디렉터리. 같은 트랜잭션의 public marker를 반드시 찾는 양성 대조가 있고, `SEC_REQUIRE_PG`면 필수), Qdrant storage 디렉터리(`SEC_REQUIRE_QDRANT`면 필수)와 projection snapshot, trace 로그, audit, OpenFHE worker stderr(keygen 출력과 pool worker 전부. `testing` 기능의 tap으로 복사) | 운영 pool은 stderr를 버린다(바이트 수만 셈). 시험의 stderr 검사는 worker가 진단 문자열 외에 평문을 쓰지 않는다는 근거다 |
| 질의 재사용 정책 | 스펙 §12.3: 반복·적응적 질의는 별도 정책 | 서명된 CKKS 질의는 만료·filter·`with_public`에 묶이고 만료까지 request id당 한 번(DB에 예약, 인스턴스·재시작을 넘어 유효, §4). `[ckks.query_budget]`이 컬렉션당 채점 질의 수를 제한(§2.6) | 예산은 기본으로 꺼져 있다. 질의 내용에 따른 적응적 정책은 없다 |
