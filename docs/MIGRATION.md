# 레거시 → v2 이전 (스펙 §21, `qdrant-sec-migrate`)

레거시 qdrant-sec의 디렉터리·Qdrant WAL을 v2에서 그대로 열지 않는다. 컬렉션마다 **새 collection과 새
incarnation**을 만들고 검증된 import로 옮긴다(스펙 §21.1). 도구는 `crates/sec-migrate`(bin `qdrant-sec-migrate`)이고,
client 키가 필요한 변환은 모두 owner의 프로세스에서 owner의 키로 실행된다. 서비스 운영자 권한만으로 client 키
데이터를 재암호화하지 않는다.

- 구현: `crates/sec-migrate/src/{scroll,inventory,verify,extract,import,validate,certificate,run}.rs`
- 시험: `crates/sec-migrate/tests/{inventory_verify,e2e,legacy_fixtures,cli}.rs`
- 레거시 형식: `docs/legacy/01-legacy-encodings.md`, `docs/legacy/04-policy-api-tests.md`

## 1. 무엇이 이전되고 무엇이 legacy에 남는가

`inventory`가 컬렉션마다 판정(`Verdict`)을 낸다. 이전 경로(`MigrationPath`)는 네 가지다.

| 레거시 데이터 | v2 프로파일 | 경로 | 필요한 것 |
| --- | --- | --- | --- |
| 관리형 payload·metadata (`payload/aes-256-gcm@v1`, `metadata/aes-256-gcm@v1`) | `managed_payload` | `managed_reencrypt` | 레거시 resource key(keyring), trusted migration worker 승인(`--worker-auth`), 목적지 managed key |
| trusted CKKS sidecar (`vector/openfhe-ckks@v1`) | `trusted_ckks` | `trusted_ckks_plaintext_ingest` | 위와 같음 + 목적지 CKKS context |
| client AEAD payload, client CKKS sidecar(검색에 쓰지 않는 저장용) | `client_ckks_storage` 등 client 키 프로파일 | `client_rebind` | owner의 레거시 키 또는 평문 export(`--plaintext`), 새 owner 키 |
| private HNSW + 결과 ORAM | `private_ann_ids_visible` / `private_ann_ids_hidden` | `private_rebuild` | owner의 평문 export(`--plaintext`), 새 owner 키, 새 `state_dir`(새 키·배치·position map) |

다음은 **legacy 서비스에 남는다**(판정 `StaysOnLegacy`, 이유가 보고서에 적힌다).

- **검색에 쓰는 client CKKS 컬렉션**: 레거시는 서버가 client CKKS 질의 점수를 계산했지만 v2
  `client_ckks_storage`는 저장 전용이다(서버가 client CKKS 암호문을 채점할 수 없다, capability 표). 같은 신뢰 모델의
  검색 기능이 없으므로 남긴다(`inventory_verify.rs`).
- **blind index 정확 일치 필터**(`metadata/blind-index-hmac@v1`를 필터로 쓰는 컬렉션): v2에 대응 capability가 없다.
  필터로 쓰지 않으면 token을 옮기지 않고 이전한다(보고서 note).
- **private V2 fixed-capacity append**, **분산 owner·resharding**: v2 초기 릴리스에 없다(스펙 §9).
- trusted CKKS와 client CKKS가 섞인 컬렉션, 관리형 데이터가 client·private 프로파일과 섞인 컬렉션: v2는 컬렉션마다
  프로파일 하나다. owner가 먼저 나눈다.
- 읽을 수 없거나 지원하지 않는 envelope가 하나라도 있는 컬렉션, capability 표에서 사용 중인 API를 지원하지 않는
  컬렉션.

## 2. 절차 (스펙 §21.2)

목적지 서비스 접속은 환경 변수 `SEC_URL`, `SEC_TOKEN`, `SEC_AUTHORITY_KEY`(`SecClientBuilder::from_env`)로 한다.
key·keyring·평문 파일은 모드 `0600`이어야 한다.

### 2.1 Inventory·Compatibility

```sh
qdrant-sec-migrate inventory --descriptor D.json (--scroll-file F... | --legacy-url U --legacy-api-key-file K) --out report.json
```

- 입력은 레거시 컬렉션 descriptor(이름, crypto collection id, distance, 사용 API, cluster mode, 동결 여부, 서명된
  private 매니페스트)와 scroll 결과(파일 또는 레거시 REST scroll)다.
- 레거시 REST scroll(`--legacy-url`)은 loopback 호스트에만 평문 `http://`를 허용한다. 원격 레거시 Qdrant는
  `https://`로 접속하고 사설 CA는 `SEC_LEGACY_CA_FILE`(PEM)로 준다. 신뢰하는 내부망에서 평문이 꼭 필요하면
  `SEC_LEGACY_ALLOW_INSECURE_HTTP=1`을 명시한다. scroll은 proxy와 redirect를 따르지 않고, 한 쪽 응답은
  `Content-Length` 유무와 무관하게 읽는 동안 크기 한도로 끊는다(`crates/sec-migrate/src/scroll.rs`).
- 보고서: provider·키·context·서명 key id별 개수, 필드·벡터 inventory, capability 요구 사항과 지원 여부, 판정.
  평문은 들어가지 않는다.

### 2.2 Verify

```sh
qdrant-sec-migrate verify --descriptor D.json SOURCE [--trust T.json] [--keyring K --worker-auth A]
```

레거시 envelope와 서명을 `sec_crypto::legacy`로 검증한다(레거시 KAT: `crates/sec-crypto/tests/legacy_vectors.rs`).

### 2.3 Freeze·Run

1. **원본 동결**(스펙 §21.2 3–4): 레거시 컬렉션의 쓰기를 막고, private이면 검색도 막고 미해결 세션을 정리한 뒤,
   descriptor에 `source_frozen: true`를 둔다. 아니면 `run`이 `STALE_REVISION`으로 거부한다. **이 플래그는 운영자의
   주장이며 도구가 동결을 강제하거나 증명하지 않는다.** `--legacy-url`로 레거시를 직접 읽는 경우 `run`은 검증 뒤
   원본을 다시 읽어 source digest를 비교하고, 달라졌으면 목적지를 지우고 `STALE_REVISION`("the legacy source changed
   during the migration")으로 실패한다. 같으면 인증서에 `source_rechecked: true`를 기록한다. scroll 파일 입력은 다시
   읽을 원본이 없으므로 `source_rechecked: false`(운영자 주장만)다. 전환 뒤 오래된 원본·클라이언트·lease의 거부는
   레거시 쪽 동결(§2.6)로만 보장된다.
2. 목적지 계획(`plan.json`, `DestinationPlan`): tenant, display name, public field allowlist, 평문 필드 처리
   (`protect`(기본)/`reject`/`drop`), limits, managed key, CKKS profile·result mask, private 파라미터(`state_dir`는
   존재하지 않아야 함, capacity·payload 상한), 검증 계획(`validation`: sample 8, top_k 5, `min_recall` 0.8,
   `require_search_check`).
3. 실행:

```sh
qdrant-sec-migrate run --descriptor D.json SOURCE --plan plan.json --owner-keys owner.key \
  --certificate-out cert.json [--trust T] [--keyring K --worker-auth A] [--plaintext S] \
  [--ckks-worker W --ckks-key-dir DIR]
```

`run`은 inventory → verify → extract(owner 측) → import(`sec-client`로 새 collection 생성·쓰기 또는 private
bulk build) → validate → 인증서 서명을 순서대로 한다. 목적지 컬렉션을 만든 뒤 어느 단계에서든(쓰기, 상태 조회, private
bulk build·head 확인, 검증, 원본 재확인) 실패하면 그 컬렉션을 지운다(반쯤 들어간 컬렉션을 결과처럼 남기지 않는다).
private이면 새로 만든 `state_dir`도 지운다. `state_dir`는 목적지를 만들기 전에 배타적으로(0700) 만들며, 이미 있으면
`ALREADY_EXISTS`로 거부하고 그 디렉터리는 건드리지 않는다(같은 계획으로 동시에 돈 다른 실행의 상태를 지우지 않는다). 오류 메시지는 목적지가 "was deleted", "was not created", "could NOT be
deleted" 중 무엇인지 밝힌다(마지막이면 운영자가 직접 지운다).

- **`client_ckks_storage` 목적지**: `--ckks-key-dir`는 owner가 만든 클라이언트 CKKS key 디렉터리(비밀 키 포함,
  `ClientCkksContext::load`)다. 매니페스트의 context digest는 이 클라이언트 context이며, 목적지 서비스가 같은 digest의
  서비스 context를 갖고 있으면(운영자가 복호할 수 있는 context) `CONTEXT_MISMATCH`로 거부하고, 계획의 `ckks_profile`이
  key 디렉터리의 profile과 다르면 역시 거부한다. 레코드는 owner record version(쓰기 배치마다 증가)을 붙여 서명한다
  (SECURITY_MODEL §2.3).
- **payload 경로 충돌**: 평탄화 뒤 같은 경로가 두 번 나오거나 한 경로가 다른 경로의 접두어이면(`a`와 `a.b`, 예:
  `{"a.b": 1, "a": {"b": 2}}`) 한쪽을 덮어쓰지 않고 `INVALID_ARGUMENT`로 거부한다.

### 2.4 Validate (스펙 §21.2 6)

- 레코드 수, 매니페스트·policy digest, key binding(envelope key id·epoch, context digest, owner 서명(v2, owner record
  version 포함), 새 identity의 AAD), 표본 payload·벡터 비교, 검색 품질.
- private 목적지의 검색 품질은 **production이 아니라 검증 replica**에서 잰다(스펙 §21.2: 검증 질의를 production
  checkpoint로 돌리지 않는다). `run`은 같은 평문으로 별도 replica 컬렉션(형제 디렉터리 `<state_dir>.validation-replica`)을
  bulk build해 검색하고, 끝나면 replica 컬렉션과 디렉터리를 지운다. production에는 head·checkpoint 확인만 하므로
  production의 access revision은 bulk build receipt 그대로다. replica가 없으면 검색 품질은 "not run"이다.
- 검색 품질은 원본 벡터의 brute-force oracle 대비 평균 recall@k다. **점수 기준**으로 센다: 반환된 hit의 oracle
  점수가 k번째 oracle 점수 − `1e-6·max(1, |kth|)` 이상이면 맞은 것으로 본다. 따라서 동점(정확한 중복 벡터)의 다른
  사본을 돌려준 올바른 엔진이 감점되지 않는다(`validate.rs` `OracleAnswer`, 시험
  `recall_is_score_based_so_tied_copies_are_interchangeable`). 벡터가 없는 표본은 질의에서 빠지고 평균의 분모에도
  들어가지 않는다. 실행한 질의가 0이면 "not run"으로 기록한다.

### 2.5 인증서 (스펙 §21.2 7)

owner가 원본 계보(레거시 컬렉션, crypto collection id, 경로, provider, 레거시 키, 개수, source digest, 레거시
checkpoint)와 목적지(collection, incarnation, manifest·policy digest, revision, root, checkpoint commitment)와 검증
결과를 묶은 인증서에 서명한다(domain `MIGRATION_CERTIFICATE`, CRYPTO_PROFILES §2).

```sh
qdrant-sec-migrate check-certificate --certificate cert.json --owner-key owner-signing-key.json [--online] [--descriptor D.json SOURCE] [--plaintext S]
```

서명·형식·내부 digest를 확인하고, `--online`이면 목적지의 현재 검증된 상태와, 원본을 주면 원본과도 일치하는지
확인한다. 출력은 신뢰 근거와 동결 상태(`rechecked unchanged` / `operator-asserted`)를 밝힌다.

인증서 형식 v2(`qdrant-sec-migrate/certificate/v2`)는 **가져온 평문이 레거시 데이터와 무엇으로 묶이는지**
(`trust_basis`)를 기록한다.

| `trust_basis` | 의미 | 조건 |
| --- | --- | --- |
| `legacy_decryption` | 도구가 레거시 키로 레거시 암호문을 직접 복호했다(관리형·trusted CKKS를 keyring으로 이전) | `plaintext_digest` 없음, `private_rebuild`가 아님 |
| `owner_attested_plaintext` | owner가 준 평문 export(`--plaintext`)를 썼다. 도구는 레거시 client 암호문을 복호할 수 없으므로 평문이 원본과 같다는 것은 owner의 주장이다 | `plaintext_digest`(평문 export의 canonical digest) 있음 |

`--plaintext`를 주면 `check-certificate`가 그 파일의 digest를 다시 계산해 인증서와 비교한다
(`verify_certificate_plaintext`). 평문 export의 각 값은 레거시 client 암호문 길이와 맞아야 한다(AEAD 암호문 길이 =
평문 길이 + 16, 다르면 `INTEGRITY_VIOLATION`). 이는 편집된 export를 일부 거르지만 같은 길이의 다른 평문은 거르지
못한다. 한 컬렉션에서 두 근거가 섞이면 더 약한 `owner_attested_plaintext`로 기록한다. 조건을 어긴 인증서는
`INTEGRITY_VIOLATION`이다.

### 2.6 Switch·Observe

클라이언트 라우팅을 바꾸고 원본은 읽기·쓰기 차단 상태로 보존한다. 오류·recall·지연·복구를 관찰한 뒤 보존 정책에
따라 원본을 정리한다. private은 검증용 shadow query를 production checkpoint로 돌리지 않는다(스펙 §21.2).

## 3. Rollback (스펙 §21.3)

- **목적지가 아직 아무 접근도 받지 않았으면**(private이면 검색 세션이 한 번도 열리지 않았으면) 원본 동결을 풀고
  라우팅을 원본으로 되돌릴 수 있다. 목적지 컬렉션은 삭제한다.
- **목적지에서 검색이나 쓰기를 한 뒤에는 URL만 되돌리는 rollback을 하지 않는다.** 관리형·스토리지 프로파일은 그 뒤의
  쓰기가 원본에 없고, private은 검색마다 ORAM 상태(checkpoint)가 바뀌므로 원본으로 돌아가면 그 사이의 상태를 잃는다.
  최신 client state를 포함한 역방향 이전(v2 export → 레거시 재구축, 도구 없음) 또는 owner가 승인한 재구축이 필요하다.
- 도구는 rollback을 자동화하지 않는다. 원본은 `run` 내내 동결 상태로 남으므로, 판단은 운영자·owner가 한다.

## 4. 제한

- 큰 목적지의 export는 한 응답 한도에 걸리므로 paged export(SDK `export_all`)로 받는다(RECOVERY §10).
- private 재구축은 새 키·새 배치로 만들어지므로 원본과 같은 ORAM 상태가 아니다. 인증서는 계보를 묶을 뿐이다.
- client·private 경로의 평문은 owner 주장(`owner_attested_plaintext`)이다. 레거시 client 키로 복호해 비교하는 경로는
  없다(§2.5).
- 원본 동결은 운영자 주장이다. `--legacy-url`이면 검증 뒤 재확인하지만, 재확인과 전환 사이의 쓰기는 막지 못한다(§2.3).
- 서버 import 응답의 계보 필드(`source_export_id`, `source_collection_id`, `source_incarnation_id`,
  `source_content_digest`)는 **검증되지 않은 주장**이다. 서버는 요청의 `source` export manifest가 export authority
  서명·같은 tenant·같은 profile·새 collection/incarnation인지만 확인하고, 가져온 레코드가 그 export의 내용
  (`source_content_digest`)에서 왔는지는 확인하지 않는다(레코드는 새 identity로 다시 묶이므로 비교할 수 없다).
  계보의 근거는 owner가 서명하는 인증서(§2.5)이고, 서버 필드는 감사 기록용이다(SECURITY_MODEL §9).
- 목적지 private 파라미터의 recall은 평가 grid(`docs/SPEC.md`)의 지원 규모 안에서만 보장된다.
