# sec-client — qdrant-sec v2 Rust SDK (레퍼런스 클라이언트)

`sec-client`는 qdrant-sec v2의 Rust SDK이자 레퍼런스 클라이언트입니다(spec §8). 다른 언어 바인딩(Python:
[`crates/sec-client-py`](../sec-client-py/README.md))은 이 크레이트를 감싸기만 하며, 서명·정규 인코딩·AEAD 엔벨로프·ORAM 복구 로직을 다시 구현하지 않습니다.
런타임 의존성에 `sec-service`는 없습니다(테스트용 dev-dependency로만 사용).

## 구성 요소

| 모듈 | 내용 |
| --- | --- |
| `SecClient` / `SecClientBuilder` | reqwest(rustls) 기반 REST 클라이언트. `/sec/v1`의 모든 라우트에 대한 타입 메서드, bearer 토큰(Debug 출력 시 가림, drop 시 zeroize) |
| `PreparedRequest`, `RetryPolicy` | 상태를 바꾸는 요청은 **한 번만 직렬화**하고, 재시도 시 같은 request id·같은 바이트를 다시 보냅니다(spec §11, §15). 타임아웃·연결 끊김·`OUTCOME_PENDING`은 절대 "중단"으로 취급하지 않습니다(§13.3(7)) |
| `RequestMetaBuilder` | 새 nonce, 만료 시각, 캐시된(검증된) manifest의 policy digest, expected revision(CAS) |
| `Verifier`, `AuthorityTrust` | `SignedManifest`/`SignedStateHead`/`SignedReceipt`/`SignedSessionGrant`/`SignedExportManifest`를 **호출자가 고정(pin)한 authority 키**로 검증. TOFU는 명시적으로 켤 때만 허용(기본값 꺼짐) |
| `OwnerKeys` | 소유자 Ed25519 서명 키, 클라이언트 payload AEAD 마스터, private-index 마스터. `0600` 키 파일 저장/로드(그룹·기타 권한 있는 파일과 심볼릭 링크는 거부, `O_NOFOLLOW`로 연 descriptor 하나를 검사하고 읽음, 남이 쓸 수 있는 디렉터리(sticky 제외) 안의 파일도 거부: `keys::read_private_file`), zeroize, Debug 가림 |
| `NonceBudgetStore`, `PayloadSealer` | 클라이언트 payload 엔벨로프(KdfContext `client-payload`, 무작위 nonce). nonce 사용량은 **사용 전에** 키 파일 옆(`<키파일>.nonce-budget`)에 기록. lock 파일은 있는데 budget 파일이 없으면 `INTEGRITY_VIOLATION`으로 거부하고, 명시적 `acknowledge_lost_budget` 뒤에만 다시 쓴다(`docs/RECOVERY.md` §8) |
| `ManifestBuilder`, `PrivateParamsBuilder` | 프로파일별 manifest 생성(client-keyed 프로파일은 소유자 서명), private index 파라미터 |
| `records` | managed / trusted 평문 레코드, 소유자 서명 CKKS 레코드(`signed_ckks_record`, `client_ckks_storage`는 owner record version 필수: 서명 v2), 삭제 요청. `OwnerKeys::ckks_query`로 trusted_ckks 암호문 질의 서명. `get_records`·export 응답의 owner 서명을 다시 검증 |
| `ClientCkksContext`, `LocalCkksEncryptor` | `ClientCkksContext`는 owner가 비밀 키를 가진 클라이언트 CKKS context의 공개 재료(profile·context·공개 키)와 digest. `ManifestBuilder::client_ckks_storage(owner, &ctx)`가 이것으로 매니페스트를 만든다. `LocalCkksEncryptor`는 로컬 OpenFHE 워커로 클라이언트 측 암호화. 서비스가 제공한 공개 자료(`ContextOrigin::ServiceContext`)로 만든 encryptor는 trusted_ckks용이며 `client_ckks_storage` 레코드에는 `CONTEXT_MISMATCH`(시험용 `allow_service_context_for_storage()`만 예외) |
| `RecordFreshness` | `client_ckks_storage`의 owner 쪽 freshness 기준점(`SecClientBuilder::record_freshness`, 키 파일 옆 `0600` JSON). 논리 ID별 최고 owner version과 삭제를 기록하고 최신 revision 읽기에서 rollback·부활·다른 매니페스트를 `INTEGRITY_VIOLATION`으로 거부(명시적 `revision` 읽기에는 매니페스트 고정만 적용). 숨김·누락과 기준점이 보지 못한 상태는 탐지하지 않음(`docs/SECURITY_MODEL.md` §2.3) |
| `HeadFreshness` | 비-private 컬렉션 상태의 freshness 기준점(`SecClientBuilder::head_freshness`, `0600` JSON). 본 것보다 오래된 revision·매니페스트, 삭제한 컬렉션의 재등장, 키 회전이 아닌 매니페스트 교체를 `INTEGRITY_VIOLATION`으로 거부. 공지된 복원 뒤에는 `forget`(`docs/SECURITY_MODEL.md` §4) |
| `export_all`, `paged_export` → `PagedExport` | 큰 컬렉션의 export를 쪽으로 읽고, 항목 수와 content digest가 서명된 매니페스트와 같을 때만 완료. 끊긴 export는 같은 요청으로 이어 간다 |
| `SecClientBuilder::owner_key` | `client_ckks_storage` 읽기에서 서비스가 준 매니페스트가 고정한 owner 키로 서명되어야 받아들인다(`SEC_OWNER_KEY`). 고정하지 않으면 레코드는 서비스가 준 매니페스트의 owner 키로 검증되므로 운영자가 바꾼 매니페스트를 막지 못한다 |
| `views` | 서비스와 공유하는 응답 DTO(`sec_protocol::views` 재노출) |
| `private::HttpPrivateTransport` | `sec-private-index`의 `PrivateTransport`를 private REST 라우트 위에 구현 |
| `private::PrivateCollection` | 체크포인트/저널 디렉터리를 소유(디렉터리 하나에 클라이언트 하나: `state.lock` OS lock, 두 번째는 `UNAVAILABLE`). 열 때 중단된 작업을 자동 복구, 복구가 끝나기 전에는 새 질의 거부(`RECOVERY_REQUIRED`). 검색 결과는 영수증 검증 → 체크포인트 승격 → ACK 이후에만 반환(§13.3(6)). 서버 head와 로컬 체크포인트를 비교해 오래된 클라이언트(`STALE_REVISION`)와 롤백/포크(`INTEGRITY_VIOLATION`)를 감지. `abandon_unresolved()`는 완료할 수 없는 작업(저널 유실, writeback 상한 초과)을 소유자 서명으로 포기하고, 공개된 leaf를 refresh로 재무작위화한 뒤에야 다음 검색을 허용(`docs/RECOVERY.md` §7) |

## 신뢰 설정

```rust
let client = SecClient::builder("http://127.0.0.1:8080")
    .bearer_token(token)
    .authority_key(authority_key_ref) // 권장: 배포 시 받은 authority 공개키를 고정
    // .trust_on_first_use(true)      // 개발용. 명시적으로 켜야만 동작
    .build()?;
```

`SecClientBuilder::from_env()`는 다음 환경 변수를 읽습니다.

- `SEC_URL`(기본값 `http://127.0.0.1:8080`), `SEC_TOKEN`
- `SEC_AUTHORITY_KEY`: `qdrant-sec admin gen-authority-key`가 출력한 JSON 한 줄 그대로
- `SEC_TRUST_ON_FIRST_USE=1`(선택), `SEC_NO_PROXY=1`(HTTP(S)_PROXY 무시)
- `SEC_CA_FILE`(선택): 서비스 인증서를 검증할 사설 CA 번들(PEM, 1 MiB 이하). 빌더에서는 `ca_file(path)` 또는
  `add_root_certificates_pem(pem)`
- `SEC_ALLOW_INSECURE_HTTP=1`(선택): loopback이 아닌 호스트에 평문 `http://`를 허용. 없으면 `build()`가
  `INVALID_ARGUMENT`로 거부합니다(`127.0.0.1`·`::1`·`localhost`만 평문 허용). 빌더에서는 `allow_insecure_http(true)`.
  SDK는 redirect를 따르지 않습니다. 3xx 응답은 `OUTCOME_PENDING`입니다(본문·token이 redirect 대상으로 가지 않음)

### 재시도와 `OUTCOME_PENDING`

`send_with`는 재시도 중 한 번이라도 `OUTCOME_PENDING`(타임아웃·연결 끊김·서버 요청 시한)을 받았다면, 마지막
시도가 다른 오류(예: 재시도 중 만료로 인한 `INVALID_ARGUMENT`)로 끝나도 `OUTCOME_PENDING`을 돌려줍니다. 첫 시도가
이미 커밋됐을 수 있으므로 호출자는 같은 request id로 재시도하거나 `GET /sec/v1/operations/{id}`로 결과를
확인해야 합니다(`client.rs` `retry_keeps_outcome_pending_after_a_definitive_looking_error`).

## 로컬 서비스 띄우기 (예제용)

아래 명령은 작업 디렉터리 `$E`에서 MemStore(dev_mode) 서비스를 띄웁니다. Qdrant와 OpenFHE 워커는 선택입니다
(`managed_payload` 검색에는 Qdrant, `trusted_ckks`에는 OpenFHE 컨텍스트가 필요).

```bash
cargo build -p sec-service --bin qdrant-sec
B=target/debug/qdrant-sec
W=target/openfhe-worker/openfhe-ckks-worker        # OpenFHE 워커 (tools/build-openfhe-worker.sh 산출물)
E=$PWD/target/sec-example && mkdir -p $E

$B admin gen-authority-key --out $E/authority.key > $E/authority.json   # 공개키 JSON
$B admin gen-managed-key --out $E/managed-1.key
echo -n dev-token | $B admin token-hash                                # 토큰 SHA-256
$W keygen --profile ckks-v2-n8192-d2-s50 --key-dir $E/ckks             # (선택) CKKS 키
sha256sum $W                                                           # worker_sha256
printf 'dev-qdrant-key' > $E/qdrant.key && chmod 600 $E/qdrant.key    # (선택) Qdrant API 키
```

`$E/config.toml` (경로는 절대 경로로. `/절대/경로/target/sec-example`은 `$E`의 값):

```toml
dev_mode = true
nonce_floor_path = "/절대/경로/target/sec-example/nonce-floor.jsonl"

[listen]
rest = "127.0.0.1:18080"

[database]
backend = "mem"

[authority]
key_id = "authority-1"
signing_key_file = "/절대/경로/target/sec-example/authority.key"

[[managed_keys]]
key_id = "managed-1"
key_epoch = 1
file = "/절대/경로/target/sec-example/managed-1.key"

# (선택) Qdrant: managed_payload 검색
[qdrant]
url = "http://127.0.0.1:6333"
api_key_file = "/절대/경로/target/sec-example/qdrant.key"

# (선택) OpenFHE: trusted_ckks
[ckks]
worker_path = "/절대/경로/openfhe-ckks-worker"
worker_sha256 = "<sha256sum 결과>"
workers = 2
[[ckks.contexts]]
key_dir = "/절대/경로/target/sec-example/ckks"

[[auth.tokens]]
token_sha256 = "<token-hash 결과>"
tenant_id = "tenant-a"
subject = "example"
permissions = ["create", "write_data", "search", "read_ciphertext", "managed_decrypt", "rotate_key", "export", "restore", "delete"]

[audit]
path = "/절대/경로/target/sec-example/audit.jsonl"
```

```bash
$B serve --config $E/config.toml &
curl --noproxy '*' http://127.0.0.1:18080/readyz
```

## 예제 실행

```bash
export SEC_URL=http://127.0.0.1:18080 SEC_TOKEN=dev-token SEC_NO_PROXY=1
export SEC_AUTHORITY_KEY="$(cat $E/authority.json)"

# 1) managed_payload: 생성 → 쓰기(영수증 검증) → 복호화 읽기 → 검색(Qdrant 설정 시) → 삭제
cargo run -p sec-client --example managed_payload

# 2) trusted_ckks: 서비스 공개 자료로 로컬 public-only 워커 실행 → 소유자 서명 암호문 적재 → 소유자 서명 암호문 질의
SEC_OPENFHE_WORKER=$W SEC_OWNER_KEY_FILE=$E/owner.keys \
  cargo run -p sec-client --example trusted_ckks

# 3) private_ann: 생성 + bulk build + 검색. 출력된 SEC_COLLECTION_ID로 다시 실행하면
#    같은 상태 디렉터리에서 재개(중단된 작업은 자동 복구)
SEC_OWNER_KEY_FILE=$E/owner.keys SEC_STATE_DIR=$E/private-state \
  cargo run -p sec-client --example private_ann
SEC_COLLECTION_ID=<위 출력값> SEC_OWNER_KEY_FILE=$E/owner.keys SEC_STATE_DIR=$E/private-state \
  cargo run -p sec-client --example private_ann
```

소유자 키 파일(`owner.keys`, 0600)과 상태 디렉터리(`private-state/<collection_id>/`)는 소유자가 보관하는 비밀입니다.
상태 디렉터리의 오래된 백업을 복원하면 `PrivateCollection::open`이 `STALE_REVISION`으로 거부합니다.

## 테스트

테스트는 프로세스 안에서 `sec-service`를 `127.0.0.1:0`에 띄우고 SDK만으로 호출합니다.

```bash
cargo test -p sec-client                       # MemStore + fake CKKS (외부 의존성 없음)

SEC_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55432/postgres \
SEC_TEST_QDRANT_URL=http://127.0.0.1:6333 SEC_TEST_QDRANT_API_KEY=dev-qdrant-key \
SEC_OPENFHE_WORKER=$PWD/target/openfhe-worker/openfhe-ckks-worker \
SEC_REQUIRE_PG=1 SEC_REQUIRE_QDRANT=1 SEC_REQUIRE_OPENFHE=1 \
  cargo test -p sec-client
```

환경 변수가 없으면 해당 테스트는 `skipped: ...`를 출력하고 통과하며, `SEC_REQUIRE_*=1`이면 실패합니다.
테스트가 만든 PostgreSQL 데이터베이스, Qdrant 컬렉션, 워커 프로세스는 테스트 끝에서 모두 정리됩니다.

| 파일 | 내용 |
| --- | --- |
| `tests/managed.rs` | authority 고정/TOFU, 응답 유실 후 재시도(같은 바이트·같은 영수증), request id 재사용+다른 본문 → `REPLAY_CONFLICT`, operations/ack, export 검증, PG+Qdrant 검색·정리 |
| `tests/ckks_profiles.rs` | client_ckks_storage(fake / PG / PG+OpenFHE, 클라이언트 소유 context, owner version 재제출 거부, DB 변조·rollback·부활 탐지), payload AEAD·nonce budget·CAS, trusted_ckks 암호문 적재·질의(OpenFHE, service context로 저장 프로파일 거부) |
| `tests/private_flow.rs` | private ANN(ids visible/hidden, Mem/PG) 생성·검색·재개 |
| `tests/private_crash.rs` | 크래시 주입(의도 기록 후, 각 윈도 후, prepare 후, 서버 커밋 후 응답 유실, 승격 후 ACK 전, genesis 커밋 응답 유실) → 새 인스턴스가 자동 복구, 서버 커밋 정확히 1회, 재전송 바이트 동일, 이후 검색 정상. 오래된 상태 복원 감지. 저널 유실·writeback 상한 초과 뒤 abandon + refresh |
