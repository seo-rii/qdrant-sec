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
| `OwnerKeys` | 소유자 Ed25519 서명 키, 클라이언트 payload AEAD 마스터, private-index 마스터. `0600` 키 파일 저장/로드(그룹·기타 권한 있는 파일과 심볼릭 링크는 거부), zeroize, Debug 가림 |
| `NonceBudgetStore`, `PayloadSealer` | 클라이언트 payload 엔벨로프(KdfContext `client-payload`, 무작위 nonce). nonce 사용량은 **사용 전에** 키 파일 옆(`<키파일>.nonce-budget`)에 기록 |
| `ManifestBuilder`, `PrivateParamsBuilder` | 프로파일별 manifest 생성(client-keyed 프로파일은 소유자 서명), private index 파라미터 |
| `records` | managed / trusted 평문 레코드, 소유자 서명 CKKS 레코드, 삭제 요청. `OwnerKeys::ckks_query`로 trusted_ckks 암호문 질의 서명 |
| `LocalCkksEncryptor` | 로컬 OpenFHE 워커를 `--public-only`로 띄워 클라이언트 측에서 암호화. 서비스가 제공한 공개 자료를 쓸 때는 context digest를 다시 계산해 manifest와 비교한 뒤에만 사용 |
| `private::HttpPrivateTransport` | `sec-private-index`의 `PrivateTransport`를 private REST 라우트 위에 구현 |
| `private::PrivateCollection` | 체크포인트/저널 디렉터리를 소유. 열 때 중단된 작업을 자동 복구, 복구가 끝나기 전에는 새 질의 거부(`RECOVERY_REQUIRED`). 검색 결과는 영수증 검증 → 체크포인트 승격 → ACK 이후에만 반환(§13.3(6)). 서버 head와 로컬 체크포인트를 비교해 오래된 클라이언트(`STALE_REVISION`)와 롤백/포크(`INTEGRITY_VIOLATION`)를 감지 |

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
| `tests/ckks_profiles.rs` | client_ckks_storage(fake / PG+OpenFHE), payload AEAD·nonce budget·CAS, trusted_ckks 암호문 적재·질의(OpenFHE) |
| `tests/private_flow.rs` | private ANN(ids visible/hidden, Mem/PG) 생성·검색·재개 |
| `tests/private_crash.rs` | 크래시 주입(의도 기록 후, 각 윈도 후, prepare 후, 서버 커밋 후 응답 유실, 승격 후 ACK 전, genesis 커밋 응답 유실) → 새 인스턴스가 자동 복구, 서버 커밋 정확히 1회, 재전송 바이트 동일, 이후 검색 정상. 오래된 상태 복원 감지 |
