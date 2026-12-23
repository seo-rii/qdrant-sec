# qdrant-sec v2

qdrant-sec v2는 벡터 검색에 암호화·접근 정책·private 검색을 더하는 서비스다. 레거시 qdrant-sec(Qdrant v1.17.1 포크에
CKKS·ORAM·AEAD를 넣은 1.x)를 **Qdrant를 고치지 않는 구조**로 다시 구현했다. 현재 버전은 `2.0.0-alpha.1`이며
출시 전이다(아래 [상태](#상태와-알려진-한계)).

## 구성

| 구성요소 | 역할 | 고정 버전 |
| --- | --- | --- |
| Qdrant | 수정하지 않은 공식 릴리스. `managed_payload` 컬렉션의 공개 projection과 compat 경로만 담당한다 | v1.20.2, commit `23065a0bf6857c3e5da45f6c8939cc746cc0580e`, 바이너리 checksum (`deploy/lock.toml`, `tools/dev/qdrant.sh`) |
| qdrant-sec 서비스 (`qdrant-sec`) | REST·gRPC API, 인증·정책, 관리형 AEAD, projector, CKKS worker 관리, private 세션 서버 측 | 이 저장소 (`crates/sec-service`) |
| PostgreSQL | 보안 컬렉션의 원본: 매니페스트, state head, 레코드 버전, ORAM bucket, 세션, operation·receipt, nonce 할당 | 18 (CI 검증 18.7, 이미지 digest는 `deploy/lock.toml`) |
| OpenFHE CKKS worker (`openfhe-ckks-worker`) | `trusted_ckks`의 신뢰 복호자. 서비스가 프로세스로 띄우고 frame으로만 대화한다. 서비스는 CKKS 비밀 키를 보지 않는다 | OpenFHE v1.6.1 (`b59e1f2`), `workers/openfhe-ckks` |
| 클라이언트 측 private index | owner 프로세스 안의 HNSW + Path ORAM(결과 ORAM 포함). 서버는 고정 크기 암호화 bucket과 고정 모양 transcript만 본다 | `crates/sec-private-index` (SDK `sec-client`가 사용) |

구조 결정의 이유는 [ADR-0001](docs/adr/0001-composition-architecture.md)(Qdrant 비수정 결합)과
[ADR-0002](docs/adr/0002-postgresql-state-store.md)(PostgreSQL 상태 저장소)에 있다.

## 보안 프로파일

컬렉션마다 생성 시 프로파일 하나를 고정한다. 누가 무엇을 보는지의 전체 표와 막는 것·막지 않는 것은
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)에 있다. 연산별 지원은 [docs/SPEC.md](docs/SPEC.md)의 capability 표
(`qdrant-sec capabilities --markdown`으로 생성)가 기준이다.

| 프로파일 | 검색 | 서비스(운영자)가 아는 것 | 신뢰 모델 |
| --- | --- | --- | --- |
| `managed_payload` | Qdrant의 공개 벡터 projection(`eventual`) | 보호 payload 평문(첫 durable 쓰기 전에 envelope v3으로 봉인), 벡터, 질의, 결과 | 게이트웨이(서비스·운영자)를 완전 신뢰. DB·Qdrant는 보호 필드 암호문만 본다 |
| `trusted_ckks` | pinned revision 전체 스캔, OpenFHE worker가 점수를 평문으로 복호(`authoritative`) | 점수·후보·결과 ID·접근 패턴. 평문 ingest·평문 질의면 벡터·질의도 | 서비스와 worker를 신뢰. 같은 CKKS context의 쓰기·검색 권한자는 단위 벡터 질의로 벡터를 복원할 수 있다(SECURITY_MODEL §2.6). context를 tenant에 한정해 범위를 좁힌다 |
| `client_ckks_storage` | 없음(저장 전용) | owner 서명 CKKS 암호문, client AEAD payload의 메타데이터 | 기밀성은 클라이언트 키. state head는 서비스가 서명하므로 freshness는 서비스 서명 이상이 아니다 |
| `private_ann_ids_visible` | 클라이언트 HNSW over Path ORAM | 매니페스트 파라미터, 세션 시각·결과, 균일 무작위 leaf 목록과 bucket id, 고정 크기 | 서비스·DB를 신뢰하지 않는다. 클라이언트 checkpoint가 최신성의 기준점(rollback·fork 탐지). 현재 구현은 `ids_hidden`과 같은 wire 동작이다 |
| `private_ann_ids_hidden` | 위와 같음 + 결과 ORAM | 위와 같음. 공개 필드 금지 | 위와 같음 |

## 저장소 구성

| crate | 내용 |
| --- | --- |
| `crates/sec-protocol` | 식별자, canonical encoding v2, DTO, capability 표, 오류 코드, domain 상수, v2 test vector |
| `crates/sec-crypto` | AEAD(AES-256-GCM), Ed25519, HKDF, sealed envelope v2/v3, ORAM Merkle, 관리형 nonce, 레거시 v1 reader(`legacy` 기능, `sec-migrate`만 켠다) |
| `crates/sec-policy` | capability 표 집행, 인증된 명령 → 검증된 실행 plan |
| `crates/sec-state` | `StateStore` trait, PostgreSQL(`PgStore`)과 메모리(`MemStore`) 구현, 공용 conformance 시험, migration SQL |
| `crates/sec-ckks` | OpenFHE worker frame 프로토콜, 격리된 worker pool, 전체 스캔 top-k, 시험용 fake backend |
| `crates/sec-private-index` | 클라이언트 측 private ANN: HNSW, Path ORAM, 결과 ORAM, Merkle 검증, checkpoint·journal, 권장 파라미터(`tuning`) |
| `crates/sec-qdrant-adapter` | Qdrant v1.20.x 공개 REST 클라이언트, projection generation, compat 지원 표 |
| `crates/sec-service` | 서비스 바이너리 `qdrant-sec`: REST/gRPC, 인증, 정책 실행, projector, CKKS 관리, sweeper·GC, 관리 명령 |
| `crates/sec-client` | Rust SDK(레퍼런스 클라이언트): 서명 검증, owner 키, 레코드 빌더, private 컬렉션 |
| `crates/sec-client-py` | `sec-client`의 Python 바인딩(pyo3 + maturin, 모듈 `qdrant_sec`) |
| `crates/sec-migrate` | 레거시 → v2 이전 도구 `qdrant-sec-migrate` |
| `workers/openfhe-ckks` | C++ OpenFHE CKKS worker (`keygen`, `serve`, `digest`) |
| `proto/qdrant_sec/v1` | gRPC 정의(REST DTO JSON을 담는 envelope, [ADR-0006](docs/adr/0006-grpc-json-envelope.md)) |
| `deploy/` | 공급망 lock(`lock.toml`), 설정 예시(`qdrant-sec.example.toml`), 배포 예시(`docker/Dockerfile`, `compose/`, `systemd/`; [docs/OPERATIONS.md](docs/OPERATIONS.md)) |
| `tools/` | 개발용 PostgreSQL·Qdrant 실행(`dev/`), OpenFHE worker 재현 빌드, lock 검사(`lock.py`), crate 의존 방향 검사(`check-layering.py`), frame fixture 생성기, 도구 시험(`tests/`) |
| `testdata/legacy/` | 레거시 1.x의 JSON test vector(바이트 동일 사본). `sec_crypto::legacy`가 바이트 단위로 재현하는지 `crates/sec-crypto/tests/legacy_vectors.rs`가 검사한다 |

## 빠른 시작 (로컬 개발)

필요한 것: Rust 1.94 이상, PostgreSQL 18 서버 바이너리(PGDG `postgresql-18`), `curl`. CKKS를 쓰려면 `cmake`,
`g++`, `make`, `git`, `python3`도 필요하다. 아래 명령은 저장소 루트에서 실행한다. 작업 파일은 `target/dev`에 둔다.

```sh
cargo build --release -p sec-service --bin qdrant-sec
B=$PWD/target/release/qdrant-sec
D=$PWD/target/dev && mkdir -p "$D"

# PostgreSQL 18 (포트 55432, 데이터 .dev/pgdata, trust 인증)
tools/dev/postgres.sh start
eval "$(tools/dev/postgres.sh env)"        # SEC_TEST_DATABASE_URL

# Qdrant v1.20.2 (checksum 검증 다운로드, 포트 6333, API 키 dev-qdrant-key)
tools/dev/qdrant.sh start
eval "$(tools/dev/qdrant.sh env)"          # SEC_TEST_QDRANT_URL, SEC_TEST_QDRANT_API_KEY
printf 'dev-qdrant-key' > "$D/qdrant.key" && chmod 600 "$D/qdrant.key"

# (선택) OpenFHE를 고정 commit으로 빌드하고 worker를 만든 뒤 CKKS 키를 생성한다
tools/build-openfhe-worker.sh              # target/openfhe-worker/openfhe-ckks-worker, "sha256 (hex)" 출력
W=$PWD/target/openfhe-worker/openfhe-ckks-worker
$W keygen --profile ckks-v2-n8192-d2-s50 --key-dir "$D/ckks"

# 서비스 키와 bearer token
$B admin gen-authority-key --out "$D/authority.key" --key-id authority-1 > "$D/authority.json"
$B admin gen-managed-key --out "$D/data-1.key"
TOKEN="dev-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
TOKEN_SHA=$(printf '%s' "$TOKEN" | $B admin token-hash)
```

설정 파일을 만든다. 모든 키의 설명은 [`deploy/qdrant-sec.example.toml`](deploy/qdrant-sec.example.toml)에 있다.

```sh
cat > "$D/service.toml" <<EOF
nonce_floor_path = "$D/nonce-floor.jsonl"

[listen]
rest = "127.0.0.1:18080"
grpc = "127.0.0.1:18081"

[database]
backend = "postgres"
url = "postgres://postgres@127.0.0.1:55432/postgres"

[qdrant]
url = "http://127.0.0.1:6333"
api_key_file = "$D/qdrant.key"

[authority]
key_id = "authority-1"
signing_key_file = "$D/authority.key"

[[managed_keys]]
key_id = "svc/data"
key_epoch = 1
file = "$D/data-1.key"

[audit]
path = "$D/audit.jsonl"

[[auth.tokens]]
token_sha256 = "$TOKEN_SHA"
tenant_id = "tenant-a"
subject = "dev"
permissions = ["create", "write_data", "search", "read_ciphertext", "managed_decrypt",
               "rotate_key", "export", "restore", "delete"]
EOF

# (선택) OpenFHE worker를 빌드했다면 추가한다
cat >> "$D/service.toml" <<EOF

[ckks]
worker_path = "$W"
worker_sha256 = "$(sha256sum "$W" | cut -d' ' -f1)"

[[ckks.contexts]]
key_dir = "$D/ckks"
tenants = ["tenant-a"]
EOF
```

DB schema를 적용하고 서비스를 띄운다.

```sh
$B db migrate --config "$D/service.toml"
$B serve --config "$D/service.toml" &
curl -s http://127.0.0.1:18080/readyz       # {"ready":true,"database":true,"qdrant":true,"managed_writes":true,"audit":true} ([ckks]를 넣었으면 "ckks":true도)
curl -s -H "authorization: Bearer $TOKEN" http://127.0.0.1:18080/sec/v1/capabilities
```

PostgreSQL·Qdrant 없이 API만 써 보려면 `dev_mode = true`와 `[database] backend = "mem"`을 쓰고 `[qdrant]`를 뺀다
(재시작하면 데이터가 사라진다). 개발용 서버는 `tools/dev/postgres.sh stop`, `tools/dev/qdrant.sh stop`으로 멈춘다.

개발 스크립트 메모: 데이터는 `.dev/`(git이 무시한다)에 둔다. `qdrant.sh`는 `127.0.0.1`에만 bind하고(`QDRANT_HOST`로
바꿀 수 있다) 실제 Qdrant pid를 기록하며, 출력을 pipe로 넘겨도 멈추지 않는다. `postgres.sh`는 root로 실행할 때
데이터 디렉터리 자체만 `postgres` 소유로 바꾸고 부모 디렉터리는 건드리지 않는다. 두 스크립트의 동작은
`tools/dev/selftest.sh qdrant|postgres`로 확인한다. 테스트는 포트·호스트·경로를 `SEC_TEST_DATABASE_URL` 등 환경 변수에서만
읽으므로 다른 포트의 PostgreSQL 18 클러스터로도 실행할 수 있다. 운영 배포(이미지, compose, systemd, 백업·복원,
업그레이드)는 [docs/OPERATIONS.md](docs/OPERATIONS.md)에 있다.

### `qdrant-sec` 명령

| 명령 | 내용 |
| --- | --- |
| `qdrant-sec serve --config <파일>` | REST(와 설정 시 gRPC) 리스너, projector, CKKS worker pool, 세션 sweeper·GC를 시작한다 |
| `qdrant-sec db migrate --config <파일>` | PostgreSQL migration(`crates/sec-state/migrations`)을 적용한다. 적용된 파일은 checksum으로 검사한다. 이 바이너리가 모르는 더 새로운 스키마 버전이 기록된 DB는 거부한다(실패 시 SQLSTATE와 서버 메시지를 출력) |
| `qdrant-sec capabilities [--markdown]` | capability 표(JSON 또는 docs/SPEC.md와 같은 Markdown) |
| `qdrant-sec admin gen-authority-key --out <파일> [--key-id <id>]` | 서비스 authority Ed25519 키 파일(0600, 기존 파일 덮어쓰기 거부)을 만들고 공개 키 JSON을 출력한다. `--key-id` 기본값 `authority-1` |
| `qdrant-sec admin gen-managed-key --out <파일>` | 관리형 AEAD master 키 파일(32바이트 hex, 0600) |
| `qdrant-sec admin token-hash` | stdin 한 줄(token)의 SHA-256 hex. `auth.tokens`의 `token_sha256`에 넣는다 |
| `qdrant-sec admin reincarnate --config <파일> --tenant <t> --collection <id>` | DB 백업 복원 뒤 관리형 컬렉션을 새 collection·incarnation으로 옮긴다. 클라이언트 키 컬렉션은 거부(owner가 다시 import) ([RECOVERY §9](docs/RECOVERY.md)) |
| `qdrant-sec admin nonce-anchor --config <파일> [--acknowledge-suspension]` | 설정된 관리형 키마다 nonce floor 상태(정지 사유)를 보여 준다. `--acknowledge-suspension`이면 floor·DB 위의 writer epoch를 등록하고 정지를 해제한다. reincarnate 대신 쓰면 floor가 보지 못한 복원의 nonce 분리는 확률적 보장뿐이다([RECOVERY §8](docs/RECOVERY.md)) |
| `qdrant-sec admin export-abort --config <파일> --tenant <t> --collection <id> --export <id>` | 멈춘 export를 중단하고 그 동결을 푼다. 멱등 |
| `qdrant-sec admin set-status --config <파일> --tenant <t> --collection <id> --status active\|frozen` | 관리 동결·해제. 미해결 private 세션이 있는 채로 동결을 풀면 `recovery_required`가 된다(owner가 recover 또는 abandon, [RECOVERY §3](docs/RECOVERY.md)) |
| `qdrant-sec admin gc --config <파일> --tenant <t> --collection <id>` | 한 컬렉션의 버전·이력 GC와 완료된 outbox GC를 한 번 실행하고 보고서를 출력한다 |

`reincarnate`·`nonce-anchor`·`export-abort`·`set-status`·`gc`는 설정의 DB에 직접 연결한다(projector는 띄우지 않는다). 봉인하지 않는 관리 명령은 관리형 writer epoch를 등록하지 않는다.

## 시험

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked                                             # 상시 시험
cargo test --workspace --release --locked -- --ignored --skip quality_grid # 품질(recall) 시험
tools/dev/python-smoke.sh                                                   # Python 바인딩 wheel + 스모크
```

외부 구성요소를 쓰는 시험은 환경 변수가 없으면 건너뛴다. `SEC_REQUIRE_*=1`이면 건너뛰지 않고 실패한다(CI 설정).

| 변수 | 의미 |
| --- | --- |
| `SEC_TEST_DATABASE_URL` | PostgreSQL 18 URL(`tools/dev/postgres.sh env`). 시험마다 임시 DB를 만든다 |
| `SEC_TEST_QDRANT_URL`, `SEC_TEST_QDRANT_API_KEY` | Qdrant v1.20.2(`tools/dev/qdrant.sh env`) |
| `SEC_TEST_QDRANT_STORAGE_DIR` | Qdrant storage 디렉터리. leakage 시험이 평문 sentinel을 검사한다(예: `.dev/qdrant/storage`) |
| `SEC_TEST_PG_DATA_DIR` | (선택) PostgreSQL 데이터 디렉터리. WAL을 SQL로 읽을 수 없을 때 leakage 시험이 쓴다 |
| `SEC_OPENFHE_WORKER` | 빌드한 `openfhe-ckks-worker` 경로. 실제 OpenFHE 시험에 쓴다 |
| `SEC_OPENFHE_KEY_DIR` | (선택) `sec-ckks` 실제 OpenFHE 시험이 쓸 기존 키 디렉터리 |
| `SEC_REQUIRE_PG`, `SEC_REQUIRE_QDRANT`, `SEC_REQUIRE_OPENFHE` | `1`이면 해당 구성요소가 없을 때 시험 실패 |
| `SEC_REQUIRE_SERVICE` | `1`이면 Python 스모크 시험이 서비스 없이 건너뛰지 않는다 |
| `SEC_GRID_N`, `SEC_GRID_D`, `SEC_GRID_CORPORA`, `SEC_GRID_QUERIES`, `SEC_GRID_CELL_TIMEOUT_S`, `SEC_GRID_MEM_BUDGET_MB`, `SEC_GRID_BUDGET_PERCENT` | 평가 grid(`quality_grid`, `--ignored`) 범위 조정([docs/SPEC.md](docs/SPEC.md) 평가 grid) |
| `SEC_REGENERATE_VECTORS` | `1`이면 `cargo test -p sec-protocol --test vectors`와 `cargo test -p sec-crypto --test v2_vectors`가 각자의 v2 vector 파일을 다시 쓴다 |

CI(`.github/workflows/ci.yml`)는 `core` 잡(fmt, lock 검사, frame fixture 재생성 비교, clippy, PostgreSQL 18 단위·conformance
시험, Python 스모크, capability 표 생성 비교)과 `integration` 잡(OpenFHE 빌드, Qdrant v1.20.2, 품질 시험, 평가 grid)을 돈다.
레거시 보안 시험이 v2의 어느 시험으로 옮겨졌는지는 [docs/TEST_TRACKING.md](docs/TEST_TRACKING.md)에 있다.

## SDK와 도구

- **Rust SDK** [`crates/sec-client`](crates/sec-client/README.md): authority 키 고정 검증, owner 키 파일, 레코드 빌더,
  `PrivateCollection`(checkpoint·journal, 자동 복구). `SecClientBuilder::from_env()`는 `SEC_URL`, `SEC_TOKEN`,
  `SEC_AUTHORITY_KEY`(`gen-authority-key`가 출력한 JSON)를 읽는다.
- **Python** [`crates/sec-client-py`](crates/sec-client-py/README.md): `sec-client`를 감싸는 `qdrant_sec` 모듈.
  모든 프로파일의 매니페스트·레코드 빌더, REST 명령(JSON), 로컬 CKKS 암호화, client payload AEAD, freshness 기준점,
  private 컬렉션을 노출한다. 타입이 있는 Python API와 asyncio는 `qdrant-sec-python`의 `qdrant_client.sec`가 이 모듈 위에 얹는다.
- **이전 도구** `qdrant-sec-migrate`(`crates/sec-migrate`): `inventory`, `verify`, `run`, `check-certificate`.
  레거시 컬렉션마다 새 collection·incarnation으로 검증된 import를 하고 owner 서명 인증서를 만든다
  ([docs/MIGRATION.md](docs/MIGRATION.md)).

## 문서

| 문서 | 내용 |
| --- | --- |
| [docs/SPEC.md](docs/SPEC.md) | 현재 계약: 생성된 capability 표, 라우트 표, `request_id` 멱등성, 크기 한도, 평가 grid와 지원 규모 |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | 행위자·신뢰 경계, 프로파일별 누출, 막는 것·막지 않는 것, 스펙과의 차이(§9) |
| [docs/CRYPTO_PROFILES.md](docs/CRYPTO_PROFILES.md) | canonical encoding, domain, digest, 서명 메시지, AEAD·HKDF, Merkle, CKKS 프로파일, worker frame |
| [docs/PRIVATE_INDEX.md](docs/PRIVATE_INDEX.md) | 클라이언트 HNSW + Path ORAM, transcript, checkpoint, 파라미터 지침과 측정값 |
| [docs/RECOVERY.md](docs/RECOVERY.md) | 복구 runbook: 세션 만료·recovery·abandon, nonce floor, DB 복원, export, projection, 보존·GC, worker 장애 |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | 운영: 배포 예시(이미지·compose·systemd), 백업 범위, 복원 절차, 업그레이드·migration, 다중 인스턴스, 감시·로그 |
| [docs/MIGRATION.md](docs/MIGRATION.md) | 레거시 → v2 이전 절차와 rollback |
| [docs/TEST_TRACKING.md](docs/TEST_TRACKING.md) | 레거시 보안 시험의 v2 대응 |
| [docs/adr/](docs/adr/) | 설계 결정 기록(ADR-0001–0012) |
| [docs/design/v2-architecture.md](docs/design/v2-architecture.md) | 구현 설계(엔지니어링 계약) |
| [docs/spec/qdrant-sec-vnext-spec.md](docs/spec/qdrant-sec-vnext-spec.md) | 재구현 제품 스펙 |
| [docs/legacy/](docs/legacy/) | 레거시 1.x 형식·동작 노트(이전과 바이트 호환 근거) |
| [CHANGELOG.md](CHANGELOG.md) | 변경 이력과 레거시 1.x 감사 기록 |

## 상태와 알려진 한계

`2.0.0-alpha.1`(미출시, `publish = false`). 워크스페이스 시험은 PostgreSQL 18, Qdrant v1.20.2, 실제 OpenFHE worker를
요구하는 설정에서 통과한다. 다음은 알려진 한계다. 전체 목록과 근거는 [SECURITY_MODEL §9](docs/SECURITY_MODEL.md)와
[RECOVERY §14](docs/RECOVERY.md)에 있다.

- **지원 규모**: private ANN은 측정한 N ∈ {1,000, 10,000}, d ∈ {128, 768, 1536}만, `trusted_ckks`는 N ≤ 1,000만 선언한다.
  N = 100k는 측정하지 않았다. private 검색은 질의당 N=1k에서 약 6.4–52 MB, N=10k에서 약 75 MB(d=128)–2.5 GB(d=1536, bucket 생략 전 측정)를
  전송한다(`docs/SPEC.md` 평가 grid).
- **`trusted_ckks` 복호 oracle**: tenant 범위 밖은 `[[ckks.contexts]] tenants`로 막지만, 같은 tenant 안과 공유 context에서는
  쓰기·검색 권한자가 벡터를 복원할 수 있다. `[ckks.query_budget]`으로 컬렉션당 채점 질의 수를 제한하면 느려질 뿐 막히지는 않는다.
  컬렉션별 키는 없다.
- **관리형 쓰기의 다중 인스턴스**: nonce floor는 호스트 로컬 파일이다. 같은 호스트의 프로세스는 floor 파일을 공유할 수 있지만 호스트 간
  공유 floor는 구현되지 않았다. 다른 호스트의 관리형 writer는 `foreign`으로 보여 쓰기가 멈춘다(fail closed, `docs/RECOVERY.md` §8).
- **rollback 탐지**: private 프로파일은 클라이언트 checkpoint로 탐지한다. `client_ckks_storage`는 SDK의 선택적 `RecordFreshness` 기준점이
  본 상태에 대해서만 rollback·삭제 부활을 탐지한다(레코드 숨김·누락은 탐지하지 않음). 비-private 프로파일의 컬렉션 상태(head) rollback은
  SDK의 선택적 `HeadFreshness` 기준점이 본 상태에 대해서만 탐지한다. 기준점을 쓰지 않는 클라이언트는 탐지하지 못한다.
- **할당량**: `[quotas]`가 tenant별 컬렉션 수·보존 operation·동시 export를 제한한다. committed private operation의 receipt는
  incarnation 수명 동안 남으므로 보존 operation 할당량은 기본으로 꺼져 있다.
- **CKKS worker 격리**: rlimit·no_new_privs·fd 정리·실행 파일 pin에 더해, 키를 읽은 뒤 Landlock(파일 접근 전부 거부)과 seccomp-bpf(socket·exec 등 거부)로 스스로를 가둔다. 커널이 지원하지 않으면 stderr에 상태 한 줄을 남기고 앞의 격리만으로 계속한다. uid 분리와 네트워크 namespace는 배포 계층에서 한다.
- **private 클라이언트**: 기기 간 checkpoint 동기화가 없다(단일 checkpoint owner). `state_dir`은 `state.lock`으로 한 클라이언트만 연다.
- **HA**: PostgreSQL 동기 복제·failover는 지원 표에 없다.
- 서비스는 클라이언트 쪽 TLS를 하지 않는다. 외부에 노출할 때는 앞단에서 TLS를 종료한다. 서비스에서 저장소로 가는 링크는 TLS를 지원한다: PostgreSQL `database.tls`(원격 호스트는 기본 `verify_full`), Qdrant `https://`와 `qdrant.ca_file`. 원격 호스트로의 평문 `http://`는 명시적으로 허용해야 한다(`docs/SECURITY_MODEL.md` §1).
- **메트릭**: `listen.metrics`를 주면 별도 리스너가 Prometheus `GET /metrics`를 인증 없이 내보낸다(기본 꺼짐, tenant·collection
  label 없음). projection 지연은 아직 메트릭이 아니다([docs/OPERATIONS.md](docs/OPERATIONS.md) §8).

## 라이선스

Apache License 2.0. [LICENSE](LICENSE)를 본다. 레거시 1.x와 Qdrant도 Apache-2.0이다.
