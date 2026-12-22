# qdrant-sec 운영 안내

이 문서는 qdrant-sec v2를 배포·백업·복원·업그레이드·감시하는 절차다. 상태 기계와 오류별 대응의 규범은
`docs/RECOVERY.md`, 위협 모델은 `docs/SECURITY_MODEL.md`, 설정 키 설명은 `deploy/qdrant-sec.example.toml`이다.
이 문서와 RECOVERY.md가 다르면 RECOVERY.md가 우선한다.

## 1. 배포 형태와 격리

| 형태 | 파일 | 용도 |
| --- | --- | --- |
| 컨테이너 이미지 | `deploy/docker/Dockerfile` | 서비스 바이너리 `qdrant-sec`와 정적 링크 CKKS worker를 담은 non-root 이미지(§2) |
| compose 예시 | `deploy/compose/` | 한 호스트에서 PostgreSQL 18 + Qdrant v1.20.2(digest 고정) + 서비스(§3). 운영 토폴로지가 아니다 |
| systemd unit | `deploy/systemd/qdrant-sec.service` | 호스트에 직접 설치할 때의 sandbox된 unit(§4) |

공통 원칙:

- **비밀은 이미지·저장소에 넣지 않는다.** authority 서명 키, 관리형 AEAD 키, CKKS 키 디렉터리, DB 비밀번호,
  Qdrant API key, bearer token은 실행 시 파일로 마운트한다. 서비스는 비밀 파일이 일반 파일이 아니거나, 0600·0400이
  아니거나, 서비스 사용자·root 소유가 아니면 시작을 거부한다(`crates/sec-service/src/config.rs`). `.dockerignore`와 `.gitignore`는 `deploy/compose/secrets/`, `.env`, `.dev/`를 제외한다.
- **CKKS worker 격리.** worker는 서비스의 자식 프로세스로 **서비스와 같은 uid**로 실행된다(uid 분리는 구현되지
  않았다, SECURITY_MODEL §9). worker 자체는 rlimit·`no_new_privs`·실행 파일 SHA-256 pin과, 키를 읽은 뒤 Landlock +
  seccomp 자기 격리를 적용한다(SECURITY_MODEL §7). 배포 예시는 그 위에 프로세스 전체를 가둔다: 컨테이너는 uid
  10001, 읽기 전용 root, `cap_drop: ALL`, `no-new-privileges`이고, systemd unit은 `NoNewPrivileges`,
  `ProtectSystem=strict`, `MemoryDenyWriteExecute`, 주소 계열 제한 등을 쓴다.
- **worker pin.** 배포 빌드의 worker는 OpenFHE를 정적으로 링크하고 경로 독립적으로 빌드되므로(재현 빌드) 해시가
  `deploy/lock.toml` `[openfhe.reference_build].worker`와 같다. 설정의 `ckks.worker_sha256`에 그 값을 넣는다
  (`docs/CRYPTO_PROFILES.md` §10). 다른 toolchain으로 빌드했으면 `build-record.json`의 worker digest를 넣는다.
- **포트.** REST 8080, gRPC 8081. 예시들은 loopback에만 공개한다. 외부에 노출할 때는 TLS를 종료하는 reverse proxy를
  앞에 둔다(서비스 listener는 평문이다).

## 2. 컨테이너 이미지

```sh
docker build -f deploy/docker/Dockerfile -t qdrant-sec:<version> .
```

- multi-stage다. build stage는 lock의 base image(`[container].base_image`, digest 고정)에서 rustup-init을 SHA-256으로
  확인해 설치하고(`rustup_version`, `rustup_init_sha256`, `rust_toolchain`), `tools/build-openfhe-worker.sh`를
  `LOCK_STRICT=1`로 실행해 OpenFHE와 worker를 빌드한다. 빌드한 digest가 lock의 기준 빌드와 다르면 이미지 빌드가
  실패한다. 이어서 `cargo build --release --locked -p sec-service`.
- runtime stage는 같은 base에 `/usr/local/bin/qdrant-sec`, `/opt/qdrant-sec/openfhe-ckks-worker`,
  `/opt/qdrant-sec/build-record.json`, 예시 설정(`/usr/share/doc/qdrant-sec/`)만 담는다. 사용자는 `10001:10001`이다.
- 쓰기 가능한 경로: `/var/lib/qdrant-sec`(state, CKKS 키 디렉터리 등), `/var/lib/qdrant-sec-floor`(nonce floor),
  `/var/log/qdrant-sec`(감사 로그). 셋 다 볼륨으로 마운트한다.
- 기본 명령은 `serve --config /etc/qdrant-sec/qdrant-sec.toml`, 로그는 JSON(`QDRANT_SEC_LOG_FORMAT=json`, §8)이다.
- `tools/lock.py check`가 Dockerfile의 `ARG` 기본값(base image, rustup, toolchain, `LOCK_STRICT=1`)이 lock과 같은지
  CI에서 검사한다.

## 3. compose 예시

```sh
cd deploy/compose
sudo ./init-secrets.sh        # 한 번만. 비밀 파일과 secrets/qdrant-sec.toml을 만들고 bearer token을 한 번 출력
docker compose up --build
curl -s http://127.0.0.1:8080/readyz
```

- `init-secrets.sh`는 `secrets/service/`(authority key, DB 비밀번호, Qdrant API key; uid 10001, 0600),
  `secrets/postgres/db-password`(postgres image 사용자 uid 999), `.env`(`QDRANT_API_KEY`), 그리고 새 token의
  SHA-256을 넣은 `secrets/qdrant-sec.toml`을 만든다. 이미 있는 파일은 덮어쓰지 않는다. token은 다시 출력되지 않으므로
  받아 둔다.
- 이미지는 lock의 `[postgres].image`, `[qdrant].image`와 같은 digest로 고정된다(`tools/lock.py check`).
- Qdrant는 포트를 공개하지 않고 bridge network 안에서만 서비스가 접근한다. 이 network는 TLS가 없으므로 설정이
  `database.tls = "disable"`, `qdrant.allow_insecure_http = true`다. 네트워크를 건너는 배포에서는 쓰지 않는다.
- 볼륨: `pgdata`(DB), `qdrant-storage`(projection, 재생성 가능), `qsec-state`, `qsec-floor`(nonce floor, 따로 백업),
  `qsec-audit`.
- `stop_grace_period`(40초)는 `listen.shutdown_grace_ms`(30초)보다 길다. 서비스는 `SIGTERM`에서 새 연결을 받지 않고
  처리 중인 요청을 기다린다.
- 예시의 DB 사용자는 스키마 소유자이기도 하다(서비스가 시작할 때 migration을 적용한다). 운영에서는 §6처럼 역할을
  나눈다.

## 4. systemd unit

`deploy/systemd/qdrant-sec.service` 머리 주석에 설치 배치가 있다.

- 바이너리 `/usr/local/bin/qdrant-sec`, worker `/opt/qdrant-sec/openfhe-ckks-worker`, 설정·비밀 `/etc/qdrant-sec`
  (디렉터리 `root:qdrant-sec 0750`, 비밀 파일은 `qdrant-sec` 소유 0600), state `/var/lib/qdrant-sec`, nonce floor
  `/var/lib/qdrant-sec-floor`(가능하면 별도 파일시스템), 감사 로그 `/var/log/qdrant-sec`.
- `TimeoutStopSec=45`는 shutdown grace(30초)보다 길다. `Restart=on-failure`.
- `/etc/qdrant-sec`, `/opt/qdrant-sec`는 읽기 전용으로 보인다. 키 회전 등으로 설정을 바꾸면 `systemctl restart`한다.

## 5. 백업 범위와 복원

### 5.1 무엇을 백업하는가

| 대상 | 위치(예시 기준) | 백업 | 비고 |
| --- | --- | --- | --- |
| PostgreSQL DB | `pgdata` / PostgreSQL 클러스터 | 정기 백업(`pg_dump` 또는 물리 백업) | 원본 상태(head, 레코드 암호문, 세션, operation, nonce 표). 복원하면 §5.2 절차가 필요하다 |
| nonce floor 파일 | `nonce_floor_path`(`qsec-floor`) | **DB와 별도로**, 호스트 손실에도 남는 곳에 지속 복제 | DB와 같은 snapshot에서 함께 복원하면 복원을 감지하지 못한다(RECOVERY §8 "floor가 보지 못하는 경우"). 잃으면 `unanchored` 정지 |
| authority 서명 키 | `authority.signing_key_file` | 오프라인 보관 | 매니페스트·receipt·grant 서명. 잃으면 기존 매니페스트를 이어 서명할 수 없다. 은퇴 키는 `authority.retired`에 공개키로 남긴다 |
| 관리형 AEAD 키 | `[[managed_keys]].file` | 오프라인 보관, epoch별 | 잃으면 그 epoch로 봉인한 `managed_payload` 보호 필드를 열 수 없다 |
| CKKS 키 디렉터리 | `[[ckks.contexts]].key_dir` | 오프라인 보관 | `trusted_ckks`의 `secret_key.bin` 포함. 잃으면 저장된 CKKS 암호문을 검색할 수 없다. 키 디렉터리는 0700, 비밀 키 파일은 0600이어야 worker가 읽는다 |
| 감사 로그 | `audit.path` | 보존 정책에 따라 | 복원 대상이 아니라 기록이다 |
| 설정·비밀번호·token hash | `/etc/qdrant-sec` | 설정 관리 | — |
| Qdrant projection | `qdrant-storage` | 불필요 | DB에서 재생성된다(RECOVERY §11) |

서버 백업에 **들어가지 않는** 것(owner 책임, RECOVERY §9·§10):

- private 클라이언트의 `state_dir`(checkpoint, journal, position map). 서버 snapshot이나 export로는 private 검색 상태를
  복원할 수 없다. owner는 export의 `checkpoint_commitment`와 맞는 checkpoint를 별도 신뢰 경계에 보관한다.
- `client_ckks_storage`·private 프로파일의 owner 키, 클라이언트 CKKS 비밀 키.
- 클라이언트 AEAD 사용량 파일 `<키파일>.nonce-budget`(키 파일과 함께 백업한다. 잃으면 RECOVERY §8 마지막 절).

### 5.2 DB 복원 runbook

RECOVERY §8·§9를 따른다. 요약:

1. 서비스를 멈춘다(`systemctl stop qdrant-sec` 또는 `docker compose stop qdrant-sec`).
2. DB를 복원한다. nonce floor 파일은 **복원하지 않는다**(현재 파일을 그대로 둔다).
3. 서비스를 시작한다. floor 검사가 복원(`restore`)이나 floor 없음(`unanchored`)을 감지하면 해당 키의 관리형 봉인을
   정지하고 `GET /readyz`가 `"managed_writes": false`를 보고한다. 읽기와 다른 키의 쓰기는 계속된다.
4. 정지 상태를 확인한다: `qdrant-sec admin nonce-anchor --config <cfg>`(옵션 없이 실행하면 보고만 한다).
5. 서비스 키 collection(`managed_payload`, `trusted_ckks`): 기본 절차는
   `qdrant-sec admin reincarnate --config <cfg> --tenant <t> --collection <id>`다. 이전 collection을 동결하고 새
   collection(새 incarnation)으로 복사·재봉인한다. 실패하면 같은 명령을 다시 실행한다(멱등). 애플리케이션을 새 id로
   전환한 뒤 이전 collection을 삭제한다. 복원된 상태를 그대로 받아들일 때만
   `admin nonce-anchor --config <cfg> --acknowledge-suspension`을 쓴다(RECOVERY §8의 조건 참고).
   두 명령 모두 서비스와 **같은 설정 파일**(같은 `nonce_floor_path`)로 실행한다. 실행 중인 서비스는 재시작 없이 반영한다.
6. 클라이언트 키 collection(`client_ckks_storage`, private 프로파일): owner가 새 collection으로 다시 import하거나
   재구축한다(RECOVERY §9 4번). 최신 checkpoint를 가진 private 클라이언트가 복원된 서버에 접속하면
   `INTEGRITY_VIOLATION`을 받는다. 이것은 의도된 rollback 감지다.
7. Qdrant projection은 projector가 재생성한다(RECOVERY §11). Qdrant 데이터만 잃은 경우에는 1–6이 필요 없다.

DB와 floor를 같은 VM·볼륨 snapshot으로 함께 되돌리는 복원은 이 절차로 감지되지 않는다. 그런 snapshot 정책을 쓰지
않는다.

## 6. 업그레이드와 migration

- DB 역할을 나눈다(RECOVERY §11.4 "DB 역할 최소 권한"): 스키마 소유 역할은 `db migrate`에만, 서비스는 DML만 가진
  역할로 실행한다.
- 업그레이드 순서:
  1. DB를 백업한다(§5.1).
  2. 새 바이너리로 `qdrant-sec db migrate --config <소유 역할 설정>`을 실행한다. 시한 없이 실행되므로 서비스 시작과
     분리한다.
  3. 새 migration이 테이블을 추가했으면 RECOVERY §11.4의 `GRANT`를 다시 실행한다.
  4. 서비스를 새 바이너리로 재시작한다. 적용할 migration이 남아 있으면 DML 역할의 서비스는 권한 오류로 시작하지 않는다.
- **downgrade는 지원하지 않는다.** 이전 바이너리는 자신이 모르는 더 새로운 schema 버전의 DB를 거부한다. 되돌려야
  하면 migrate 전 백업으로 복원하고 §5.2를 따른다.
- worker를 다시 빌드하면 `ckks.worker_sha256`을 새 digest로 바꾼다. 불일치하면 worker spawn이 거부된다(RECOVERY §12).
- 관리형 키 epoch 회전: 새 `[[managed_keys]]` epoch를 추가하고 재시작한 뒤 collection별로 `keys:rotate`를 호출한다
  (데이터 키 변경, SPEC 라우트 표).

## 7. 다중 인스턴스

- 같은 DB를 여러 서비스 인스턴스가 쓸 수 있다. 상태 변경은 PostgreSQL transaction과 행 잠금으로 직렬화되고, 만료
  판단은 DB 시계로 제한된다(RECOVERY §11.4).
- **관리형 쓰기(`managed_payload` 봉인)는 nonce floor 파일을 공유하는 인스턴스끼리만 가능하다.** 한 호스트의 여러
  프로세스는 같은 파일을 공유할 수 있다. 다른 호스트끼리 공유하는 floor는 구현되지 않았다. floor를 공유하지 않는
  인스턴스가 writer를 등록하면 다른 인스턴스가 `foreign` 정지를 기록한다(안전 쪽 실패, RECOVERY §8).
  따라서 여러 호스트로 나눌 때는 관리형 키를 쓰는 인스턴스를 한 호스트에 두거나, 관리형 키가 없는 인스턴스만
  다른 호스트에 둔다.
- 관리 명령(`admin reincarnate`, `admin nonce-anchor` 등)도 서비스와 같은 floor 파일로 실행한다.
- private 클라이언트의 `state_dir`은 클라이언트 하나가 소유한다(장치 간 동기화 없음, PRIVATE_INDEX §15).

## 8. 감시와 로그

| 항목 | 내용 |
| --- | --- |
| `GET /healthz` | 프로세스가 응답하면 200. 인증 없음 |
| `GET /readyz` | 준비됐으면 200, 아니면 503. 본문 `{"ready", "database", "qdrant"?, "ckks"?, "audit"?, "managed_writes"?}`. backend 검사는 1초 캐시, 검사당 2초 제한. `managed_writes: false`(nonce floor 정지)는 `ready`를 바꾸지 않으므로 따로 경보를 건다. `audit: false`는 `audit.on_failure = "fail_closed"`에서 감사 파일 실패이며 `ready`가 false가 된다 |
| 로그 | stderr. `QDRANT_SEC_LOG_FORMAT=json`이면 한 줄에 JSON 객체 하나, `text`(기본)는 사람이 읽는 형식. text는 stderr가 terminal일 때만 ANSI 색을 쓰고 `NO_COLOR`가 있으면 쓰지 않는다. 수준은 `RUST_LOG`(기본 `info`) |
| 감사 로그 | `audit.path`의 JSON-lines. 요청별 결과(비밀 값 없음) |
| 경보 후보 | `/readyz` 503, `managed_writes: false`, 오류 로그 `nonce floor`·`state store clock ahead of the database clock`, 반복되는 CKKS worker kill·timeout |

### Prometheus 메트릭

`listen.metrics = "127.0.0.1:9090"`을 주면 별도 리스너가 `GET /metrics`(text format 0.0.4)만 제공한다. 기본은 꺼짐이다.
인증이 없으므로 loopback이나 감시 전용 주소에 둔다. tenant·subject·collection·id label은 없다.

| 메트릭 | 내용 |
| --- | --- |
| `qdrant_sec_requests_total{operation,result}` | 감사 로그와 같은 연산·결과(`OK` 또는 오류 코드)별 요청 수. 인증 실패는 `operation="authenticate"` |
| `qdrant_sec_request_duration_seconds` | 연산별 소요 시간 histogram. 감사 로그와 같은 굵은 구간(10ms·100ms·1s·10s)이고 `_sum`은 없다 |
| `qdrant_sec_admission_refusals_total{limit}` | 동시성 한도(`global`, `tenant`)로 본문을 읽기 전에 거부한 요청. 위 표에는 들어가지 않는다 |
| `qdrant_sec_requests_in_flight`, `qdrant_sec_requests_limit` | 사용 중인 전역 permit과 `limits.global_concurrency` |
| `qdrant_sec_ready`, `qdrant_sec_component_up{component}` | `/readyz`와 같은 값(1초 캐시 공유). `component`는 `database`·`qdrant`·`ckks`·`managed_writes`·`audit` |
| `qdrant_sec_audit_events_lost_total` | 감사 파일에 쓰지 못한 이벤트(또는 묶음) 수 |
| `qdrant_sec_build_info{version}` | 실행 중인 버전 |

경보 예: `qdrant_sec_ready == 0`, `qdrant_sec_component_up{component="managed_writes"} == 0`,
`increase(qdrant_sec_audit_events_lost_total[5m]) > 0`, `rate(qdrant_sec_requests_total{result="UNAVAILABLE"}[5m]) > 0`.
Counter는 인스턴스별이고 재시작하면 0부터다. projection 지연은 메트릭이 아니다.

## 8.1 할당량과 질의 예산

| 설정 | 기본 | 넘으면 |
| --- | --- | --- |
| `quotas.max_collections_per_tenant` | 10000 | `create_collection`·`import`가 `BUDGET_EXCEEDED`. 삭제한 collection은 행이 정리될 때까지(`sessions.history_retention_ms`) 센다 |
| `quotas.max_retained_operations_per_tenant` | 0(무제한) | 새 쓰기·세션이 `BUDGET_EXCEEDED`. commit된 private 검색의 기록은 collection과 수명이 같으므로 값을 줄 때는 collection 교체 계획이 필요하다 |
| `quotas.max_concurrent_exports_per_tenant` | 8 | `create_export`가 `BUDGET_EXCEEDED`. 진행 중인 export가 끝나거나 만료되면 풀린다 |
| `ckks.query_budget` | 없음 | `trusted_ckks` 검색이 창이 끝날 때까지 `BUDGET_EXCEEDED`(SECURITY_MODEL §2.6) |

모두 DB에서 검사하므로 모든 인스턴스에 같은 값을 둔다. import와 키 회전은 할당량에서 멈출 수 있으며 같은 요청을 다시 보내면 이어진다.

## 9. 알려진 한계

- projection 지연 메트릭이 없다(§8).
- CKKS worker는 서비스와 같은 uid로 실행된다(§1).
- 다른 호스트 사이의 nonce floor 공유가 없다(§7).
- 컨테이너 이미지는 lock의 base image toolchain(g++ 13.3.0, cmake 3.28.3)에서만 기준 worker digest를 재현한다.
  base가 바뀌면 `--build-arg LOCK_STRICT=0`으로 빌드하고 `build-record.json`의 digest를 pin한다.
- PostgreSQL HA(동기 복제 승격)를 통한 무손실 복구는 지원 범위가 아니다(RECOVERY §8 "동기 복제 failover", §9).
