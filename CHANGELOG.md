# 변경 이력

이 파일은 qdrant-sec v2의 변경 이력과, 대체된 레거시 1.x 포크의 감사 기록을 함께 보존한다(스펙 §25: 현재 계약은
`docs/SPEC.md`, 결정의 이유는 `docs/adr/`, 과거 감사 기록은 changelog).

## 2.0.0-alpha.1 (미출시)

qdrant-sec를 Qdrant 포크가 아닌 독립 서비스로 다시 구현한 첫 버전이다. 레거시 1.x와 저장 형식·API·서명 형식이
호환되지 않으며, 데이터는 `qdrant-sec-migrate`로 옮긴다(아래 "레거시 대비 호환성 변경").

### 구조

- 수정하지 않은 Qdrant v1.20.2(commit `23065a0`, 릴리스 바이너리 checksum 고정) + qdrant-sec 서비스(`qdrant-sec`) +
  PostgreSQL 18 상태 저장소 + 클라이언트 측 private index로 구성한다([ADR-0001], [ADR-0002]).
- 보안 컬렉션의 원본은 PostgreSQL이다. Qdrant에는 `managed_payload`의 공개 projection만 immutable generation으로
  보내고 활성 포인터는 DB에 둔다. 쓰기는 outbox로 projector에 전달된다(`crates/sec-service/src/projector.rs`).
- `StateStore` trait에 `PgStore`(SERIALIZABLE 트랜잭션, checksum이 붙은 migration 0001–0006)와 `MemStore`(dev 전용)를
  두고 같은 conformance 시험을 돌린다(`crates/sec-state`).
- CKKS는 OpenFHE v1.6.1(`b59e1f2`)로 빌드한 C++ worker(`workers/openfhe-ckks`)가 맡는다. 서비스는 실행 파일 SHA-256을
  spawn마다 검사하고, rlimit·no_new_privs·fd 정리를 적용한 worker pool로 frame 프로토콜 v1을 쓴다. worker에는 임의
  암호문 복호 명령이 없다([ADR-0005]). 공급망 입력은 `deploy/lock.toml` 하나에 고정하고 CI가 `tools/lock.py check`로 확인한다.
- REST(`/sec/v1`)와 gRPC(`qdrant_sec.v1.SecService`, REST DTO JSON envelope)는 같은 command handler를 쓴다([ADR-0006]).
- 모든 secret은 파일 경로로만 참조하고(0600/0400 검사), bearer token은 SHA-256으로만 설정한다(`crates/sec-service/src/config.rs`).
- Rust SDK `sec-client`, Python 바인딩 `sec-client-py`(pyo3 + maturin), 이전 도구 `qdrant-sec-migrate`를 추가했다.

### 프로파일

컬렉션마다 생성 시 하나를 고정한다(`crates/sec-protocol/src/profile.rs`, capability 표는 `docs/SPEC.md`).

- `managed_payload`: 게이트웨이 신뢰. 보호 필드는 첫 durable 쓰기 전에 관리형 AEAD로 봉인, 검색은 Qdrant 공개 projection(`eventual`).
- `trusted_ckks`: 신뢰 worker가 점수를 복호하는 pinned revision 전체 스캔(`authoritative`). CKKS 프로파일
  `ckks-v2-n8192-d2-s50`(BV), `ckks-v2-n16384-d2-s50`(HYBRID).
- `client_ckks_storage`: owner 서명 CKKS 암호문과 client AEAD payload의 저장 전용.
- `private_ann_ids_visible`, `private_ann_ids_hidden`: 클라이언트 HNSW over Path ORAM + 결과 ORAM. 서버는 고정 모양
  transcript와 고정 크기 bucket만 본다([ADR-0004]).
- distance는 `dot`, `cosine`만. 고급 연산(recommend, discover, group, mmr, fusion, matrix, facet, order_by)은 모든 프로파일에서
  `UNSUPPORTED_CAPABILITY`다.

### 인코딩 v2

- 모든 서명·digest·AAD 입력을 `sec_protocol::canonical` 한 문법(u32be 길이 domain·bytes, big-endian 정수)으로 만들고 domain은
  `qdrant-sec/v2/` 접두어로 `sec_protocol::domains`에만 둔다([ADR-0003]). 고정 bytes는 `crates/sec-protocol/testdata/v2-vectors.json`.
- sealed envelope v2(클라이언트 키, ORAM bucket)와 v3(관리형, tenant 결합), 관리형 nonce `writer_epoch(u32) || counter(u64)`([ADR-0007]).
- ORAM bucket 트리 자체를 Merkle 트리로 쓴다(`ORAM_NODE` 노드 해시, frontier 검증).
- 레거시 test vector 10개를 `testdata/legacy/`에 바이트 동일하게 보존하고 `sec_crypto::legacy`(migration 전용)가 바이트 단위로 재현하는지
  `crates/sec-crypto/tests/legacy_vectors.rs`가 검사한다.
- 검토 중 의미가 바뀐 메시지는 domain 버전을 올렸다: `ckks-query/2`, `projection-point/2`. `PRIVATE_OPEN`·`PRIVATE_ABANDON`은
  alpha 이전에 같은 domain에서 만료 필드를 추가했다([ADR-0009]).

### private index 파라미터

- 권장 파라미터를 N·d에서 유도한다(`crates/sec-private-index/src/tuning.rs`, [ADR-0011]): `m = 16`, `ef_construction = 200`,
  round당 64 path, `base_rounds = ceil(f·N/64) + 1`, `ef_search = base_rounds × 64`, `f`는 측정한 균일 분포 최악값에 여유를 둔 값.
- 평가 grid N ∈ {1k, 10k} × d ∈ {128, 768, 1536} × corpus 5종의 30칸이 recall 기준(mean ≥ 0.95, p10 ≥ 0.90)을 통과했다. 이전 예산은
  N=1k에서 15칸 중 4칸만 통과했다. 대가로 질의당 전송량이 1.6–2.9배 늘었다(`docs/SPEC.md`, `docs/PRIVATE_INDEX.md` §13.2).
- SDK `PrivateParamsBuilder` 기본값이 `tuning`을 쓰고, `ManifestBuilder::private_ann`은 한도를 명시하지 않으면 private 한도를 넓힌다.
- 검색 중 stash 초과는 soft bound다(commit하고 checkpoint에 패딩 없이 저장). genesis 초과만 오류다.
- 64 MiB를 넘는 journal은 32 MiB chunk로 봉인한다(`crates/sec-private-index/src/journal.rs`).

### 이전 도구

- `qdrant-sec-migrate inventory | verify | run | check-certificate`(`crates/sec-migrate`). 레거시 컬렉션마다 판정을 내고, 새 collection·새
  incarnation으로 검증된 import를 한 뒤 owner 서명 migration 인증서를 쓴다. client 키 변환은 owner 프로세스에서만 한다(`docs/MIGRATION.md`).

### 검토에서 고친 보안 문제

1차 검토는 확인된 47건(high 7, medium 9, low 31)을, 2차 게이트는 4건(N1–N4)과 그 수정의 후속 8건(GC-1, GC-2, F1–F6)을 남겼다.
주요 항목은 다음과 같다. 남은 항목은 `docs/SECURITY_MODEL.md` §9, `docs/RECOVERY.md` §14에 있다.

- **tenant 결합 식별자**(high): collection id 전역 유일(`collections_global_id`), projection 이름에 tenant tag(`secp_<tag>_<uuid>_g<n>`),
  point id에 tenant(`projection-point/2`), 관리형 envelope v3의 AAD·하위 키에 tenant([ADR-0008]).
- **owner 서명 private 세션**(high → 2차 N2): open과 abandon을 owner가 서명하고, 서명에 만료를 넣고, 소비한 요청을 `owner_requests`에
  durable하게 기록해 서명 하나가 세션 하나(abandon은 한 번)만 만들게 했다. open은 `request_id`별로 멱등이다([ADR-0009]).
- **compat passthrough 격리**(high): 기본 꺼짐. 켜면 평문 컬렉션을 tenant namespace `t<16 hex>_`로 바꾸고 본문 참조·목록·오류 본문까지
  다시 쓴다(`crates/sec-service/src/compat.rs`).
- **관리형 nonce 재사용**(high): DB 밖 nonce floor 파일, 실행 중 rollback(`high_water`)과 외부 writer 감지, `admin reincarnate`,
  `/readyz`의 `managed_writes`. 다중 인스턴스는 floor 공유가 전제다([ADR-0007]).
- **recovery 교착**(high): window를 기록하지 못하고 만료된 검색 세션도 recovery 원본으로 받는다(`logic::is_recoverable_original`).
- **private export 동결 해제**(high): 끝나지 않은 export는 lease 만료 뒤 `aborted`되고 동결이 풀린다. `admin export-abort` 추가.
- **HNSW 중복 벡터 붕괴**(high): 이웃 선택 heuristic이 같은 벡터의 사본을 모두 버리던 문제를 고쳤다(`crates/sec-private-index/src/hnsw.rs`).
- **CKKS 질의 서명**(medium): `CKKS_QUERY/2`가 filter digest·`with_public`·결과 수·만료를 묶고 request id당 한 번만 받는다([ADR-0012]).
- **API 수준 CKKS 복호 oracle**(medium): `[[ckks.contexts]] tenants`로 context를 tenant에 한정한다. 같은 tenant 안의 oracle은 남는다.
- **import 재개**(medium): 재개는 원래 `request_id`와 `write_data`를 요구하고, 동결·`recovery_required` 컬렉션에는 쓰지 않는다.
- **키 회전**(medium): `rotate_key`가 새 epoch의 매니페스트를 먼저 저장한 뒤 재봉인한다.
- **reincarnate 동시 쓰기 유실**(medium): 먼저 동결하고 최종 head를 읽으며 결정적 id로 재실행할 수 있다. 옛 owner 서명은 제거한다.
- **보존과 GC**(medium, N1·GC-1·GC-2·F1·F2): read lease는 해제 시 삭제, 이력·outbox GC와 쪽 단위 실행, committed private receipt는
  incarnation 수명 동안 보존, ACK `NOT_FOUND`를 완료로 보는 클라이언트([ADR-0010]).
- **한도**: 응답 `max_response_bytes`, export의 쪽 단위 읽기와 조기 중단, CKKS 공개 재료·평가 키 크기, gRPC frame 한도 오류 코드,
  stage chunk의 바이트 한도, `policy.max_request_ttl_ms ≥ owner 서명 수명` 설정 검사(F3).
- **기타**: projection drop과 검색의 경합(`dropping` 상태, 검색 재시도), 직렬화 재시도 소진은 `UNAVAILABLE`, `frozen` 컬렉션은 세션
  만료로 상태가 바뀌지 않음, recovery grant digest 검증, recovery `request_id` binding.
- **시험 보강**: leakage 시험이 DB row·`pg_dump`·WAL(양성 대조 포함)·Qdrant storage·snapshot·로그·감사·worker stderr를 검사하고
  `SEC_REQUIRE_*`에서는 건너뛰지 않는다. projector 동시성 시험(`projector_concurrency.rs`)이 버그 3건을 찾아 고쳤다. 평가 grid와
  frame fixture 독립 생성기(`tools/gen-frame-fixtures.py`)를 CI에 넣었다.

### 전체 리뷰 반영

독립 전체 리뷰가 확인한 83건(중복 1건 제외)을 반영했다. 남은 한계는 `docs/SECURITY_MODEL.md` §9, `docs/RECOVERY.md` §14에 있다.

#### 관리형 nonce·암호 위생

- nonce floor를 fail closed로 다시 설계했다([ADR-0007], RECOVERY §8). floor가 없거나 비었거나 손상되었는데 DB에 writer가 있으면
  관리형 봉인을 거부하고(`unanchored`), 감지한 이상(`restore`·`foreign`·`unanchored`·`rollback_under_process`)은 floor의 `suspend`
  줄로 남아 재시작으로 풀리지 않는다. 해제는 `admin reincarnate` 또는 새 `admin nonce-anchor --acknowledge-suspension`뿐이다.
- writer epoch는 DB 최대값과 floor 최대값 둘 다의 위에서 할당한다(`register_writer_above`). 같은 백업을 여러 번 복원해도 기록된
  epoch가 다시 나오지 않는다. reincarnate한 incarnation의 면제는 다음 정지까지만 유효하다(영구 면제 제거).
- 등록마다 64비트 무작위 counter base를 더한다(nonce 배치·envelope은 그대로). floor가 볼 수 없는 복원에서도 충돌 확률은 약 (n1+n2)/2^64다.
- 실행 중인 서비스가 봉인 전에 floor를 이어 읽어 관리 명령이 재시작 없이 반영된다. writer는 처음 봉인할 때만 등록하므로 봉인하지 않는
  관리 명령이 가짜 `foreign` 정지를 만들지 않는다. 검사 순서는 DB → floor → DB이고 `writer` 줄 하나가 `intent` 하나만 해소한다.
  실패·취소된 등록은 `intent_failed`로 자기 intent를 해소한다. floor 기록 실패는 봉인을 거부한다(줄마다 fsync).
- 실행 중인 서비스는 등록 뒤에 기록된 정지가 `anchor`로 이미 풀렸어도 그 writer epoch를 버린다. DB가 이 프로세스의 writer epoch를
  모르면(등록 전으로 복원) `INVALID_ARGUMENT`를 되풀이하지 않고 `rollback_under_process`로 정지한다(`/readyz`에 보인다).
- nonce floor의 append(줄 쓰기와 fsync)와 열 때의 끝 줄 복구가 같은 배타 파일 lock을 쓴다. 관리 명령이 floor를 여는 순간 서비스가
  쓰는 중인 줄을 찢어진 줄로 잘라 내지 않는다.
- 관리형 열기 경로는 tenant를 묶은 envelope v3만 받는다(`ManagedAead`는 시험 전용).
- 서비스·클라이언트·이전 도구·worker가 비밀 파일을 `O_NOFOLLOW`로 연 descriptor를 `fstat`으로 검사하고 그 descriptor에서 읽는다
  (검사-사용 경쟁 제거, 64 KiB 상한, 남이 쓸 수 있는 부모 디렉터리 거부).
- 비밀 비교를 상수 시간 비교로, wire `RecordWrite`/`RecordView`의 `Debug`를 가림 처리로 바꿨다. 클라이언트 `.nonce-budget`을 잃으면
  `INTEGRITY_VIOLATION`이고 `NonceBudgetStore::acknowledge_lost_budget`으로만 계속한다.
- OpenFHE worker: 입력 암호문 구조(context·key, 원소 수, level·scale, tower·ring dim·modulus, 계수 < q)를 계산 전에 검사하고, 키를
  읽은 뒤 Landlock과 seccomp-bpf로 스스로를 가둔다(지원하지 않는 커널에서는 해당 층을 건너뛰고 stderr에 기록,
  `confinement-selftest`). 승인된 principal의 chosen-ciphertext 채점에 따른 키 수준 위험은 남는다(SECURITY_MODEL §2.6).
- worker seccomp가 `fchmodat2`와 확장 속성(ACL) 변경(`setxattr`·`removexattr`류, `setxattrat`·`removexattrat`), 다른 프로세스로의
  signal(`kill`·`tgkill`·`rt_(tg)sigqueueinfo`는 자기 자신에게만, `tkill`·`pidfd_send_signal`, `F_SETOWN`·`FIOSETOWN`)도 막는다.
  Landlock에는 이 권한이 없고 worker는 서비스 파일의 소유자라 이전에는 0600 키 파일 권한을 풀거나 서비스에 signal을 보낼 수 있었다.
  TSYNC가 실패하면 호출 스레드만 가두지 않고 seccomp를 `unavailable`로 보고하며, 상태 줄에 격리 시점 스레드 수(`threads=N`)를 더한다.
- 레거시 reader는 `sec-crypto`의 `legacy` 기능 뒤에 두고 `sec-migrate`만 켠다. vector 재현 전용 봉인·wrap 경로는 `legacy-vectors`
  기능에만 있다. CI가 serving crate에 `legacy`가 들어가지 않았는지 확인한다.
- 관리형 nonce budget은 key id 단위로 tenant가 공유한다(다중 tenant는 key id를 나누도록 문서화).

#### private index

- ORAM이 실제 block을 위치(bucket·stash·이번 세션에 읽은 경로)와 관계없이 항상 `pos[x]`로 읽고 remap한다. 예전 stash 대체 규칙은
  real과 dummy 칸을 반복 비율로 구별할 수 있게 했다(분류기 정확도 0.71).
- abandon 뒤 refresh: 포기한 window의 leaf를 읽어 그 leaf의 block에 새 leaf를 주는 결과 없는 세션을 commit한 뒤에야 검색을 허용한다.
  abandon 응답에 `revealed_windows`가 추가되어 journal을 잃은 경우도 처리한다(RECOVERY §7.2). refresh는 writeback 상한 안으로 나눠
  journal 교체로 이어진다.
- `abandon_unresolved()`가 완료할 수 없는 operation도 포기하고(일시적 오류는 그대로 반환, commit된 operation·bulk load 제외),
  abandon을 journal에 먼저 기록한다. 서버는 포기하는 root의 열린 Recovery 세션을 함께 끝낸다.
- 세션 lease가 read window·stage마다 갱신된다. 서명된 grant의 만료는 open 때 고정(`sessions.grant_expires_at_ms`)이라 갱신 뒤 멱등
  재-open이 같은 grant를 받는다.
- 검색은 세션을 열기 전에 최악 writeback으로 봉인 budget을 검사한다(`BUDGET_EXCEEDED`, journal·서버 요청 없음, `searches_remaining()`).
- `state_dir`을 클라이언트 하나만 연다(`state.lock`, 두 번째는 `UNAVAILABLE`). 원자적 쓰기의 temp 이름이 고유하다.
- grant digest가 기록되지 않은 Recovery 세션의 commit은 `LEASE_FENCED`다.
- upper 단계 예산이 끝나면 가져온 노드 중 가장 가까운 노드에서 base 단계를 시작한다.
- read window가 같은 transcript에서 이미 보낸 bucket을 생략하고 클라이언트가 보관한 hash로 root를 검증한다. 질의당 바이트(생략 전):
  N=1k d=128 6.4 MB(17.8), d=768 27.1 MB(82.2), d=1536 51.8 MB(157), N=10k d=128 75.0 MB(185.0). receipt 뒤 journal은 commit 암호문을
  지운다.
- 로컬 I/O 오류가 파일 역할과 `ErrorKind`를 담는다(OS 메시지·경로 없음).
- replay가 journal과 어긋나거나(다른 클라이언트 버전이 쓴 journal 등) journal이 checkpoint와 맞지 않으면 `INTERNAL`이 아니라
  `RECOVERY_REQUIRED`다. 예전에는 이 결정적 실패를 일시적 오류로 보아 `abandon_unresolved`가 포기하지 못하고 검색이 계속 막혔다
  (RECOVERY §7).

#### 상태 저장소

- 만료 처리가 다른 head 전이와 같은 lock 순서(`collections` → `collection_heads`)를 쓴다(deadlock 제거). 재시도 backoff 동안 연결을
  돌려주고, lock·statement·idle-in-transaction 시한 초과는 재시도 가능한 `UNAVAILABLE`이다.
- 버전 GC가 head lock 없이 쪽 단위(`StoreConfig::version_gc_page`)로 지운다. 검색·projector는 active generation을 키로 조회하고,
  `list_projection_generations`는 `dropped`가 아닌 행만 돌려준다. 미해결 세션 조회에 부분 index를 쓴다.
- 컬렉션 삭제가 두 단계다: 저장소가 `deleted` 표시와 generation `dropping` claim을 한 transaction에서 하고 서비스가 Qdrant에서 지운다.
  실패한 drop은 GC가 다시 하고, `history_retention_ms` 뒤 행을 purge한다(tombstone 유지). 같은 `?request_id=`의 재삭제는 같은 응답이다.
- CAS에서 졌거나 활성화 전에 죽은 build의 generation을 drop 대상으로 삼는다.
- 동결 해제 시 미해결 세션이 있으면 `recovery_required`로 넘긴다.
- 중단된 `rotate_key`를 같은 `request_id`로 재시도하면 이어서 끝난다(batch 하위 id·digest를 내용과 재봉인 레코드의 version
  generation에서 유도, keyset cursor).
- 레코드 쓰기(`WriteOp::manifest_digest`)가 계획·봉인한 매니페스트를 묶는다. 그 사이 `rotate_key`가 head를 새 매니페스트로 옮겼으면
  `STALE_REVISION`이다. 느린 쓰기가 rotation 성공 응답 뒤에 옛 epoch envelope을 commit하지 않는다.
- 만료 판단의 인스턴스 시계를 PostgreSQL 시계 + `policy.max_clock_skew_ms`로 제한한다.
- `upsert_op`가 다른 digest를 조용히 무시하지 않고 `REPLAY_CONFLICT`다(Mem·PG 동일).
- `client_ckks_storage` owner version 최고값을 삭제·GC 뒤에도 보관해(`record_owner_marks`) 지운 레코드를 옛 서명으로 되살릴 수 없다.
- 바이너리보다 새 스키마를 거부하고 migration 오류에 SQLSTATE·서버 메시지를 담는다. migrator는 `schema_migrations`가 있으면
  `CREATE`하지 않아 서비스를 DML 전용 역할로 실행할 수 있다(RECOVERY §11.4).
- `sec-state`의 `conformance` feature는 기본에서 빠졌다. Mem·PG GC 규칙 동등성은 conformance와 무작위 비교 시험이 지킨다.

#### 전송·운영

- gRPC는 tonic이 본문을 읽기 전에 HTTP 계층에서 전역 permit → bearer 인증 → tenant permit → 한도·시한 안 본문 읽기 순으로 받아들인다.
  HTTP/2 stream 수 상한과 keepalive가 있다.
- 요청 시한(`limits.body_read_timeout_ms`, `limits.request_timeout_ms`), tenant 동시성 상한(`limits.tenant_concurrency`), tenant별
  재전송 표 상한(`limits.max_replay_entries_per_tenant`)을 추가했다. 요청 nonce 예약은 인가·정책 검사 뒤에 한다. 시한으로 끊긴
  요청도 `OUTCOME_PENDING`/`cut_off`로 감사된다.
- PostgreSQL 시한(`database.connect_timeout_ms`·`pool_wait_timeout_ms`·`statement_timeout_ms`·`lock_timeout_ms`·
  `idle_in_transaction_timeout_ms`)과 TLS(`database.tls` = `auto`/`verify_full`/`disable`, `database.ca_file`, 평문 fallback 없음).
  `auto`는 URL의 `hostaddr`(실제로 접속하는 주소)도 loopback이어야 평문을 쓴다.
- Qdrant·compat upstream과 SDK·이전 도구에 사설 CA를 지원하고, loopback이 아닌 호스트로의 평문 `http://`는 명시적 허용
  (`qdrant.allow_insecure_http`, `SEC_ALLOW_INSECURE_HTTP=1`, `SEC_LEGACY_ALLOW_INSECURE_HTTP=1`) 없이 거부한다. SDK는 redirect를
  따르지 않는다(3xx는 `OUTCOME_PENDING`).
- SDK 재시도 중 한 번이라도 `OUTCOME_PENDING`이었으면 결과도 `OUTCOME_PENDING`이다.
- `/readyz` 검사를 1초 캐시·단일 실행·검사당 2초로 제한한다. 관리형 봉인 writer 상태는 키별 lock이다.
- 감사 로그를 bounded queue와 writer 스레드로 옮기고 `audit.on_failure`(`fail_open` 기본, `fail_closed`)를 추가했다. compat 감사가
  연산 분류와 대상 pseudonym을 기록한다.
- 매니페스트 공개 필드 이름이 `_sec_`로 시작하면 `INVALID_ARGUMENT`다.
- `serve`가 SIGTERM·SIGINT에 `listen.shutdown_grace_ms`까지 처리 중 요청을 기다리고 감사 로그를 닫은 뒤 0으로 끝난다.
- 시한이 지나 버려진 요청도 감사 파일에 `OUTCOME_PENDING`/`cut_off`로 남는다(감사 로그를 그 요청들이 끝난 뒤에 닫는다). 닫힌 뒤의
  이벤트는 유실로 센다. `audit.on_failure = "fail_closed"`는 `audit.path`를 요구한다.

#### client_ckks_storage·SDK·이전 도구

- `client_ckks_storage`는 owner가 비밀 키를 가진 `ClientCkksContext`만 쓴다. 서비스 context digest와 같거나 모르는 profile, slot 수를
  넘는 dimension은 생성에서 거부한다. 이 프로파일은 CKKS worker 없는 서비스에서도 동작한다.
- 레코드에 owner version을 넣어 `record-signature/2`로 묶었다. 서비스는 version 없는 레코드와 기존 이하 version을 거부한다.
- SDK가 `get_records`·export 응답의 owner 레코드 서명을 다시 검증한다. 선택적 owner 키 고정(`owner_key`, `SEC_OWNER_KEY`, Python
  `owner_keys`)은 서비스가 준 매니페스트의 owner 서명을 확인하고, `RecordFreshness` 기준점은 rollback·삭제 부활·매니페스트 교체를
  거부한다. 기준점이 고정한 컬렉션 ID는 서비스가 다른 프로파일의 매니페스트를 내도 거부한다. 기준점은 삭제를 그 ID에서 본 최고 version과 삭제 시각(µs) 중 큰 값으로 기록한다. 숨김·누락과 기준점이 보지 못한 상태는 탐지하지 않는다.
- 이전 도구 인증서 v2가 평문 신뢰 근거(`trust_basis`), owner 평문 digest, 원본 재확인 여부를 서명한다(`check-certificate --plaintext`).
  `--legacy-url` 원본은 검증 뒤 다시 읽어 바뀌었으면 목적지를 지운다. private 검증 검색은 별도 replica 컬렉션에서 한다. 실패하면
  목적지를 지우고 결과를 밝힌다. 평탄화 경로 중복·겹침은 거부한다. `--ckks-work-dir`는 `--ckks-key-dir`로 바뀌었다.
- Python 바인딩: `Client.meta`, `get_records`, `delete_records`, `get_operation`, `ack`, `PrivateCollection.take_recovered`, `recover()`의
  결과 dict. 오류 메시지에 입력 값을 넣지 않는다.
- 응답 DTO와 route template을 `sec_protocol::views`·`routes`로 옮겼다.

#### 빌드·CI·배포

- OpenFHE를 정적으로 링크하고 경로를 `-ffile-prefix-map`으로 고정해 worker를 재현 가능하게 빌드한다. 설치 prefix stamp가 맞지 않으면
  빌드가 실패한다. `deploy/lock.toml` 기준 digest와 예시 `worker_sha256`을 갱신했고 `tools/lock.py check`가 더 많은 어긋남을 잡는다.
- CI: action SHA 고정, `contents: read`, toolchain 1.97.0 고정과 MSRV 1.94.0 잡, `cargo-deny`, 도구 시험, crate 의존 방향 검사
  (`tools/check-layering.py`), 독립 vector 검사(`tools/check-v2-vectors.py`).
- 시험 도우미를 dev 전용 crate `sec-testkit`으로 모았고 시험이 PostgreSQL 포트·`pg_dump` 경로를 하드코딩하지 않는다. grid 자식
  프로세스 출력을 동시에 비우고 칸마다 임시 디렉터리를 지운다.
- `tools/dev/qdrant.sh`(loopback 기본, 실제 pid, pipe에서 멈추지 않음), `tools/dev/postgres.sh`(부모 디렉터리 소유권을 바꾸지 않음),
  `tools/dev/selftest.sh`.
- 배포 예시 `deploy/docker`, `deploy/compose`, `deploy/systemd`와 운영 문서 `docs/OPERATIONS.md`(백업 범위, 복원, 업그레이드, 다중
  인스턴스, 감시). 로그는 terminal에서만 색을 쓰고 `QDRANT_SEC_LOG_FORMAT=json`을 지원한다.
- 설계 문서 의존 그림, SPEC 라우트 표, grid 설명을 실제와 맞췄다.

#### 스키마·인코딩(alpha, 호환 깨짐)

- PostgreSQL migration `0004_lifecycle`(삭제 수명주기 열, GC 진행 표시, 부분 index, 기존 삭제 컬렉션 정리 대상 전환)과
  `0005_grant_expiry_owner_marks`(`sessions.grant_expires_at_ms`, `record_owner_marks`). 서비스 실행 역할에 새 테이블 권한이 필요하다.
- 새 domain `qdrant-sec/v2/record-signature/2`, `qdrant-sec/v2/record-write/2`, export item 하위 태그 3, 레코드 codec format 2(owner
  version이 있을 때만). 이전 인증서 `qdrant-sec-migrate/certificate/v2`(v1 거부).
- 서비스 내부 rotation batch digest purpose `rotate_key_v3`, batch 하위 id `{rid}.rot<16 hex>`.
- wire: `RecordWrite`/`RecordView.owner_version`, `AbandonSessionResponse.revealed_windows`. read window `buckets`는 이미 보낸
  bucket을 생략한다(클라이언트·서버를 함께 올려야 한다).
- 로컬 형식: nonce floor 줄 종류 `intent`·`suspend`·`anchor`·`intent_failed`와 출처가 있는 `incarnation`(이전 바이너리는 새 줄이 있는
  floor를 읽지 못한다), private journal의 `Refresh`·`abandon`, `state_dir/state.lock`.
- 기존 vector 값은 바뀌지 않았고 `v2-vectors.json`·`v2-crypto-vectors.json`에 record 서명, body digest, 매니페스트·state head·private
  commit 서명 메시지, v2 record 서명, 인증서 digest를 추가했다.

#### 계약 문서에서 옮긴 이력

- SPEC 평가 grid "이전 grid 파라미터와 비교"(2026-12-12 측정: `m`=16, `ef_c`=100, `ef_s`=128, `L`=4, `P`=16, `upper`=4, 층 0 예산 =
  N의 25%): 이전 통과 칸 / recall 평균 범위는 N=1k d=128 2/5(0.795–0.970), d=768 1/5(0.665–1.000), d=1536 1/5(0.660–1.000),
  N=10k d=128 4/4(0.970–1.000, uniform 기록 없음), d=768 1/5(0.610–0.965), d=1536 0/5(시간·메모리 상한으로 중단). 이전 MB/질의·p50 ms·
  RSS MiB는 9.6·52–58·140–147, 37.7·187–222·522–529, 71.5·386–433·985–992, 117·770–872·1424–1435, 463·2567–2976·5304–5694였다.
  권장 파라미터 뒤 30칸 모두 통과했다. 이전 peak RSS 5.3 GiB(N=10k d=768)는 질의 수에 비례해 늘던 FakeServer 보관분이었다.
- RECOVERY §14 "큰 journal": genesis journal이 64 MiB를 넘는 index(N=10,000, d=128 등)를 만들 수 없던 문제는 32 MiB chunk 봉인으로
  해결됐다. 미해결 위험의 "recovery 상호운용"(window digest, recovery receipt `operation`, recovery commit `request_id`)과 "세션 open
  멱등성"도 해결되어 목록에서 뺐다.
- RECOVERY §11.4: 만료 처리가 head 행을 먼저 잠가 쓰기와 deadlock(40P01)이 나던 문제는 lock 순서 통일로 해결됐다.
- PRIVATE_INDEX §15: window digest 세션 binding, recovery receipt operation, recovery `request_id` 규약, 세션 열기 멱등성, Recovery 세션
  개시 시점, writeback overflow liveness는 모두 해결되어 목록에서 뺐다(현재 동작은 RECOVERY §4.2, §7). nonce budget 사전 검사 전에는
  read 뒤 봉인에서 실패해 collection이 `recovery_required`로 갇힐 수 있었다.

#### 후속 리뷰 반영

- `qdrant-sec-migrate`: private rebuild는 `state_dir`(와 검증 replica의 `<state_dir>.validation-replica`)를 첫 서비스 호출 전에
  배타적으로(0700) 만든다. 이미 있는 경로는 `ALREADY_EXISTS`로 거부하고, 실패 시에는 이번 실행이 만든 디렉터리만 지운다. 같은
  계획으로 동시에 돈 다른 실행의 살아 있는 상태 디렉터리를 지울 수 있던 문제를 고쳤다.
- `qdrant-sec-migrate run`: private import 뒤 단계(검증 replica, 검증, 원본 재확인, 인증서 서명)가 실패해도 목적지와 함께 새로
  만든 production `state_dir`를 지운다(문서대로). 전에는 디렉터리가 남아 같은 계획의 재시도가 `ALREADY_EXISTS`로 거부되었다.
  검증 replica 컬렉션을 지우지 못하면 오류가 replica 컬렉션 id를 밝힌다.
- `.dockerignore`가 `.env`(compose의 `QDRANT_API_KEY`)를 제외한다(OPERATIONS 문서대로). 전에는 `COPY . .`로 build stage layer에
  들어갔다.
- `PgStore`: migration 0005 이전에 열린 세션(`grant_expires_at_ms`가 NULL)은 첫 lease 이동 때 그 값을 이전 lease 끝으로 고정한다.
  전에는 갱신 뒤 같은 request id의 재열기가 다른 만료의 grant를 서명해 `REPLAY_CONFLICT`가 났다.
- `PgStore`: TLS connector 없이 `sslmode=require` 설정으로 연결하면(`PgStore::connect`·`connect_config`, 또는
  `database.tls = "disable"`) `INVALID_ARGUMENT`로 거부한다. 전에는 `sslmode=disable`을 강제해 조용히 평문으로 연결했다.

#### 남아 있던 스펙 항목

- **batch 검색**: `POST .../search:batch`(gRPC `SearchBatch`)가 `trusted_ckks` 검색 1–32개를 한 revision에서 한 번의 스캔으로 답한다.
- **export paging과 멱등성**: `create_export`에 `paged: true`를 주면 서명된 매니페스트를 먼저 받고 `exports/{id}/page`, `exports/{id}/finish`로
  읽는다. 같은 요청의 재시도는 같은 export를 돌려준다. **동작 변경**: 같은 `request_id`로 다른 export를 요청하면 새 export 대신
  `REPLAY_CONFLICT`이고, 고정했던 상태가 없어졌으면 `STALE_REVISION`이다.
- **단일 사용을 DB에 기록**: 요청 nonce와 서명된 CKKS 질의를 재시작과 여러 인스턴스를 넘어 한 번만 받는다(이전에는 인스턴스 메모리).
- **할당량과 질의 예산**: `[quotas]`(tenant별 컬렉션 수·보존 operation·동시 export)와 `[ckks.query_budget]`(컬렉션별 채점 질의 수).
  컬렉션 수 10,000개와 동시 export 8개는 기본으로 켜진다.
- **abandon 재전송**이 처음 공개된 read window를 다시 돌려준다. 응답을 잃어도 그 leaf를 refresh할 수 있다.
- **컬렉션 기준점**: SDK `HeadFreshness`가 비-private 컬렉션의 rollback·삭제 부활·매니페스트 교체를 탐지한다. SDK는 다른 관리자가 한
  정당한 키 회전을 이제 받아들인다.
- **메트릭**: `listen.metrics`의 별도 리스너가 Prometheus `GET /metrics`를 제공한다(기본 꺼짐).
- **Python 바인딩**이 SDK 전체(모든 프로파일의 매니페스트·레코드 빌더, 로컬 CKKS 암호화, `PayloadSealer`, batch 검색, export·import, 키 회전,
  삭제, 기준점)를 노출한다.
- migration 0006. 이전 바이너리는 0006이 적용된 DB를 거부한다. DML 전용 역할을 쓰면 `GRANT`를 다시 실행한다(RECOVERY §11.4).

### 레거시 대비 호환성 변경

- Qdrant 포크가 아니다. 보안 API는 `/sec/v1` REST와 `qdrant_sec.v1` gRPC다. Qdrant 호환 경로 `/compat/qdrant`는 보안
  컬렉션의 query·retrieve만 매핑하고, 평문 컬렉션 중계는 기본 꺼짐이며 tenant namespace를 쓴다.
- 레거시 data directory·WAL·snapshot을 열지 않는다. 컬렉션마다 새 collection·incarnation으로 이전한다(`docs/MIGRATION.md`).
- collection config `params.encryption`과 provider id(`payload/aes-256-gcm@v1`, `vector/openfhe-ckks@v1`, `vector/client-ckks@v1`,
  `vector/private-hnsw-oram@v1`, `payload/private-result-oram@v1` 등)는 서명된 `SecurityManifest`와 다섯 프로파일로 대체됐다.
- 서명·AAD·KDF 형식이 모두 v2 canonical encoding이다. 레거시 서명은 serving 경로에서 받지 않는다.
- CKKS 프로파일이 바뀌었다(레거시 `ckks-128-n16384-d4-scale50` → `ckks-v2-*`). `trusted_ckks`는 전체 스캔이며 레거시의 암호문 HNSW
  graph와 sidecar 저장은 없다.
- 레거시가 서버에서 채점하던 client CKKS 질의, blind index 정확 일치 필터, private V2 fixed-capacity append, 분산 owner·resharding,
  고급 질의 연산은 v2에 없다. 이런 컬렉션은 `inventory`가 `StaysOnLegacy`로 판정한다.
- private index는 Raft로 복제되는 서버 ORAM 저장소 대신 PostgreSQL의 bucket 버전을 쓴다. 단일 logical writer이며 결과 ORAM을 항상 쓴다.
- 키 재료는 파일로만 받는다. 레거시의 Vault·KMS·env·fd·unix socket 키 provider는 없다.
- 관리형 payload 복호 읽기는 `get_records`의 `managed_decrypt` 권한으로 한다(레거시 `encrypted_payload=decrypted` 읽기 모드 대체).

## 레거시(1.x fork) 감사 기록

레거시 qdrant-sec는 Qdrant v1.17.1 기반 포크(`sec` 브랜치)였다. 이 절은 그 저장소의 `PLAN.md`, `docs/*.md`, git 이력에서 감사·보안 수정·
시험 자산을 날짜와 함께 옮긴 것이다. v2 시험과의 대응은 `docs/TEST_TRACKING.md`, 형식 노트는 `docs/legacy/`에 있다. 검토한
로컬 사본의 git 이력은 shallow clone이라 2026-10-13 이후 커밋만 있다. 그 이전 항목은 `PLAN.md`와 `docs/ckks.md`의 기록에 따른다.

### 규모 (스펙 §2)

- v1.17.1 기준 커밋 `eabee37`과 `29615f5` 사이: 492개 파일, 477,985줄 추가, 7,540줄 삭제(새 파일 123, 수정 369). 추가 줄의 약 50.8%가
  시험·예제였다. `src/common/crypto.rs` 26,386줄, `private_oram_owner_journal.rs` 14,379줄.

### 작업 계획과 단계 (`PLAN.md`, 2026-07-28 갱신)

- Phase 0–10: 기준 crypto regression 고정, crypto schema와 migration 상태 기계(`Disabled`/`Encrypting`/`Active`/`Rotating`/`Decrypting`),
  키 lifecycle·회전(`rk_id`/`rk_epoch`, material fingerprint, retired-material 복호), WAL·segment·snapshot·shard transfer 평문 누출 시험,
  snapshot·restore·replication의 fail-closed parity 검사, OpenFHE bridge pool·backpressure, CKKS 파라미터 allowlist
  (`ckks-128-n16384-d4-scale50`), metadata AEAD와 client blind index(정확 일치 전용), 검색 의미 결정, crypto 모듈 분리, 예제·출시 gate.
- Phase 11: strict zero-trust 검색용 `vector/private-hnsw-oram@v1`·`payload/private-result-oram@v1`. 서버는 암호화 bucket 저장,
  manifest 서명 검증, session lease, 고정 예산 read/commit, epoch/root CAS만 하고 SDK가 HNSW 탐색·거리·top-k를 했다.
- Phase 12(V2-A–E): signed external recovery checkpoint, fixed-layout active target fresh preinstall, 비중복 owner 외부 복원,
  fixed-capacity append-only 삽입(signed mutation contract, paired result append, consensus prepare/finalize, owner journal), recovery·누출·
  프로세스 gate, release gate. v2(레거시의 v2 provider)는 single logical writer로 출시하고 true multi-writer는 v3로 미뤘다.
- 2026-07-29: fixed-layout active transfer가 ordered index checkpoint와 consensus-bound pre/post layout을 검증. 모든 로컬 shard에 다른
  `Active` replica가 있는 wiped source/owner와 transfer-complete scale-down endpoint의 자동 복구. partial store loss·stale store는 fail closed.
- 2026-08-14: strict `private_payload_oram_required`, single logical writer 범위의 V2 mutation data path가 public REST session/read/append/status/close부터
  terminal archive와 clear acknowledgement까지 연결.
- 2026-08-21: external recovery process gate(RF=1, automatic sharding, 같은 peer 1–2 shard) 완료. RF2·custom sharding·split-owner·3+ shard는
  무부작용 거부. node 단위 staging 자원 예약, startup 재구성, verify/install worker budget, atomic write의 ENOSPC·parent fsync 오류
  수렴, isolated tmpfs의 실제 partial-write ENOSPC gate.
- 2026-08-31: `storage` lib 시험 433 passed / 1 ignored, `qdrant` bin 941 passed. digest 고정 MinIO 3-peer gate로 S3 호환 snapshot 경로
  (실패 시 object 0개, 성공 시 self-contained object 1개, external recovery object의 byte/size/SHA-256 binding) 검증.

### 보안 검토 (`docs/ckks.md` "Hardening notes", 2026년 9월 이후)

- **1차**: 순수 RK 회전에서도 재암호화(`ReencryptIfStale`가 `rk_id`/`rk_epoch` 비교), CKKS sidecar marker의 sibling key 거부, private ORAM
  commit은 정확히 `old_epoch + 1`, remap·padding leaf를 균일 표본으로, append가 새 block의 초기 leaf를 읽거나 evict하지 않음, Raft
  membership gate 교정, writeback CAS 결과 분류(미확정은 재제안), Vault Transit wrap blob v2가 AAD 해시를 포함, replication lock 대기 상한 30초.
- **2차**: blind index binding 상수 시간 비교, `AeadCipher`의 AES-GCM 호출 2^32 상한(절반에서 경고), 복호 버퍼 zeroize, 검증하지 못한
  서명의 digest 미보고, 검증 실패 Raft snapshot이 indeterminate fence를 걸지 않음, epoch 이력 1024개로 prune, bridge stdin 정체 시 worker kill,
  공개 gRPC 메시지 크기 상한.
- **3차(fuzz·동시성)**: `lib/crypto/tests/fuzz_security.rs`(proptest로 모든 신뢰하지 않는 입력 표면), AEAD 예산·bridge pool 동시성 시험.
  찾아 고친 것: 신뢰하지 않는 slot 수로 할당해 프로세스가 abort하던 HNSW node block 디코더, 대상 block이 없을 때 stash가 오염되어
  클라이언트가 막히던 path access, bridge spawn slot 이중 계산.
- **4차–7차**: append 창에서 path 충돌이 비밀 위치 충돌을 드러내고 시도를 망가뜨리던 문제(slot 기반 창), owner pre-stage가 서명 확인
  전에 최대 480 MiB 패키지를 파싱하던 문제와 attestation 필드 미검증, `PR_SET_PDEATHSIG`가 spawn 스레드 종료 시 worker를 죽이던 문제,
  bridge stdout 무한 채널(메모리 고갈)과 손자 프로세스가 pipe를 붙잡는 문제(프로세스 그룹 kill, fd 정리).
- **8차**: AES-GCM 예산이 요청마다 새 cipher로 초기화되어 서버 경로에서 2^32 상한이 적용되지 않던 문제(키별 프로세스 전역 예산으로
  교정), Landlock 기반 strict bridge sandbox.
- **9차–10차**(high·medium 없음): HNSW bucket 크기 상한이 `bucket_size > 4053`에서 정상 bucket을 거부하던 문제, owner capsule install
  재전송 감지, IPv6 peer URI digest 정규화.
- **11차–16차**: 결정 기록과 상태 포인터 사이 crash 창의 영구 정체, owner capsule install의 lease 갱신 거부, result 저장소의 manifest 갱신
  검증 누락과 JSON writer 크기 상한, 요청 future drop 시 commit 결과가 기록되지 않아 컬렉션이 재시작까지 막히던 문제, 결정적 apply
  거부가 모든 replica의 consensus를 멈추던 문제, 로컬 apply 실패를 확정 거부로 읽어 prepared journal을 지우던 문제, private ORAM 시험
  필터를 CI에 추가(첫 실행에서 낡은 시험 3개 발견).
- **17차**: (high) 이 서버가 Vault Transit으로 wrap한 resource key가 열리지 않고 scope binding도 확인되지 않던 문제.
- **18차–19차**: 활성 V2 authority가 floor를 고정한 암호화 컬렉션 삭제가 모든 노드의 consensus를 멈추던 문제, 삭제를 지난 follower가
  snapshot catch-up을 영원히 거부하던 문제, `vector/client-ckks@v1` runtime의 `key_id` binding.

### 출시 gate 작업 (2026-10)

- 2026-10-11: private HNSW upload·snapshot의 storage/snapshot/temp 평문 sentinel 스캔(`private_hnsw_upload_and_snapshot_store_no_plaintext_sentinels`)과
  3-peer cluster 스캔(`test_private_oram_leak_scan.py`). 읽기 전용 디렉터리·`RLIMIT_FSIZE` 쓰기 실패 주입, signed commit의 5개 durable 경계
  abort matrix(HNSW·result 저장소). 복제 writeback coordinator를 4개 지점에서 `SIGKILL`하는 3-peer matrix(8 사례 통과, 죽은 coordinator의
  lease가 최대 300초 새 세션을 막는 한계 기록). 3-peer V2 activation 통과, 그러나 V2 enrollment 경로가 없음을 발견.
- 2026-10-12: V2 collection enrollment 경로 구현(`docs/private-oram-v2-enrollment.md`). owner journal 4개 durable 경계 abort matrix, 단일 노드
  result ORAM payload sentinel 스캔, 클라이언트 측 V2 append 벤치마크.
- 2026-10-13: CI에 private ORAM cluster E2E job 추가. 실제 paired append에서 server 버그 2건(job authority를 admission 전 lease slot에서 읽음,
  paired V1 read session이 lifecycle guard에 걸림)과 result ORAM snapshot 계약 버그 수정.
- 2026-10-15: 실제 paired append가 live peer에서 commit까지 통과(admission 뒤 4개 gap 수정, Raft snapshot apply deadlock 수정). append 누출
  스캔과 서버 측 비용 기록(height 2: read window 10개 228 KB/0.11초, admission 7.8초, commit과 clear 77초). TLS 3-peer에서 remote owner 2개를
  거치는 append, leader·coordinator 교체 뒤 멈추던 3개 gap 수정(admitted V2 append를 leader 교체·재시작 뒤 끝내거나 abort, `76ca9ae`).
  live handoff 6개 crash 지점 시험(1개는 expected failure로 남음).
- 2026-10-26–30(PR #1, #2): sealed envelope을 reader 한도로 제한(`6c25d4a`), durable ORAM preadmission 상태 복구(`53b7f6d`, `9c85e62`). 2026-10-30: retained owner prepare 재검증이 새 signed state의 서명
  시각을 쓰도록 교정해 parent materialization 직후 crash/restart도 통과(6개 crash 경계 모두 실행).
- 2026-11-06(PR #8, #9, #10): collection을 가리는 alias 이름 변경 거부(`dde0e37`), CKKS prefetch에 parent filter 전파(`669b1a6`), CKKS recommend
  score threshold 보존(`baee0ec`). 재구현 스펙은 이 시점의 `29615f5`를 기준으로 검토했다.
- 2026-12-03: 모든 점수 계산된 CKKS graph 후보의 순위 결정(`1e00785`), CKKS snapshot 안정화와 겹치는 point 버전 해소(`112da99`, `6531254`,
  `d399569`), private HNSW 거리 누산기 확대(`52bc6d2`), CKKS query nonce를 replay 창 전체 동안 보존(`2ddd2ff`), 감사 로그 회전 순서
  (`5203108`, `8c698b7`), 오프라인 CKKS context digest 명령(`74defe5`), 서명된 CKKS example 채점(`e4c7378`). 레거시 HEAD는 `2ddd2ff`다.

### 재구현 검토에서 확인한 레거시 문제 (스펙 §4, 2026-11)

- `CkksCiphertextHnswGraph::search`가 마지막 배치에서 top에 도달하면 이미 점수를 계산한 더 좋은 후보를 버렸다. 반례: 그래프
  `[[1, 2], [0], [0]]`, 점수 `[0, 10, 9]`, `ef=3`, `top=2` → 정답 `[1, 2]`, 결과 `[1, 0]`. v2 회귀 시험은 `crates/sec-ckks/src/topk.rs`의 `spec_4_1_counterexample`이다.
- 저장소에 실제 OpenFHE bridge가 없고 shell fake로만 시험했다. v2는 OpenFHE worker를 같은 저장소에서 고정 빌드한다.
- AEAD 사용 예산이 프로세스 메모리에 있어 재시작·복원·다중 프로세스를 포괄하지 못했다. v2는 DB의 durable writer epoch와 floor를 쓴다.
- 문서에 구현 완료와 미구현 문장이 섞여 있었다(enrollment). 사용되지 않는 추상화(`CryptoRegistry` 등)와 CI에서 실행되지 않는 `#[ignore]`
  recall 시험이 있었다.

### 레거시 test vector

다음 JSON은 `testdata/legacy/`에 바이트 동일하게 보존돼 있고 `crates/sec-crypto/tests/legacy_vectors.rs`가 `sec_crypto::legacy`로 바이트 단위
재현을 검사한다(형식은 `docs/legacy/01-legacy-encodings.md`).

| 파일 | 레거시 위치 |
| --- | --- |
| `ckks-client-query-signature-test-vector.json` | `docs/` |
| `qdrant-sec-client-blind-index-test-vector.json` | `docs/` |
| `qdrant-sec-client-ckks-vector-signature-test-vector.json` | `docs/` |
| `qdrant-sec-client-payload-signature-test-vector.json` | `docs/` |
| `qdrant-sec-private-hnsw-oram-signature-test-vector.json` | `docs/` |
| `qdrant-sec-private-oram-append-checkpoint-test-vector.json` | `docs/` |
| `qdrant-sec-private-oram-mutation-signature-test-vector.json` | `docs/` |
| `qdrant-sec-private-result-oram-signature-test-vector.json` | `docs/` |
| `qdrant-sec-resource-key-rotation-test-vector.json` | `docs/` |
| `private_oram_activation_authority_v1.json` | `lib/crypto/testdata/` |

### 레거시 운영 문서

레거시 저장소의 `docs/private-hnsw-oram-backup-recovery.md`(generation inventory, key custody, restore drill, RPO/RTO),
`docs/private-oram-operations-runbook.md`, `docs/private-oram-v2-enrollment.md`, `docs/private-oram-v2-owner-lifecycle.md`,
`docs/openfhe-bridge-sandbox.md`는 레거시 배포에만 적용된다. v2의 대응 문서는 `docs/RECOVERY.md`와 `docs/MIGRATION.md`다.

[ADR-0001]: docs/adr/0001-composition-architecture.md
[ADR-0002]: docs/adr/0002-postgresql-state-store.md
[ADR-0003]: docs/adr/0003-canonical-encoding-v2.md
[ADR-0004]: docs/adr/0004-oram-tree-merkle-and-fixed-transcript.md
[ADR-0005]: docs/adr/0005-ckks-worker-without-decrypt-oracle.md
[ADR-0006]: docs/adr/0006-grpc-json-envelope.md
[ADR-0007]: docs/adr/0007-nonce-writer-epochs.md
[ADR-0008]: docs/adr/0008-tenant-scoped-identifiers.md
[ADR-0009]: docs/adr/0009-owner-authorized-private-sessions.md
[ADR-0010]: docs/adr/0010-retention-and-gc.md
[ADR-0011]: docs/adr/0011-private-index-parameters-from-n-and-d.md
[ADR-0012]: docs/adr/0012-ckks-query-authorization-and-context-scope.md
