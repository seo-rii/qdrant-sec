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
- `StateStore` trait에 `PgStore`(SERIALIZABLE 트랜잭션, checksum이 붙은 migration 0001–0003)와 `MemStore`(dev 전용)를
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
