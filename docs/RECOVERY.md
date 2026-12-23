# 복구 runbook (운영자·클라이언트)

이 문서는 장애가 난 뒤 qdrant-sec v2의 상태를 일관되게 되돌리는 절차를 정리한다. 모든 동작 설명은 구현 코드에서 확인했다.

- 구현: `crates/sec-private-index/src/{client,journal,checkpoint}.rs`, `crates/sec-state/src/{lib,logic,mem,nonce_alloc}.rs`, `crates/sec-state/migrations/0001_init.sql`, `crates/sec-crypto/src/nonce.rs`, `crates/sec-ckks/src/pool.rs`, `crates/sec-qdrant-adapter/src/projection.rs`
- 설계: `docs/design/v2-architecture.md` (이하 "설계 §N"), ADR-0004, ADR-0007
- 스펙: `docs/spec/qdrant-sec-vnext-spec.md` (이하 "스펙 §N")

서비스 라우트는 docs/SPEC.md의 라우트 표를 참조한다.
서비스 쪽 절차는 `crates/sec-service/src/{admin,keyring,sweeper,main}.rs`에서 확인했다. 관리 CLI는 `qdrant-sec admin <명령>`이다(`main.rs`의 `AdminCmd`).
private index의 구조 자체는 `docs/PRIVATE_INDEX.md`에 있다.

---

## 1. 원칙

1. **서버에 read가 공개된 뒤에는 operation을 끝까지 완료한다.** 오래된 checkpoint로 다른 query를 시작하지 않는다(스펙 §13.3, §15).
   첫 read 전이라면 abort할 수 있다.
2. **새 randomness로 ciphertext를 다시 만들지 않는다.** 같은 operation의 재시도는 같은 바이트를 보낸다(스펙 §13.3 5번).
3. **timeout, 응답 유실, 세션 만료만으로 abort를 단정하지 않는다**(스펙 §13.3 7번, §15). 서버의 operation 상태와 receipt로 판정한다.
4. **커밋된 root를 뒤로 되돌리지 않는다**(스펙 §13.3 8번). DB rollback은 새 incarnation으로 처리한다(§9).
5. **projection(Qdrant)은 파생 데이터다.** 원본은 PostgreSQL이다(스펙 §16).

---

## 2. 클라이언트 상태 파일과 operation 상태

private 클라이언트(`PrivateIndexClient`)는 `ClientConfig::state_dir`에 파일 두 개를 둔다(`client.rs` 상수).

| 파일 | 내용 | 쓰기 방식 |
| --- | --- | --- |
| `checkpoint.qcp` | 승격된 클라이언트 상태(position map, stash, root, revision, AEAD 사용량). AES-GCM으로 암호화 | `write_atomic`: 고유 이름의 temp(`{이름}.{pid}.{난수}.tmp`) 쓰기, fsync, rename, 디렉터리 fsync. 실패하면 temp를 지운다 |
| `journal.qj` | 진행 중 operation 하나의 journal. 단계마다 operation별 키로 암호화 | 단계마다 `write_atomic`. ACK 뒤 `remove_durable`(refresh가 다음 refresh를 남기면 그 journal로 교체) |
| `state.lock` | 내용 없음. `state_dir`의 소유자 표시 | `PrivateIndexClient::open`이 OS advisory lock(`flock`)을 잡고 클라이언트가 살아 있는 동안 유지한다 |

`state_dir` 하나는 클라이언트 하나만 쓴다(`checkpoint.rs`의 `StateDirLock`). 다른 프로세스는 OS lock 때문에, 같은 프로세스의 두 번째 클라이언트는 프로세스 전역 등록 때문에 `UNAVAILABLE` "the private index state directory is in use by another client"로 거부된다. 예전에는 두 클라이언트가 같은 디렉터리를 열면 서로의 journal을 덮어써 진행 중 operation을 잃을 수 있었다. lock을 잡은 클라이언트는 이전에 중단된 쓰기가 남긴 `*.tmp`를 지운다(`tests/durability.rs`의 `state_dir_is_owned_by_one_client`).
로컬 I/O 오류는 `INTERNAL` "local state storage failed ({역할}: {종류})"로 보고된다. 역할(예: `journal write`, `state directory create`)과 `std::io::ErrorKind` 이름만 담고 OS 메시지와 경로는 담지 않는다(`local_io_errors_keep_their_kind`).

journal이 있으면 새 `search`/`bulk_load`는 `RECOVERY_REQUIRED`로 거부된다(`ensure_no_pending`).
`needs_recovery()`가 `true`이면 `recover()`를 호출해야 한다.

### 2.1 journal 상태

journal 필드(`journal.rs`의 `Journal`)로 판단하는 상태는 다음과 같다. 위에서 아래로 진행한다.

| 상태 | journal 내용 | 기록 시점 |
| --- | --- | --- |
| **intent** | `request_id`, `op`(Genesis, Search{query, k} 또는 Refresh{revealed}, §7.2), `op_seed`, baseline revision/roots, baseline commitment. `session`이 있을 수 있다 | 첫 세션 요청 **전**. 세션을 연 뒤 서명된 grant가 추가된다 |
| **windows** | `windows[]`(seq, index, leaves) | 각 window를 **보내기 전** |
| **prepared** | `prepared`: 정확한 commit 요청, binding digest, 새 checkpoint 바이트와 commitment, 검색 결과. 과거 binding digest는 `prepared_history`에 남는다 | commit을 보내기 전 |
| **committed** | `receipt`: 검증을 마친 서명 receipt. 이때 `prepared`의 writeback ciphertext를 지운다(반영이 끝났으므로 뒤의 journal 쓰기 두 번이 writeback 전체를 다시 쓰지 않는다. `journal_drops_the_writeback_after_the_receipt`) | receipt 검증 직후 |
| **promoted** | `promoted = true` | `checkpoint.qcp`를 원자적으로 교체한 뒤 |
| **acked** | (journal 삭제) | 서버 ACK 성공 후 |

검색 결과는 **acked 이후에만** 애플리케이션에 반환된다(스펙 §13.3 6번). 그 전에 중단되면 결과는 journal의 `prepared.hits`에 암호화된 채 남는다.
나중에 `recover()`가 `RecoveryOutcome::Completed{hits}`로 돌려준다.

### 2.2 `recover()`가 상태별로 하는 일 (`client.rs`의 `recover_journal`)

| 상태 | 동작 | 결과 |
| --- | --- | --- |
| journal 없음 | 없음 | `Clean` |
| **promoted** | checkpoint를 다시 쓰지 않는다(현재 commitment가 journal과 같은지만 확인). ACK를 다시 보내고 journal을 삭제한다 | `Completed` |
| **committed** | 승격, `promoted` 기록, ACK, journal 삭제 | `Completed` |
| **prepared** | 같은 바이트로 다시 보낸다(§6). 세션이 사라졌으면(`LEASE_FENCED`/`NOT_FOUND`/`RECOVERY_REQUIRED`) `get_operation`으로 결과를 조회한다. 결과가 없으면 새 세션에 다시 묶어 보낸다 | `Completed` |
| **windows** (prepared 없음) | `SessionKind::Recovery{original_session_id}` 세션을 연다. 같은 `op_seed`로 같은 window를 결정적으로 다시 읽고 같은 writeback을 만든다. 그 다음 prepared → commit → 승격 → ACK | `Completed` |
| **abandon 대기** (`abandon` 필드, §7.1) | 서명해 둔 abandon을 다시 보내고(만료가 가까우면 새 `request_id`로 다시 서명해 journal에 먼저 기록), 응답의 window를 refresh에 합친 뒤 refresh를 실행한다 | `Refreshed` |
| Refresh, intent(read 없음) | 같은 revealed 집합으로 새 `request_id`의 refresh journal을 만들어 원자적으로 교체한 뒤 실행한다 | `Refreshed` |
| Refresh, windows·prepared·committed·promoted | Search와 같다. 끝나면 남은 revealed leaf가 있으면 다음 refresh를 이어서 실행한다 | `Refreshed` |
| **intent** (read 없음) | 세션을 abort한다. grant가 journal에 없으면 같은 `request_id`로 세션을 다시 연 뒤 abort한다. abort가 `NOT_FOUND`/`LEASE_FENCED`이면 무시한다. 다시 연 open이 `STALE_REVISION`이나 `RECOVERY_REQUIRED`이면 이 클라이언트의 세션은 열려 있을 수 없으므로(read를 보내지 않았다) 열린 것이 없다고 본다. 그 뒤 journal을 삭제한다 | `Aborted` |

`abort_pending()`은 **intent 상태에서만** 허용된다(Refresh journal은 abort할 수 없다). read, prepared, receipt 중 하나라도 있으면 `RECOVERY_REQUIRED`를 반환하고 journal을 유지한다.

`recover()`가 실패하면(네트워크 오류 등) journal은 그대로 남는다. 원인을 해소한 뒤 다시 호출하면 된다.
각 단계가 멱등이므로 `recover()` 자체가 중간에 죽어도 다시 호출할 수 있다(`tests/durability.rs`의 `crash_during_recovery_is_recoverable`).

### 2.3 클라이언트 절차

1. 프로세스가 시작되면 `PrivateIndexClient::open` 후 `needs_recovery()`를 확인한다.
2. `true`이면 `recover()`를 호출한다. 일시적 오류(`UNAVAILABLE`, 네트워크)는 backoff 후 재시도한다.
3. `recover()`가 `LEASE_FENCED`를 반환하면 이전 세션이 아직 서버에서 열려 있는 것이다. 세션 TTL(`ClientConfig::session_ttl_ms`)이 지난 뒤 다시 시도한다(§4.2).
4. `INTEGRITY_VIOLATION`, `SIGNATURE_INVALID`, `STALE_REVISION`은 재시도로 해결되지 않는다. §5와 §13 표를 따른다.
5. `LIMIT_EXCEEDED`(writeback 상한)가 read 이후에 나면 `recover()`도 매번 같은 오류로 끝난다. `abandon_unresolved()`로 포기하고 refresh한다(§7.1).

`tests/durability.rs`가 FakeServer로 확인한 범위는 다음과 같다.

- 검색 crash 시나리오 23개를 프로세스 재시작으로 시험한다.
  - 1차 fault 12개(세션 만료 없음): ReadWindow(처음, 중간, 마지막), Stage, Commit(요청 전 실패, 반영 전 crash, 응답 유실), Ack
  - 1차 fault 후 세션 만료 6개: 그중 하나는 복구 중 `GetOperation`도 한 번 실패한다
  - 복구 중 2차 fault 5개(`crash_during_recovery_is_recoverable`): recovery replay window, `OpenSession`(응답 유실, 요청 전 실패), recovered commit 응답 유실, ACK 응답 유실
  - `OpenSession` fault는 복구 단계의 2차 fault로만 시험한다.
- 별도로 bulk load crash 시나리오 8개(`crash_during_bulk_load_recovers_to_exactly_one_genesis`: Commit, Stage, Ack, 일부는 세션 만료 포함)를 시험한다.
- 모든 경우가 정확히 한 번의 commit으로 끝난다. commit ciphertext digest와 root set이 중단 없는 같은 seed 실행과 같고, 검색 경우에는 결과도 같다.

---

## 3. 서버 상태 확인

운영자는 collection의 `status`(`collections.status`)로 private 상태를 판단한다(`sec-state/src/lib.rs`의 `get_collection`).

| status | 의미 | 새 세션 | 해제 방법 |
| --- | --- | --- | --- |
| `active` | 정상 | 허용 | — |
| `recovery_required` | read를 공개한 세션이 commit 없이 만료됨 | Search/Genesis 거부(`RECOVERY_REQUIRED`). Recovery만 허용 | owner의 recovery commit(§4). 관리자가 강제로 해제할 수 없다 |
| `frozen` | 관리자 동결 또는 private export 진행 중 | 모든 open 거부(`UNAVAILABLE`), Recovery 포함 | export 종료(§10) 또는 `qdrant-sec admin set-status --status active`(미해결 세션이 있으면 `recovery_required`가 된다) |
| `deleted` | 삭제됨 | 거부 | 없음 (새 collection으로 import). projection 삭제와 행 정리는 §11.3 |

`set_collection_status(Active)`의 결과는 다음과 같다(`logic.rs`의 `plan_set_status`).

- export가 동결 중이면 `UNAVAILABLE`
- 미해결 세션이 있고 현재 `frozen`이면 `recovery_required`로 바뀐다(거부하지 않는다)
- 미해결 세션이 있고 현재 `recovery_required`이면 `RECOVERY_REQUIRED`로 거부한다

동결 중에도 세션 만료는 collection 상태를 `recovery_required`로 바꾸지 않는다(동결이 우선). 동결은 Recovery open과 owner abandon(§7.1)도 거부하므로, 동결 중에 read가 있는 세션이 만료된 collection은 다음 순서로 푼다. 관리자가 `qdrant-sec admin set-status --status active`로 동결을 풀면 collection이 `recovery_required`가 되고(CLI 출력에 결과 상태가 나온다), owner가 recovery(§4) 또는 abandon(§7.1)으로 해결한다. 관리자가 `recovery_required` 자체를 `active`로 바꿀 수는 없다. 시험: conformance `frozen_collection_stays_frozen_on_expiry`, 서비스 `state_lifecycle.rs` `admin_unfreeze_with_an_unresolved_session_requires_recovery`.

이것은 의도된 동작이다. 스펙 §15에 따라 read 이후의 privacy recovery를 정리하지 않은 index는 차단된다.

---

## 4. 세션 만료 → `recovery_required` → Recovery 세션

### 4.1 만료

세션 만료는 두 경로로 처리된다(`StateStore::expire_sessions`, 각 연산 앞의 lazy 처리).

- PostgreSQL 구현에서 lazy 만료는 본 트랜잭션 앞의 별도 짧은 트랜잭션이다. 뒤 연산이 실패해도 만료는 남는다(`report-sec-state`).
- 효과(`logic.rs`의 `expiry_effect`):

| 만료된 세션 | 효과 |
| --- | --- |
| Search/Genesis, window 0개 | 세션 `expired`, prepared operation `aborted`, staged 삭제. collection 상태는 바뀌지 않는다 |
| Search, window 1개 이상 | 세션 `expired`(unresolved root), collection `recovery_required`, staged 삭제. prepared operation은 `prepared`로 남는다 |
| Recovery | collection `recovery_required` 유지, 이 세션의 prepared `aborted`. 원래 세션은 여전히 unresolved이므로 Recovery를 다시 열 수 있다 |

**lease 갱신(진행 기준):** 세션 lease는 고정 기한이 아니다. 서버가 read window나 stage chunk를 받아들일 때마다 lease를 그 세션 자신의 TTL(open 때 정한 값, 서비스 `max_session_ttl_ms` 이하)만큼 다시 시작한다(`logic::progress_lease`, MemStore·PgStore의 `record_read_window`·`stage`). 따라서 read 전체가 TTL보다 오래 걸려도 window 사이 간격이 TTL보다 짧으면 검색이 끝나고, Recovery replay도 같은 규칙으로 큰 transcript를 끝까지 다시 읽는다(`tests/durability.rs`의 `slow_reads_renew_the_lease`, conformance `reads_renew_the_session_lease`). 진행 없이 TTL이 지나면 이전처럼 만료된다. 세션 레코드의 `opened_at_ms`는 현재 lease의 시작 시각이다. grant의 `expires_at_unix_ms`는 갱신과 무관하게 open 때의 lease 끝(`sessions.grant_expires_at_ms`, migration 0005)으로 고정된다. 따라서 진행한 세션을 같은 request id로 다시 열어도(예: Recovery replay 도중 죽었다가 lease 안에서 재시작) 서비스가 같은 grant를 다시 서명하고, 처음 기록한 grant digest와 같아 `REPLAY_CONFLICT` 없이 받아들여지며 recovery commit의 `recovery_grant_digest`도 그대로 맞는다(conformance `reopen_after_renewal_keeps_the_grant`). 실제 lease 끝은 grant가 아니라 세션 레코드의 `expires_at_ms`다.

만료된 세션이 pin한 baseline bucket 버전은 GC되지 않는다. GC 수평선 = `min(head, acked_access_revision, live lease, open 또는 unresolved 세션의 baseline)`이다(`logic.rs`의 `bucket_horizon`).

### 4.2 Recovery 세션 열기 (`logic.rs`의 `plan_open`)

조건은 다음과 같다.

- open 요청은 owner가 서명한다(`PRIVATE_OPEN` domain, `baseline_revision` 포함). 서명이 틀리면 `SIGNATURE_INVALID`, `baseline_revision`이 head와 다르면 `STALE_REVISION`이다.
- 서명 메시지에는 `expires_at_unix_ms`가 들어간다. 서버는 `(now − max_clock_skew_ms, now + max_request_ttl_ms + max_clock_skew_ms]` 밖이면 `INVALID_ARGUMENT`로 거부한다(`sec-policy`의 `check_expiry`). 서명된 open 하나(메시지 sha256)는 세션 **하나**만 연다. 서버는 소비한 요청을 `owner_requests`(PG 테이블, MemStore는 메모리)에 durable하게 기록하고, 수락 창(`expires_at + max_clock_skew_ms`)이 끝난 뒤에도 `history_retention_ms` 동안 남긴다(§11.2). 같은 서명 요청의 재전송은 그 세션이 열려 있는 동안만 같은 grant를 받고, 세션이 끝난 뒤(abort·만료·commit)에는 `REPLAY_CONFLICT`다. 만료 기록이 지워진 뒤에는 서명 자체가 만료되어 있다. 따라서 가로챈 open으로 컬렉션을 다시 `RECOVERY_REQUIRED`로 만들 수 없다(conformance `owner_requests_are_single_use`, `private_e2e.rs` `captured_owner_signatures_cannot_be_replayed`).
- 클라이언트(`sec-private-index`)는 operation을 journal에 기록할 때 open 만료(`OPEN_AUTHORIZATION_TTL_MS` = `sec_protocol::wire::OWNER_AUTHORIZATION_TTL_MS`, 5분)를 정해 journal에 넣는다. abandon 서명(`sec-client`)도 같은 수명을 쓴다. 서비스 설정 검증은 `policy.max_request_ttl_ms`가 이 값 이상이기를 요구한다. 더 짧으면 모든 private open·abandon이 "request expiry is too far in the future"로 거부되기 때문이다. 첫 세션 grant를 받기 전의 재전송은 바이트가 같고, 새 세션을 여는 open(Recovery, 세션이 죽은 genesis의 재개)은 이전보다 늦은 만료로 새로 서명해 journal에 먼저 기록한 뒤 보낸다.
- open은 `request_id`별로 멱등이다. 같은 `request_id`·kind·owner로 다시 열면 같은 grant를 돌려준다. 응답이 유실되어도 재시도가 같은 세션을 받는다.
- 다른 세션이 열려 있지 않아야 한다. 열려 있으면 `LEASE_FENCED`다.
  Recovery는 원래 operation과 같은 `request_id`를 쓴다. 원래 세션이 아직 lease 중이면 `REPLAY_CONFLICT`가 아니라 `LEASE_FENCED`다(conformance `open_is_idempotent_per_request`).
  `sec-state`는 원래 세션이 **만료된 뒤에만** Recovery를 허용한다. 따라서 클라이언트가 재시작 직후 `recover()`하면 원래 세션의 TTL이 지날 때까지 기다려야 한다.
- `original_session_id`가 unresolved root여야 한다(만료됨, Recovery가 아님). 아니면 `INVALID_ARGUMENT`다.
  window가 **0개**인 만료된 Search 세션도 그룹에 commit이 없으면 원본으로 받아들인다(`logic::is_recoverable_original`). 클라이언트 journal에는 window를 기록했지만 서버 응답이 유실된 경우(서버는 window를 기록하지 못함)를 위해서다. 이 경우 `recorded_windows`는 비어 있고 클라이언트는 같은 `op_seed`로 window를 처음부터 다시 읽는다(`sec-client/tests/private_crash.rs`의 `window_never_recorded`).
- head가 원래 세션의 baseline(revision, root set)에서 움직이지 않았어야 한다. 움직였으면 `INTEGRITY_VIOLATION` "head moved under an unresolved session"이다.

새 세션은 새 `lease_generation`과 `fence`를 받는다.
grant(`SessionGrant`, canonical domain `RECOVERY_APPROVAL`)는 서비스 authority가 서명하고 다음을 binding한다.

- 원래 세션 id(kind 안)
- baseline revision과 root
- `recorded_windows`: recovery group(원래 세션 + 그 세션을 가리키는 Recovery 세션들)의 non-replay window를 seq 순으로 모은 것
- `original_commit_digest`: group에서 처음 prepared된 commit의 digest
- 새 fence와 만료 시각

### 4.3 클라이언트의 grant 검증 (`client.rs`의 `check_grant`)

- 서비스 서명이 맞아야 하고, collection, incarnation, kind가 맞아야 한다.
- `baseline_revision`과 `baseline_roots`가 journal의 baseline(= 신뢰 checkpoint)과 같아야 한다. 판정은 §5와 같다.
- `recorded_windows`가 journal window의 앞부분과 seq, index, leaves, digest까지 같아야 한다.
- `original_commit_digest`가 있으면 journal의 `prepared_history`에 있는 값이어야 한다.

### 4.4 Recovery commit (서버 검사)

- binding에 `recovery_grant_digest`가 있어야 한다. 없으면 `INVALID_ARGUMENT`다.
- 서버가 그 세션에 발급한 grant의 digest가 기록되어 있어야 하고 binding의 값과 같아야 한다. open과 grant digest 기록은 별도 단계(`open_session` → `set_session_grant_digest`)라서, 그 사이에 서비스가 죽으면 digest가 없는 Recovery 세션이 남는다. 이 세션의 commit은 `LEASE_FENCED` "recovery session grant was never issued"로 거부된다(예전에는 digest가 없으면 검사를 건너뛰어 어떤 grant digest든 받아들였다). 클라이언트는 grant를 받지 못했으므로 그 세션의 lease가 끝난 뒤 새 Recovery를 연다(conformance `recovery_of_windowless_original`).
- group에 서버에 기록된 prepared binding이 있으면 다음 값이 원본과 같아야 한다. 다르면 `REPLAY_CONFLICT`다. **현재 서비스는 prepared operation을 기록하지 않으므로(§6) 이 검사는 실행되지 않는다.** recovery가 같은 writeback을 다시 보내는 것은 클라이언트의 결정적 `op_seed` replay와 journal의 `prepared`만 보장한다(`docs/SECURITY_MODEL.md` §6.3, §9).
  - `writeback_digest`
  - `new_root_set`
  - `checkpoint_commitment`
  - `read_transcript_digest`
- transcript는 group 전체의 non-replay window다. Recovery 세션에서 원래 기록된 window를 다시 읽으면 `replay`로 기록되고 예산에 다시 계산되지 않는다. leaves가 다르면 `REPLAY_CONFLICT`다.
- 성공하면 다음이 반영된다.
  - collection `active`
  - 원래 세션 `recovered`
  - group의 prepared operation `aborted`
  - 새 operation `committed`

conformance 시험 `recovery_commit_completes_original`(`sec-state/src/conformance/cases.rs`)이 이 경로와 2단계 recovery를 확인한다.

recovery 경로의 세부 계약(window digest의 세션 binding, recovery receipt의 `operation`, recovery commit의 `request_id`)은 `sec-private-index`와 `sec-state`가 같다(`docs/PRIVATE_INDEX.md` §15).
실제 서버(`sec-service` + MemStore/PostgreSQL)를 거친 crash 시험은 `crates/sec-client/tests/private_crash.rs`에 있다.

---

## 5. 오래된·분기된 클라이언트 감지

클라이언트는 세션을 열 때마다 grant의 baseline을 신뢰 checkpoint와 비교한다(`check_grant`).

| 관찰 | 오류 | 의미 | 조치 |
| --- | --- | --- | --- |
| `grant.baseline_revision > checkpoint.access_revision` | `STALE_REVISION` | 서버가 더 새롭다. 다른 장치가 검색했거나 이 장치가 오래된 checkpoint로 되돌려졌다 | 최신 checkpoint를 가진 owner 장치에서만 검색한다. 장치 간 checkpoint 동기화는 구현되지 않았다 |
| `grant.baseline_revision < checkpoint.access_revision`, 또는 revision은 같은데 root set이 다름 | `INTEGRITY_VIOLATION` | 서버 rollback 또는 fork | 즉시 중단한다. 서버 상태를 신뢰하지 않는다. DB가 복원되었는지 운영자에게 확인한다(§9). 클라이언트 checkpoint를 서버에 맞춰 되돌리지 않는다 |
| receipt 필드나 서명 불일치 | `INTEGRITY_VIOLATION` / `SIGNATURE_INVALID` | 위조 또는 다른 commit | 승격하지 않는다(`tests/integrity.rs`). journal은 남는다 |
| ACK의 checkpoint commitment가 receipt와 다름 (서버 판정) | `INTEGRITY_VIOLATION` | 다른 checkpoint로 ACK 시도 | 클라이언트 상태를 점검한다 |
| checkpoint header의 collection/incarnation/manifest/key 불일치 | `CONTEXT_MISMATCH` (`checkpoint.rs`의 `open`) | 다른 collection이나 incarnation의 checkpoint | 올바른 `state_dir`을 사용한다 |

서버 쪽에서는 commit의 `old_access_revision`/`old_root_set`이 head와 다르면 `STALE_REVISION`이다(`plan_commit`).
따라서 오래된 checkpoint에서 만든 commit은 반영되지 않는다.

오래된 checkpoint를 가진 장치라도 **read 전 intent**는 abort할 수 있다. abort 경로는 grant의 서명과 identity만 확인한다(`check_grant_identity`, `tests/durability.rs`의 `unresolved_reads_block_other_writers_and_stale_checkpoints_are_refused`).

---

## 6. prepared commit 재전송

- prepared 상태의 재전송은 journal에 있는 **같은 바이트**를 보낸다.
  writeback이 `stage_chunk_buckets`보다 크면 같은 chunk를 같은 `chunk_seq`로 다시 stage한다. 서버는 같은 digest면 멱등 처리하고, 다르면 `REPLAY_CONFLICT`다.
- prepared binding은 서버에 미리 등록되지 않는다. `PrepareCommit`은 예약된 단계이며 현재 서비스는 commit 요청 자체로 operation을 기록한다(설계 §12.4). 따라서 "prepared"는 클라이언트 journal의 상태이고, 서버에 operation 행이 생기는 것은 commit이 도착했을 때다.
- 서버는 같은 `request_id`와 같은 digest의 commit에 저장된 receipt를 반환한다. 이 확인은 세션 만료 처리보다 먼저 하므로 만료 뒤에도 receipt를 받을 수 있다(`mem.rs`의 `commit_private`, `logic.rs`의 `check_existing`).
- 원래 세션이 사라졌으면 클라이언트는 다음 순서를 따른다(`resolve_dead_session`).
  1. `get_operation(request_id)`가 `committed`이면 그 receipt를 검증해 사용한다.
  2. 아니면 새 세션을 연다. Genesis operation이면 Genesis, Search operation이면 Recovery다.
     writeback, root, checkpoint는 그대로 두고 session, fence, lease, kind, grant digest만 다시 묶어 서명한다(`rebind`). 새 binding digest는 `prepared_history`에 추가된다.
- stage chunk는 개수(`stage_chunk_buckets`)와 바이트(`stage_chunk_bytes`) 중 먼저 닿는 한도로 나뉜다. `stage_chunk_bytes`는 서버 `max_request_bytes`의 약 60% 이하로 둔다(JSON 인코딩·base64 팽창 여유). 넘으면 stage가 `LIMIT_EXCEEDED`로 거부된다.
- 서버의 operation 상태별 의미(스펙 §15):

서비스는 commit이 도착했을 때 operation을 바로 `committed`(또는 검증 실패로 거부)로 기록하므로 `prepared` 상태는 현재 생기지 않는다. 아래 `prepared` 행은 `StateStore::prepare_commit`을 쓰는 저장소 계약(conformance)의 의미이고, 서비스가 prepare 경로를 연결하면 적용된다. 연결하려면 commit 검증을 마친 요청만 prepared로 기록해야 한다. 검증 전 기록하면 서명은 맞지만 잘못된 commit이 prepared로 남아 정상 commit을 `REPLAY_CONFLICT`로 막는다.

| `operations.status` | 클라이언트 |
| --- | --- |
| `prepared` (현재 서비스에서는 생기지 않음) | 같은 요청으로 계속한다. 이 상태에서 ACK는 `OUTCOME_PENDING`이다 |
| `committed` | receipt를 검증하고 승격한 뒤 ACK한다 |
| `aborted` | read 전이면 폐기한다. read 이후이면 recovery 완료 전에 새 query를 시작하지 않는다 |
| 조회 실패 | 결과를 보류하고 오래된 checkpoint로 새 검색을 시작하지 않는다 |
| 같은 id, 다른 digest | `REPLAY_CONFLICT`. 재실행이나 덮어쓰기를 하지 않는다 |

---

## 7. 완료할 수 없는 operation과 owner 재구축

다음 경우는 같은 operation을 결정적으로 replay해도 같은 실패가 반복된다. 따라서 `recover()`로 해소되지 않는다.

| 원인 | 오류 | 판정 시점 |
| --- | --- | --- |
| writeback 합계가 `private_writeback_bytes` 초과 | `LIMIT_EXCEEDED` | read 이후 (`prepare_writeback`) |
| replay가 journal의 window와 다른 leaf를 계획함(예: planner·ORAM 동작이 바뀐 다른 클라이언트 버전이 쓴 journal), journal이 checkpoint와 맞지 않음 | `RECOVERY_REQUIRED` "replay diverged from the journal" 등 | replay (`window`, `execute_search`/`execute_refresh`) |
| `checkpoint.qcp` 분실·손상 (owner 백업도 없음) | 열기 실패 또는 `NOT_FOUND` "collection not loaded" | — |

이 경우 collection은 세션 만료 뒤 `recovery_required`로 남는다. 관리자가 해제할 수 없다(§3).

### 7.1 owner abandon (`POST /sec/v1/collections/{id}/private/abandon`)

owner는 미해결 세션을 명시적으로 포기할 수 있다(`AbandonSessionRequest`, 서명 domain `PRIVATE_ABANDON`).

- 요청은 `request_id`, `baseline_revision`(= head의 access revision), `expires_at_unix_ms`를 owner 키로 서명한다. 서명이 틀리면 `SIGNATURE_INVALID`, baseline이 head와 다르면 `STALE_REVISION`, 만료가 open과 같은 창(§4.2) 밖이면 `INVALID_ARGUMENT`다.
- 서명된 abandon은 **한 번만** 실행된다. 서버는 메시지 sha256과 `request_id`를 만료(+skew)까지 기록한다(`plan_abandon`이 `AbandonInput.request_id`와 이 digest를 묶는다). 같은 요청의 재전송은 아무것도 포기하지 않고 `abandoned: 0`, 현재 상태, 그리고 처음 실행 때 공개된 window(`revealed_windows`, 소비 기록과 함께 저장)를 다시 돌려준다. 첫 응답을 잃어도 클라이언트가 그 leaf를 refresh할 수 있다(conformance `owner_requests_are_single_use`). head가 그대로여서 baseline이 맞더라도, 가로챈 abandon으로 그 뒤에 생긴 미해결 operation을 포기시킬 수 없다. 같은 `request_id`에 다른 서명 메시지를 보내면 `REPLAY_CONFLICT`다.
- 열린 세션이 있으면 `LEASE_FENCED`다(그 세션의 lease가 끝나야 한다. lease는 read마다 갱신되므로 마지막 read로부터 TTL). 예외로, 포기하는 operation의 Recovery 세션은 열려 있어도 막지 않고 함께 `aborted`가 된다. 완료할 수 없는 replay가 남긴 Recovery 세션이 lease 동안 abandon을 막지 않게 하기 위해서다(conformance `abandon_unresolved_groups`).
- 효과: 모든 unresolved 원본 세션과 그것을 가리키는 만료되었거나 열린 Recovery 세션을 `aborted`로 바꾸고, 그 세션들의 prepared operation을 `aborted`로 바꾼다. collection이 `recovery_required`이면 `active`로 되돌린다(`frozen`이면 그대로 둔다). 응답은 포기한 세션 수, collection 상태, 그리고 포기한 세션들이 기록한 read window 전체(`revealed_windows`: seq, index, leaves, digest)다. 포기할 것이 없으면 0과 빈 목록이고, 같은 서명 요청의 재전송이면 0과 처음의 window 목록이다(`logic.rs`의 `plan_abandon`, `abandoned_windows`, `check_abandon_replay`).
- 클라이언트 API: `sec-client`의 `PrivateCollection::abandon_unresolved()`(엔진은 `PrivateIndexClient::abandon_unresolved`). 순서는 다음과 같다.
  1. 로컬 journal이 있으면 먼저 `recover()`를 시도한다. 일시적 오류(`UNAVAILABLE`, `OUTCOME_PENDING`, `LEASE_FENCED`, 로컬 저장소나 서비스 실패인 `INTERNAL`)이면 그 오류를 돌려주고 아무것도 포기하지 않는다. 그 밖의 오류(예: writeback 상한 `LIMIT_EXCEEDED`, replay가 journal과 어긋나는 `RECOVERY_REQUIRED`)는 결정적 replay가 매번 반복하는 실패이므로 operation을 포기 대상으로 삼는다. 예전에는 이 오류를 그대로 돌려주어 abandon이 영원히 불가능했다. receipt가 있거나 서비스가 `committed`로 보고하는 operation, bulk load는 포기하지 않는다.
  2. 현재 checkpoint의 `access_revision`으로 abandon을 서명하고, 포기한 journal의 window를 담은 refresh journal(`JournalOp::Refresh`, `abandon` 필드)로 기존 journal을 원자적으로 교체한 뒤 보낸다. 응답의 `revealed_windows`를 refresh에 합치고 abandon이 끝났음을 journal에 기록한다.
  3. refresh(§7.2)를 실행한다. 끝날 때까지 새 검색은 `RECOVERY_REQUIRED`다.
- 1단계의 replay는 이전 세션(원래 Search 세션이나 앞선 실패한 Recovery 세션)이 아직 lease 중이면 `LEASE_FENCED`로 열리지 않는다. 이것은 일시적 오류이므로 아무것도 포기하지 않고 돌려준다. lease가 끝난 뒤 다시 부르면 replay가 같은 실패로 끝나고, 그 replay가 남긴 Recovery 세션은 abandon이 함께 포기한다. abandon이 journal에 기록된 뒤의 재시도(`abandon_unresolved()`나 `recover()`)는 replay 없이 abandon만 다시 보낸다(`tests/abandon.rs`, `private_crash.rs`의 `writeback_limit_abandon_*`).
- 이 경로는 결정적 replay를 포기하는 것이다. 이미 서버에 공개된 read window의 접근 패턴은 되돌릴 수 없다. 스펙 §15의 "끝내지 못한 index 차단"을 owner 결정으로 푸는 탈출구다.
- journal을 잃어 `recover()`가 불가능한 경우(예: 로컬 디스크 손실)도 이 경로로 해소한다. 이때 공개된 leaf는 서버가 응답으로 알려 준다(`private_crash.rs`의 `journal_lost`).

writeback 상한 초과처럼 같은 operation을 완료할 수 없는 경우에도 abandon 뒤 계속 쓸 수 있다. 다만 상한은 그대로이므로 반복되면 상한을 최악값 이상으로 둔 새 collection으로 재구축한다(`sec_client::private_writeback_worst_case`).

### 7.2 abandon 뒤 refresh (공개된 position 재무작위화)

abandon은 서버 head와 클라이언트 checkpoint를 바꾸지 않는다. refresh가 없으면 포기한 operation이 읽은 block은 서버가 본 leaf에 그대로 매핑되어 있어, 다음 검색이 같은 block을 읽을 때 같은 leaf를 같은 window 위치에서 다시 연다. 서버는 이 반복으로 다음 query가 포기한 query와 같은지, 방문 노드가 얼마나 겹치는지, 포기한 transcript의 어느 leaf가 real이었는지 알 수 있다. 예전 문서의 "abandon 뒤 새 검색은 head에서 새 경로를 연다"는 틀린 설명이었다.

refresh는 검색과 같은 모양(window 수, window당 경로 수)의 Search 세션이며 결과가 없다(`client.rs`의 `execute_refresh`).

- 포기한 window의 leaf를 index별로 모아 오름차순으로 읽는다. 빈 자리는 같은 leaf를 반복해 채운다(그 index에 읽을 leaf가 없으면 균등 dummy 경로 하나를 반복). 서버는 이 leaf를 모두 이미 봤으므로 새로 배우는 것이 없다.
- position이 그 leaf 중 하나인 모든 block에 새 균등 leaf를 준다(`OramSession::remap_revealed`). 그 경로를 모두 읽었으므로 그런 block은 모두 stash에 있다. 그 다음 검색과 같이 읽은 경로의 합집합을 writeback하고 commit한다.
- writeback 상한: refresh 하나는 writeback(읽은 경로의 합집합)이 `private_writeback_bytes` 안에 들어오는 만큼의 leaf만 읽는다(`refresh_split`, 결정적). 남은 leaf는 그 refresh의 마지막 journal 쓰기에서 다음 refresh journal로 넘긴다. 따라서 writeback 상한을 넘은 검색도 여러 refresh로 나누어 정리된다. leaf 하나의 경로도 들어가지 않는 상한이면 `LIMIT_EXCEEDED` "rebuild the index"다.
- 측정(`tests/abandon.rs`, `Params::small`, hnsw 48칸·leaf 32개, 우연 일치 기대값 1.5): journal을 잃은 검색을 포기한 뒤 같은 query를 다른 seed로 검색했을 때 포기한 transcript와 같은 (window, 위치)에 같은 leaf가 나온 수는 refresh 없이 43, refresh 뒤 1이었다.

한계:

- journal을 잃은 경우 공개된 leaf 목록은 서버가 보고한 `revealed_windows`뿐이다(honest-but-curious 가정). 서버가 일부를 빼고 보고하면 그 leaf의 block은 재무작위화되지 않는다. journal이 있는 경우에는 journal의 window를 함께 쓰므로 서버 보고와 무관하다.
- abandon 응답이 유실되면 같은 서명 요청을 재전송해 처음 공개된 window를 다시 받는다. 만료가 가까워 새 `request_id`로 다시 서명한 요청은 다른 abandon이므로 `abandoned: 0`과 빈 목록을 받고, 이때 journal이 없는 operation의 window는 refresh에서 빠진다(journal에 있는 window는 그대로 refresh된다). §14 미해결 위험 6번.
- 포기한 transcript 자체(어떤 leaf를 읽었는지)는 서버에 남는다. refresh는 이후 query와의 연결만 끊는다.
검색 중 stash가 `max_stash_blocks`를 넘는 것은 더 이상 완료 불가 원인이 아니다. 검색은 commit되고 checkpoint만 padding 없이 커진다(`docs/PRIVATE_INDEX.md` §9).

### 7.3 owner 재구축

절차는 다음과 같다.

1. owner가 원본 데이터(벡터, 논리 ID, payload)로 **새 collection(새 incarnation)** 을 만들고 `bulk_load`한다.
   ORAM 배치와 position map은 새로 무작위화된다(스펙 §19).
2. 애플리케이션을 새 collection으로 전환한 뒤 이전 collection을 `deleted`로 바꾼다.
3. 새 collection에는 새 `state_dir`을 쓴다. 이전 checkpoint는 새 collection의 키로 열리지 않고(`CONTEXT_MISMATCH`), 이전 journal도 열리지 않는다(`INTEGRITY_VIOLATION`). `PrivateIndexClient::open`이 실패하므로 같은 디렉터리를 재사용하지 않는다. 이전 파일은 보관 정책에 따라 폐기한다.

`checkpoint.qcp`를 분실했지만 owner 백업이 있으면 그 백업으로 복원한다.
단, 복원한 checkpoint가 서버 head보다 오래되었으면 다음 세션에서 `STALE_REVISION`이다(§5). 그 경우도 재구축이 필요하다.
서버의 오래된 root로 돌아가는 방식은 허용하지 않는다(스펙 §15).

**stash overflow 확률 (실험값, 보장 아님):** `tests/stash.rs`의 관측 최대 stash는 다음과 같다.

- Z=2, `max_stash = 16`, 검색 2000회: 3
- Z=2, 약 79k ORAM 접근: 5
- Z=3, 약 79k ORAM 접근: 1

분석적 overflow 상한은 계산하지 않았다. 검색 중 초과는 soft bound라 정지시키지 않지만, genesis 초과는 bulk load를 실패시키므로 `max_stash_blocks`와 `private_writeback_bytes`는 넉넉하게 정한다(`docs/PRIVATE_INDEX.md` §13, `private_index_advice`).

Genesis 중 stash overflow는 read 전에 일어난다. journal은 intent 상태로 남고 `recover()`가 abort한다. 그 뒤 `bulk_load`를 다시 실행하면 새 `op_seed`로 다른 배치가 나온다.

---

## 8. 관리형 nonce: writer epoch와 nonce floor

관리형 AEAD(`managed_payload`의 게이트웨이 암호화)는 서버가 nonce를 할당한다(`crates/sec-service/src/keyring.rs`, ADR-0007). 보호 필드는 tenant를 binding한 envelope v3으로 봉인된다(`docs/CRYPTO_PROFILES.md` §5.2, §6).

```text
nonce   = u32be(writer_epoch) || u64be(counter)
sub-key = HKDF(master, KdfContext{..., collection, incarnation, key_id, key_epoch}.with_tenant(tenant))
```

`crates/sec-crypto/src/nonce.rs`의 `ManagedAead`(tenant 없는 envelope v2)는 시험 전용 참조 모델이다(`#[cfg(test)]`). 출하되는 코드에는 tenant 없는 관리형 envelope을 봉인하는 경로가 없고, 서비스의 열기 경로도 tenant를 binding한 v3만 받는다(`SealedEnvelope::from_wire_tenant`).

- writer epoch는 **그 키를 처음 봉인할 때** 등록한다(lazy). 봉인하지 않는 프로세스(`admin gc`, `set-status`, `export-abort` 같은 읽기·관리 명령, 관리형 키가 없는 서비스)는 writer epoch를 등록하지 않고 floor도 열지 않는다(`ServiceBuilder::without_managed_writes`, `ManagedSealer::read_only`).
- 등록은 `register_writer_above(key_id, key_epoch, floor_max)`다. DB가 `max(DB 최대값, floor 최대값) + 1`을 원자적으로 할당한다. 그래서 DB가 몇 번 어떤 백업으로 복원되어도 floor가 기록한 writer epoch(그리고 그 하위 키·nonce 범위)는 다시 발급되지 않는다.
  서비스 프로세스는 재시작할 때마다 새 writer epoch를 쓴다.
- counter는 `reserve_nonces`로 예약한 범위(`nonce_ranges`)에서만 쓴다. 범위는 겹치지 않고 다시 발급되지 않는다.
  실제 nonce의 counter 부분은 예약한 counter에 **등록마다 새로 뽑은 64비트 무작위 base**를 더한 값(mod 2^64)이다. floor가 감지하지 못하는 경우(아래 "floor가 보지 못하는 경우")에 같은 writer epoch가 두 번 발급되어도, 두 등록이 각각 n1, n2개를 봉인했다면 nonce가 겹칠 확률은 약 (n1 + n2) / 2^64다(2차 방어선).
- `(key_id, key_epoch)`별 총 사용량은 DB(`nonce_usage.used`)에서 집계한다. 한도(`StoreConfig::nonce_limit_per_key`, 기본 `2^32`)를 넘으면 `BUDGET_EXCEEDED`다.
  이 한도는 같은 key id를 쓰는 모든 tenant·collection·incarnation이 공유한다(하위 키는 collection·incarnation·writer epoch마다 다르지만 계수는 키 epoch 단위다). 한 tenant가 한도를 소진하면 같은 key id의 다른 tenant도 막힌다. 다중 tenant 배포는 tenant별로 key id를 나눈다(`docs/SECURITY_MODEL.md` §3.4). 소진되면 키 epoch 회전이 필요하다(서비스 절차는 sec-service 참조).
- conformance 시험 `nonce_ranges_survive_restart`, `nonce_budget_exhaustion`, `durable_nonce_allocator`, `writer_epoch_above_floor`가 재시작 후 비중복, 한도, floor 위 할당을 확인한다.
- `DurableNonceAllocator::allocate`(동기)는 current-thread Tokio runtime에서 `INTERNAL`을 반환한다. 서비스는 multi-thread runtime이나 `allocate_async`를 써야 한다.

**nonce floor 파일 (설계 §14(c), `crates/sec-service/src/nonce_floor.rs`, ADR-0007):** DB 백업 복원은 `nonce_writers`와 `nonce_usage`를 과거로 되돌린다. 서비스는 DB 밖의 append-only JSON-lines 파일(`nonce_floor_path`, 0600, append마다 fsync)에 다음을 기록한다.

| 줄 | 언제 | 의미 |
| --- | --- | --- |
| `intent` | DB 등록 직전 | 등록 진행 중. `writer` 줄 하나가 `intent` 하나를 해소한다. 다른 프로세스의 등록이 진행 중이거나, DB 커밋 뒤 floor 기록 전에 죽은 등록은 해소되지 않은 `intent`로 남아 외부 writer로 오인되지 않는다 |
| `intent_failed` | DB 등록이 실패하거나 취소된 직후 | 아무것도 등록하지 않은 등록의 `intent` 하나를 해소한다. 실패 뒤 DB를 다시 읽어 floor 최대값보다 큰 epoch가 없거나 DB를 읽을 수 없으면, 또는 요청 시한 등으로 등록이 DB 응답 전에 취소되면 쓴다. 큰 epoch가 보이면 결과를 알 수 없으므로 `intent`를 남긴다. 이 줄이 없으면 실패한 등록마다 `foreign` 판정의 여유가 영구히 하나씩 늘어 다른 floor를 쓰는 프로세스의 epoch를 가릴 수 있었다(`nonce_floor.rs` `failed_registration_does_not_mask_a_foreign_epoch`, `keyring.rs` `failed_or_cancelled_registration_resolves_its_intent`). 실패로 본 등록이 실제로는 커밋됐다면 그 epoch는 기록되지 않은 epoch이므로 다음 검사가 `foreign`으로 정지시킨다(fail closed) |
| `writer` | DB 등록 직후, 그 epoch의 nonce를 쓰기 전 | 사용한 writer epoch |
| `suspend` | 이상 감지 | 그 키의 관리형 봉인 정지(이유 포함). 재시작해도 풀리지 않는다 |
| `incarnation` | `admin reincarnate` | 정지 뒤 만든 새 incarnation. 그 키의 **다음** 정지가 기록되면 효력을 잃는다 |
| `anchor` | `admin nonce-anchor --acknowledge-suspension` | 운영자가 정지를 승인했다. 그 키의 모든 incarnation이 다시 봉인한다 |

검사는 시작할 때, 그리고 각 프로세스가 키를 처음 봉인할 때 한다. DB 최대값을 읽고, floor를 다시 읽어 스냅샷을 잡고, DB를 한 번 더 읽는다. 앞의 값으로 외부 writer를, 뒤의 값으로 복원을 판정하므로 다른 프로세스의 등록과 겹쳐도 이상으로 오인하지 않는다.

| 정지 이유 | 조건 | 의미 |
| --- | --- | --- |
| `restore` | DB 최대값 < floor 최대값 | DB가 과거로 복원되었다 |
| `foreign` | DB 최대값 > floor 최대값 + 해소되지 않은 `intent` 수(`writer`·`intent_failed`가 해소하지 않은 것) | floor를 공유하지 않는 다른 프로세스(다른 인스턴스, 다른 floor로 실행한 관리 명령)가 writer를 등록했다 |
| `unanchored` | floor에 그 키의 기록이 없는데 DB에 writer가 있다 | floor 파일을 잃었거나 새 파일로 바꿨거나 그 writer를 만든 프로세스와 공유하지 않았다(fail closed) |
| `rollback_under_process` | `reserve_nonces`가 돌려준 범위의 시작이 이 프로세스가 이미 쓴 counter의 최대값(high water)보다 작거나, DB에 이 프로세스의 writer epoch 기록이 없다 | 실행 중인 프로세스 아래에서 DB가 복원되었거나 failover되었다 |

- 정지는 오류 로그와 `GET /readyz`의 `managed_writes: false`로 보인다(`ready`는 그대로다. 읽기와 다른 키의 쓰기는 계속된다). 정지는 floor 파일에 기록되므로 재시작으로 풀리지 않는다.
- floor 파일을 열 수 없거나, 손상되었거나(마지막 줄이 아닌 곳의 잘못된 줄), 실행 중에 다른 파일로 바뀌거나 잘리면 관리형 봉인은 `UNAVAILABLE`로 거부된다. 마지막 append 중 crash로 남은 불완전한 끝 줄은 잘라 내고, 줄바꿈만 빠진 완전한 끝 줄은 줄바꿈을 붙인다. append와 이 복구는 floor 파일의 배타 `flock` 안에서 하므로 다른 프로세스가 쓰는 중인 줄을 잘라 내지 않는다.
- 실행 중인 서비스는 봉인 결정 전마다 floor를 이어 읽는다(`NonceFloor::refresh`). 그래서 별도 프로세스로 실행한 `admin reincarnate`·`admin nonce-anchor`의 결과가 **재시작 없이** 반영된다. 이 명령들은 서비스와 **같은 `nonce_floor_path`**(같은 설정 파일)로 실행해야 한다.
- **해제 방법은 둘이다.**
  1. `qdrant-sec admin reincarnate`(§9): 새 incarnation은 새 하위 키를 쓴다. 이전 incarnation은 계속 정지된다. 복원된 상태를 받아들이지 않고 옮기는 기본 절차다.
  2. `qdrant-sec admin nonce-anchor --config <cfg> [--acknowledge-suspension]`: 옵션 없이 실행하면 키별 정지 상태만 JSON으로 보여 준다. `--acknowledge-suspension`이면 floor와 DB 최대값 위의 writer epoch를 먼저 등록한 뒤 `anchor`를 기록하고, 그 키의 모든 incarnation이 다시 봉인한다. 실행 중인 서비스는 정지보다 먼저 등록한 writer epoch를 승인 뒤에도 버리고 새로 등록한다.
     `restore` 정지를 승인하면 nonce 안전성은 유지된다(새 writer epoch는 floor 위다). 대신 서버 쪽 상태가 과거로 돌아간 것(head rollback)을 운영자가 받아들인 것이다.
     `unanchored`·`foreign` 정지를 승인하면 DB 최대값을 믿는다. DB도 복원된 상태였다면 새 writer epoch가 잃어버린 timeline의 epoch와 같을 수 있고, 그때 nonce 분리는 위의 무작위 counter base(확률적)뿐이다. 그 경우에는 reincarnate를 쓴다.
- **floor가 보지 못하는 경우:** floor 파일이 DB와 **함께** 같은 snapshot으로 복원되면(예: VM·볼륨 snapshot 복원) 둘이 일치하므로 복원을 감지하지 못하고 같은 writer epoch가 다시 발급된다. 이때도 nonce는 무작위 counter base로 갈린다(확률적). 비어 있는 DB 백업과 빈 floor로 시작하면 새 배포와 구별되지 않는다. floor는 DB 백업과 **별도의**, 호스트 손실에도 남는 저장소에 두고 DB와 함께 복원하지 않는다.
- **다중 인스턴스:** 여러 인스턴스가 같은 DB로 관리형 쓰기를 하려면 floor 파일을 공유해야 한다(같은 파일에 대한 `O_APPEND` 한 줄 쓰기만 하므로 한 호스트의 여러 프로세스는 공유할 수 있다). 다른 호스트끼리 공유하는 floor는 구현되지 않았다. 공유하지 않으면 `foreign` 정지가 난다(안전 쪽 실패, `docs/SECURITY_MODEL.md` §8.2).
- **동기 복제 failover:** 승격된 replica가 최신이어도 실행 중인 프로세스는 high water 검사로 멈출 수 있다(`rollback_under_process`). replica가 최신임을 확인했으면 `admin nonce-anchor --acknowledge-suspension`, 아니면 `admin reincarnate`를 실행한다.

클라이언트 payload 엔벨로프(`client_ckks_storage`의 client AEAD)의 nonce 사용량은 키 파일 옆 `<키파일>.nonce-budget`에 기록된다(`crates/sec-client/src/budget.rs`). 처음 예약할 때 빈 budget 파일을 lock 파일보다 먼저 만들므로, lock 파일은 있는데 budget 파일이 없으면 기록을 잃은 것이다. 이때 예약은 0부터 다시 시작하지 않고 `INTEGRITY_VIOLATION`으로 거부된다. 백업에서 budget 파일을 복원하거나, 복원할 수 없으면 새 키 epoch로 회전하는 것이 우선이다. 그래도 계속 써야 하면 `NonceBudgetStore::acknowledge_lost_budget`으로 빈 budget 파일을 명시적으로 만든다(잃은 사용량은 잊힌다. 무작위 96비트 nonce라 실제 충돌 위험은 작다).

private 클라이언트의 AEAD 사용량은 서버가 아니라 checkpoint의 `ClientNonceBudget`에 저장된다. 한도는 키 epoch당 `2^32 − 1`이다(`crates/sec-crypto/src/aead.rs`).

---

## 9. DB 백업 복원 → 새 incarnation

DB 백업 복원은 head, 세션, operation, nonce 표를 과거로 되돌린다. 같은 incarnation으로 계속 쓰면 두 위험이 있다.

- 관리형 nonce 재사용(§8)
- 이미 클라이언트가 승격한 private root보다 오래된 head(서버 rollback)

그래서 복원 후에는 **항상 새 incarnation**을 만든 뒤에만 암호화를 재개한다(설계 §14, 스펙 §19, ADR-0007).
`incarnation_id`는 모든 KDF context에 들어 있으므로 새 incarnation은 새 하위 키를 쓴다(`keys.rs`, `nonce.rs`).

운영 절차:

1. 서비스를 멈추고 DB를 복원한다.
2. 서비스를 시작한다. nonce floor 검사가 복원을 감지하고 관리형 쓰기를 `RECOVERY_REQUIRED`로 거부한다(§8). floor 파일이 없거나 비어 있는데 DB에 writer가 있어도 거부한다(`unanchored`). floor가 DB와 함께 복원된 경우는 감지되지 않는다(§8 "floor가 보지 못하는 경우").
3. **서비스 키 collection(`managed_payload`, `trusted_ckks`):**
   `qdrant-sec admin reincarnate --config <cfg> --tenant <t> --collection <id>`로 새 collection(새 incarnation)을 만든다(설계 §14(c), `admin.rs`의 `reincarnate`).
   - 먼저 이전 collection을 `frozen`으로 바꾼다. 복사 시점 뒤에 쓰기가 들어오지 않게 하기 위해서다.
   - 관리형 키가 있으면 이 명령도 서비스와 같은 floor 파일을 쓴다. 먼저 그 키의 floor 검사를 해서, 이 명령이 처음 보는 복원도 정지로 기록한다.
   - 새 `collection_id`와 `incarnation_id`는 **무작위**다. floor 파일에 원본 collection·동결 head와 함께 "정지 뒤 생성"으로 기록된다. 같은 백업을 다시 복원하고 다시 reincarnate해도 이미 봉인에 쓴 identity가 재현되지 않는다. 축복(blessing)은 그 키의 다음 정지가 기록되면 효력을 잃으므로 영구 면제가 아니다. 관리형 키가 없는 collection(floor 없음, 서비스 nonce가 identity에 의존하지 않음)만 이전 identity와 동결 head에서 결정적으로 유도한다.
   - 실행 중인 서비스는 floor를 이어 읽으므로 재시작 없이 새 collection에 대한 관리형 쓰기를 받는다.
   - 동결된 head의 모든 레코드를 scan lease 아래에서 복사한다. 관리형 보호 필드는 이전 identity로 열어 새 identity로 다시 봉인한다. `trusted_ckks`의 owner 레코드 서명은 이전 identity를 binding하므로 제거된다(`docs/SECURITY_MODEL.md` §9).
   - 중간에 실패하면 이전 collection은 동결된 채로 남는다. 같은 명령을 다시 실행하면 floor에 기록된 같은 새 collection으로 이어서 진행한다(멱등). 단 그 사이 새 정지가 기록되었으면 새 무작위 identity로 처음부터 한다. 출력은 새 id들이다.
   - 클라이언트 키 collection은 거부된다(아래 4번).
   애플리케이션을 새 collection id로 전환한 뒤 이전 collection을 삭제한다.
4. **클라이언트 키 collection(`client_ckks_storage`, `private_ann_ids_visible`, `private_ann_ids_hidden`):**
   서버가 데이터를 재암호화할 수 없으므로 **owner가 새 collection으로 다시 import하거나 재구축**해야 한다.
   - import는 항상 새 `collection_id`와 새 `incarnation_id`를 만들어야 한다. import 요청에 원본 export manifest(`source`)가 있으면 `check_import_source`(`crates/sec-policy/src/collection.rs`)가 이를 강제한다.
     `collection_id`와 `incarnation_id` 중 **하나라도** 원본과 같으면 `INVALID_ARGUMENT`다.
     이 함수는 export authority 서명(`SIGNATURE_INVALID`), tenant(`PERMISSION_DENIED`), 프로파일(`POLICY_MISMATCH`)도 확인한다.
     `source`가 없는 import는 이 검사를 거치지 않는다(`sec-policy/src/lib.rs`의 `plan_import`).
   - private collection은 owner가 새 키나 incarnation별 하위 키로 HNSW와 결과 ORAM의 물리 배치, position map을 새로 무작위화해야 한다. 모든 bucket을 재암호화하고 새 checkpoint를 만든다(스펙 §19). 실제로는 새 collection에 `bulk_load`하는 것이다.
   - 이전 incarnation의 checkpoint는 새 collection에서 열리지 않는다(`CONTEXT_MISMATCH`).
5. 복원된 DB의 private collection에 최신 checkpoint를 가진 클라이언트가 접속하면 `INTEGRITY_VIOLATION`(서버 rollback)을 받는다(§5). 이것은 의도된 감지다. 클라이언트를 서버에 맞추지 말고 4번을 따른다.
6. projection은 재생성한다(§11).

private 백업과 export에는 클라이언트 position map이나 평문 키가 없다. 서버 snapshot만으로 private 클라이언트 상태를 복원할 수 없다(스펙 §19).
owner는 export 시점의 checkpoint를 별도 신뢰 경계에 보관해야 한다(§10).

PostgreSQL HA(동기 복제·승격)를 통한 무손실 복구는 지원 범위가 아니다(스펙 §19).

---

## 10. Export: 동결과 고정

`create_export` / `finish_export`(`sec-state/src/lib.rs`, `logic.rs`의 `plan_export`)의 동작은 다음과 같다.

| | private 프로파일 | 그 외 프로파일 |
| --- | --- | --- |
| 전제 | 열린 세션이 없어야 한다(`LEASE_FENCED`). 미해결 세션이나 `recovery_required`가 없어야 한다(`RECOVERY_REQUIRED`). `active`여야 한다(`UNAVAILABLE`) | 삭제되지 않음 |
| 효과 | collection `frozen` + `frozen_by_export`. 새 세션은 `UNAVAILABLE` | 동결하지 않는다 |
| 고정 | export lease가 `data_generation`, `access_revision`, `root_set`, `checkpoint_commitment`를 고정한다 | lease가 `data_generation`을 고정한다 |
| 읽기 | `export_buckets`는 고정 revision의 bucket을 읽는다. `export_records`는 고정 generation의 레코드를 읽는다 | `export_records` |
| 보존 | lease가 살아 있는 동안 해당 버전은 GC되지 않는다 | 같음 |
| 종료 | `finish_export(Completed 또는 Aborted)`가 lease를 해제하고 동결을 푼다 | lease 해제 |
| 생산자 소실 | export lease가 만료되거나 사라지면 다음 상태 변경(또는 만료 sweep) 때 export를 `aborted`로 바꾸고 동결을 푼다 | lease 해제 |

운영 주의:

- export lease가 만료되면 `export_records`/`export_buckets`는 `LEASE_FENCED`다(`check_export_live`).
  동결은 lease 만료 뒤 첫 상태 변경 트랜잭션(open, 쓰기 등) 또는 `expire_sessions` sweep에서 lazy하게 풀린다(`logic.rs`의 `export_freeze_is_stale`, `mem.rs`/`pg/mod.rs`의 `lift_stale_export_freeze`). 이때 export는 `aborted`가 된다.
- 생산자가 멈췄지만 lease가 아직 살아 있으면 `qdrant-sec admin export-abort --config <cfg> --tenant <t> --collection <id> --export <export_id>`로 즉시 종료한다(멱등). 모르는 export id는 `NOT_FOUND`다.
- 서비스는 export 완료 시 `finish_export`를 항상 호출한다(성공이면 `Completed`, 오류·취소면 `Aborted`).
- 클라이언트(`sec-client`의 `create_export`)는 응답의 항목 수와 content digest(`EXPORT_ITEM`/content digest, `docs/CRYPTO_PROFILES.md` §3)를 검증한다. 다르면 `INTEGRITY_VIOLATION`이다.
- `paged`가 없는 export는 한 응답으로 반환된다. 응답 크기는 매니페스트의 `limits.max_response_bytes`와 클라이언트 `max_response_bytes`(기본 256 MiB)에 묶이고 넘으면 `LIMIT_EXCEEDED`다. 큰 collection은 `paged: true`로 받는다(SDK `export_all`, `paged_export`):
  1. `POST .../exports`가 고정된 상태 전체의 서명된 매니페스트와 첫 cursor(`next`)를 돌려준다.
  2. `POST /sec/v1/exports/{id}/page`를 `next`가 없을 때까지 부른다. 쪽마다 export lease를 갱신하므로 진행하는 동안 고정과 동결이 유지된다. 같은 cursor는 같은 쪽을 돌려준다.
  3. `POST /sec/v1/exports/{id}/finish`(`completed` 또는 `aborted`)로 고정을 푼다. 부르지 않으면 `limits.export_ttl_ms` 뒤 `aborted`되고 동결이 풀린다.
  쪽은 매니페스트에 이미 서명된 항목의 일부이므로 SDK는 마지막 쪽까지 읽어 항목 수와 content digest가 매니페스트와 같을 때만 완료로 본다.
- 끝났거나 lease가 만료된 export의 쪽 요청은 `LEASE_FENCED`다. **같은 `create_export` 요청**(같은 `request_id`와 본문)을 다시 보내면 상태가 그대로인 한 같은 export가 다시 고정되어 이어진다(SDK가 자동으로 한다). 고정했던 상태가 GC되었거나 매니페스트가 바뀌었으면(키 회전) `STALE_REVISION`이므로 새 `request_id`로 다시 시작한다. `RecordFreshness` 기준점을 쓰는 클라이언트는 export를 요청할 때의 기준점과 비교하므로 읽는 동안의 쓰기는 문제가 없지만, 그 사이 레코드를 쓴 뒤 새 `PagedExport`로 옛 요청을 이으면 옛 레코드가 거부된다. 이때도 새 `request_id`를 쓴다. 같은 `request_id`에 다른 요청은 `REPLAY_CONFLICT`다.
- tenant 하나가 동시에 진행할 수 있는 export는 `quotas.max_concurrent_exports_per_tenant`(기본 8)개다. 넘으면 `BUDGET_EXCEEDED`이고, 버려진 export는 lease 만료나 `admin export-abort`로 풀린다.
- owner는 export의 `checkpoint_commitment`와 일치하는 checkpoint를 별도로 보관한다(스펙 §19). 서버 export만으로 private 검색 상태를 복원할 수 없다.
- export의 import는 새 collection과 incarnation을 만든다(§9).

conformance 시험: `exports_pin_and_freeze`, `managed_export_pins_generation`.

---

## 11. Qdrant projection 손실

Qdrant의 projection collection(`secp_<tenant_tag16>_<collection_uuid_simple>_g<generation>`, tenant tag는 `PROJECTION_NAME` domain digest의 앞 16 hex)은 PostgreSQL 레코드에서 파생된다(스펙 §16, `crates/sec-qdrant-adapter/src/projection.rs`).
따라서 Qdrant 데이터를 잃어도 원본 손실은 없다. 재생성하면 된다.

- 대상은 `managed_payload`뿐이다. projection은 이 프로파일에만 허용된다(`projection.rs` 모듈 주석).
  - `private_ann_ids_hidden`은 projection을 만들지 않는다(`POLICY_MISMATCH`).
  - 다른 프로파일의 검색은 Qdrant를 원본으로 쓰지 않는다.
- point id는 `(tenant, collection_id, incarnation_id, logical_id)`의 결정적 UUIDv8이다(`PROJECTION_POINT/2`). 같은 generation을 다시 빌드해도 멱등이다.

재생성 절차(상태 저장소 API 기준, 서비스에서는 projector worker가 outbox로 실행한다):

1. 현재 head의 `data_generation`을 source로 새 generation을 등록한다(`register_projection_generation`).
2. adapter로 Qdrant collection을 만들고 레코드를 upsert한 뒤 point 수를 검증한다. `mark_projection_ready(generation, point_count)`를 호출한다.
3. `activate_projection_generation(generation, expected_active)`로 CAS 전환한다.
   **이전보다 새 generation만 활성화할 수 있다.** 잃어버린 generation 번호를 재사용하지 말고 다음 번호로 만든다.
4. 이전 generation은 `droppable_projection_generations`에 나오면 `begin_drop_projection`으로 `dropping`을 기록한 뒤 Qdrant에서 지우고 `mark_projection_dropped`를 호출한다. `begin_drop_projection`은 살아 있는 projection lease가 없는 retired generation과 패배한 build(active보다 번호가 작은 `building`/`ready` generation, §11.1)만 claim하고, 그 뒤 그 generation의 새 lease는 거부된다. 따라서 지우는 도중의 검색이 사라지는 collection을 읽지 않는다. 검색이 active 포인터를 읽은 직후 그 generation이 claim되어 lease가 `UNAVAILABLE`로 거부되면, 검색은 active 포인터를 다시 읽는다(`commands/search.rs`, 최대 3회).

## 11.1 버전 GC

`sessions.gc_enabled`(기본 켜짐)이면 서비스가 백그라운드에서 주기적으로 record/bucket 버전 GC를 실행한다(`sweeper.rs`의 `spawn_gc`). 수평선은 §4.1과 같다. 한 collection만 즉시 처리하려면 `qdrant-sec admin gc --config <cfg> --tenant <t> --collection <id>`를 쓴다.

참고 사항:

- 쓰기마다 outbox `RebuildProjection{target_revision}`이 생긴다. claim이 만료된 작업은 다른 worker가 다시 가져간다(`claim_outbox`, `complete_outbox`).
- projector가 3단계 CAS에서 지면(다른 pass나 인스턴스가 먼저 activate) 자기 build를 Qdrant에서 지우고, 같은 pass 안에서 최대 두 번 다시 읽어 진행한다. 승자가 이미 target을 반영하면 행은 바로 완료된다.
- active보다 번호가 작은 `building`/`ready` generation은 다시 activate될 수 없다(CAS에서 졌거나, 등록과 활성화 사이에 projector 프로세스가 죽었다). 이런 패배한 build는 retired와 같이 `droppable_projection_generations`에 나오고 projector의 4단계가 Qdrant에서 지운다(`logic::droppable`). 예전에는 crash한 build의 Qdrant collection(벡터와 공개 필드)과 상태 행이 영원히 남았다. 시험: conformance `losing_builds_are_droppable`.
- 검색과 projector는 active generation을 키로 한 행만 읽는다(`get_projection_generation`). 목록 조회(`list_projection_generations`)는 `dropped`가 아닌 행만 돌려준다(PG 부분 index `projection_generations_live`). 따라서 검색 비용과 head lock 시간이 쓰기 이력 길이에 비례하지 않는다.
- PostgreSQL의 버전 GC는 collection lock을 짧게 잡아 수평선과 floor만 정하고, 실제 삭제는 lock 없이 한 transaction에 `StoreConfig::version_gc_page`(기본 1000)개의 새 버전씩 진행한다. 마지막으로 끝난 pass의 floor(`record_gc_done`·`bucket_gc_done`) 이후에 쓰인 버전만 index로 찾으므로, 새 쓰기가 없으면 pass는 아무것도 읽지 않는다. 중간에 끊긴 pass는 다음 pass가 남은 범위를 다시 처리한다(삭제는 멱등). 예전에는 collection 전체를 한 문장으로 훑으며 head lock을 잡고 있었다. 시험: `pg_locking.rs` `version_gc_is_paged`.
- 4단계에서 retired generation이 아직 검색 lease에 잡혀 있으면, projector는 그 collection의 outbox 행을 완료하지 않고 claim된 채로 둔다. claim TTL(기본 120초, 검색 lease 60초보다 길다)이 지나면 행을 다시 가져가 drop한다. 따라서 쓰기가 더 없는 collection에도 오래된 Qdrant collection이 남지 않는다(`projector_concurrency.rs`).
- 재생성 중 `managed_payload` 검색은 실패하거나 이전 상태를 보여 줄 수 있다. 검색 결과는 `consistency: eventual`과 적용 revision을 표시한다(설계 §8).

## 11.2 이력 보존과 GC (보존 계약)

버전 GC와 같은 sweeper(그리고 `admin gc`)가 끝난 이력을 지운다(`StateStore::gc_history`, `gc_outbox`). 기준은 `sessions.history_retention_ms`(기본 7일)와 `sessions.outbox_retention_ms`(기본 1시간)다.

- **read lease:** 해제(`release_read_lease`)·export 종료·동결 해제 시 행을 **삭제**한다. 만료된 lease는 GC가 지운다. `load_leases`는 만료되지 않은 lease만 읽으므로(`read_leases_expiry` index) 비용이 이력 길이와 무관하다. 모르는(삭제된) lease의 `check`·`renew`는 `LEASE_FENCED`, 두 번째 `release`는 `NOT_FOUND`다.
- **outbox:** `done` 행은 `completed_at_ms`가 `outbox_retention_ms`보다 오래되면 지운다(쪽당 1000행).
- **private 세션·read window·staged bucket:** 세션 그룹(원본 + 그것을 가리키는 Recovery) 단위로, 열린 세션이 없고 모든 세션의 `expires_at`이 보존 기한(`now − history_retention_ms`)보다 오래되었으며 원본을 **Recovery open이 더 이상 가리킬 수 없을 때만** 지운다(`logic::collectable_sessions`). 남는 것은 두 가지다. (1) 미해결 root와 그 Recovery 세션: window가 recovery에 필요하므로 기간과 무관하게 해결(recovery commit·owner abandon)될 때까지 남는다. (2) window를 기록하지 않고 만료된 search root 중 그룹에 commit이 없고 head가 아직 그 baseline에 있는 것(`logic::is_recoverable_original`): 클라이언트 journal에 서버가 기록하지 못한 window가 있을 수 있어 `plan_open`이 Recovery 원본으로 받아들이기 때문이다. head가 움직이면 그 Recovery open은 어차피 `INTEGRITY_VIOLATION`으로 거부되므로 그때부터 수집 대상이다. 따라서 (2)는 현재 head baseline의 세션으로 한정된다.
- **operation(receipt):** `created ≤ 기한`이고 세션이 이미 지워졌으며, `aborted`이거나 private가 아닌 committed operation(세션 없는 관리형 쓰기 등)일 때만 지운다(`logic::operation_collectable`, PG index `operations_collectable`). `prepared` operation과 committed private operation(`private_bulk_load`·`private_commit`·`private_recover`)의 compact receipt와 request digest는 ACK 여부와 무관하게 collection incarnation 수명 동안 남는다(스펙 §15). 따라서 ACK 응답을 잃은 클라이언트의 재ACK와 committed private 요청의 정확한 재시도는 보존 기간이 지나도 기존 receipt를 찾는다. 클라이언트도 방어적으로, receipt를 검증하고 checkpoint를 승격한 뒤의 ACK가 `NOT_FOUND`이면 기록할 것이 없는 것으로 보고 journal을 지운다(`finish_after_receipt`, `durability.rs` `lost_ack_response_then_collected_operation_completes_recovery`). 지운 관리형 operation의 같은 `request_id` 재시도는 멱등 결과 대신 새 요청으로 처리되지만, 보존 기간은 요청 수명보다 길므로 그때는 요청이 이미 만료되어 거부된다.
- **export:** 끝난(`finished`·`aborted`) export 기록은 생성이 기한보다 오래되면 지운다.
- **projection 세대:** `dropped` 세대는 최신 세대를 하나 남기고 지운다.
- **소비한 owner 요청(§4.2, §7.1):** 수락 창 끝(`expires_at + max_clock_skew_ms`)에서 `history_retention_ms`가 더 지나면 지운다. 같은 PostgreSQL을 쓰는 다른 인스턴스의 시계가 GC 인스턴스보다 늦어도 그 인스턴스의 수락 창이 끝나기 전에 키가 지워지지 않게 하는 여유다(`max_clock_skew_ms`는 클라이언트–서버 차이만 다룬다). 그때는 서명 자체가 어느 인스턴스에서도 만료되어 다시 받아들여지지 않는다.

PostgreSQL 구현은 한 transaction에서 종류별로 최대 `StoreConfig::history_gc_page`(기본 1000)행(세션은 그룹 수)만 지우고 head lock을 놓은 뒤 다음 쪽을 진행한다. 업그레이드 직후처럼 쌓인 이력이 많아도 collection의 쓰기·open·commit을 오래 막지 않는다(conformance `history_gc_pages_through_a_backlog`).

PostgreSQL의 GC 규칙은 SQL로, MemStore의 규칙은 `logic.rs`의 Rust 함수로 따로 구현되어 있다. 두 구현이 같게 동작하는지는 conformance 사례와 함께 무작위 이력 비교 시험(`sec-state/tests/gc_equivalence.rs`: 같은 seed의 쓰기·lease·projection·export·private 세션(commit, abort, read 유무별 만료, abandon) 이력을 두 저장소에 적용하고 모든 결과와 GC 보고를 비교)으로 확인한다.

설정 검증(`crates/sec-service/src/config.rs` `Config::validate`)은 `history_retention_ms ≥ max_request_ttl_ms + 2·max_clock_skew_ms + max_session_ttl_ms`를 요구한다. 따라서 요청 만료 창 안의 재시도와 세션 TTL 안의 ACK는 항상 기록을 찾는다. 시험: conformance `history_is_collected_after_retention`, `history_gc_pages_through_a_backlog`, `owner_requests_are_single_use`(MemStore·PostgreSQL).

## 11.3 컬렉션 삭제 수명주기

`DELETE /sec/v1/collections/{id}?request_id=<id>`는 두 단계로 진행된다(`StateStore::delete_collection`, `commands/collections.rs`, `sweeper.rs`의 `gc_deleted`).

1. 저장소가 한 transaction에서 collection을 `deleted`로 바꾸고(`deleted_at_ms`, 삭제 `request_id` 기록), active projection 포인터를 지우고, read lease를 지우고, 살아 있는 projection generation을 모두 `dropping`으로 claim한다. 관리자 `set_collection_status(deleted)`도 같은 효과다.
2. 서비스가 claim된 generation을 Qdrant에서 지우고 `dropped`로 기록한다. Qdrant가 실패해도 삭제 응답은 성공이고, generation은 `dropping`으로 남는다. GC pass(`gc_all` → `gc_deleted`)가 삭제된 collection을 쪽 단위로 돌며 남은 generation을 다시 지운다.
3. 모든 generation이 `dropped`이고 삭제 뒤 `sessions.history_retention_ms`가 지나면 GC가 collection의 레코드·bucket·세션·operation·outbox·lease·export·owner 요청·projection 행을 쪽 단위(`version_gc_page`행/table)로 지우고 `purged_at_ms`를 기록한다(`purge_deleted_collection`). `collections`·`collection_heads` 행은 tombstone으로 남는다. collection id는 전역이고 재사용되지 않는다.

같은 `request_id`로 다시 보낸 삭제는 같은 응답(`status: deleted`)을 받고, 남은 generation 삭제를 다시 시도한다. 다른 `request_id`(또는 `request_id` 없는 요청: 서버가 무작위 id를 만든다)는 `NOT_FOUND`다. 따라서 응답을 잃은 클라이언트는 같은 `request_id`로 재시도해야 한다. 예전에는 상태를 먼저 `deleted`로 커밋하고 Qdrant 삭제가 실패하면 오류를 돌려주었는데, 재시도는 `NOT_FOUND`였고 남은 `secp_` collection을 지우는 주체가 없었으며 PostgreSQL 행도 영원히 남았다. 마이그레이션 0004는 이미 삭제된 collection의 generation을 `dropping`으로 바꿔 같은 정리 대상으로 넘긴다(보존 기간은 마이그레이션 시점부터).

시험: conformance `delete_lifecycle_and_purge`, 서비스 `state_lifecycle.rs` `delete_is_retryable_and_cleaned_up_by_gc`.

## 11.4 상태 저장소 운영: 시계, 잠금, 스키마 버전

- **만료 시계:** 만료 판단(세션 만료, lease 생존, export 동결 해제, outbox claim, 이력 보존 기한, 버전 GC 수평선, projection drop)은 호출 인스턴스의 시계를 쓰되, 서비스는 그것을 PostgreSQL 시계(`clock_timestamp()`) + `policy.max_clock_skew_ms`로 제한한다(`StoreConfig::max_clock_ahead_ms`). 시계가 앞선 인스턴스 하나가 다른 인스턴스에게 아직 살아 있는 세션·lease·claim을 만료시키지 못한다. 제한에 걸리면 `state store clock ahead of the database clock` 경고를 분당 한 번 남긴다. 늦은 시계는 만료를 늦출 뿐이다(fail-safe). 시험: `pg_locking.rs` `expiry_clock_is_bounded_by_the_database_clock`.
- **잠금 순서:** collection 상태를 바꾸는 모든 transaction은 `collections` 행, 그 다음 `collection_heads` 행 순서로 잠근다. 이 순서를 지키지 않으면 만료 처리와 쓰기가 deadlock(40P01)할 수 있다. 시험: `pg_locking.rs` `expiry_and_writers_share_one_lock_order`.
- **잠금 대기:** 서비스 세션의 `lock_timeout`·`statement_timeout`·`idle_in_transaction_session_timeout`과 pool 대기 시한(`[database]`) 초과는 재시도 가능한 `UNAVAILABLE`이다. 직렬화 충돌 재시도는 backoff 동안 연결을 pool에 돌려준다. 한 collection의 잠금 대기가 pool을 다 차지해 다른 collection·tenant를 막지 않는다. 시험: `pg_locking.rs` `lock_waits_are_bounded_and_free_the_pool`.
- **스키마 버전:** `db migrate`와 서비스 시작은 이 바이너리가 모르는 더 새로운 migration이 기록된 DB를 거부한다(`database schema version N is newer than this binary supports`). 새 릴리스가 migrate한 DB에서 이전 바이너리로 되돌리지 말고, 되돌려야 하면 migrate 전 백업으로 복원한다(§9). readiness(`/readyz`)도 스키마 버전이 정확히 같을 때만 준비됨이다. 출고된 migration 파일이 바뀌면 이름과 `checksum mismatch`를 보여 준다. DB 오류 메시지는 SQLSTATE와 서버 메시지를 포함한다. 시험: `pg_locking.rs` `migrate_refuses_newer_schema_and_names_changed_migrations`.
- **DB 역할 최소 권한(스펙 §14.1):** 스키마 소유 역할(`db migrate`·업그레이드에만 사용)과 서비스 실행 역할을 나눈다. 실행 역할에는 DML만 준다. 서비스는 시작할 때 migrator를 부르지만, 적용할 migration이 없으면 `schema_migrations`를 읽기만 하므로 schema `CREATE` 권한이 필요 없다(적용할 migration이 있으면 권한 오류로 시작하지 않는다. 먼저 소유 역할로 `db migrate`). 예:

  ```sql
  -- 소유 역할로, migrate 뒤 (새 migration이 테이블을 추가하면 다시 실행)
  REVOKE CREATE ON SCHEMA public FROM PUBLIC;
  GRANT CONNECT ON DATABASE sec TO sec_service;
  GRANT USAGE ON SCHEMA public TO sec_service;
  GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sec_service;
  GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sec_service;
  ```

  실행 역할은 `TRUNCATE`·DDL·superuser·`pg_read_server_files`가 필요 없다. 이 역할이 탈취돼도 스키마를 바꾸지 못하지만 행 변조·rollback은 여전히 가능하다(SECURITY_MODEL §3). 시험: `pg_roles.rs` `service_runs_with_a_dml_only_role`.

---

## 12. CKKS worker 장애

`trusted_ckks` 검색은 `WorkerPool`(`crates/sec-ckks/src/pool.rs`)의 OpenFHE worker 프로세스로 점수를 계산한다.
검색은 고정 revision의 전체 스캔이고 상태를 바꾸지 않는다. 따라서 worker 장애는 **해당 요청의 실패**로 끝나고, 클라이언트는 같은 요청을 재시도하면 된다.

| 사건 | pool 동작 | 호출자가 받는 결과 |
| --- | --- | --- |
| 요청 timeout (`ckks.request_timeout_ms`, 서비스 기본 120초. `WorkerPoolConfig` 자체 기본은 60초) | worker kill, 다음 요청에서 새 worker 시작 | `UNAVAILABLE` |
| worker crash, pipe 끊김, 잘못된 frame | worker kill 후 교체 | `UNAVAILABLE` |
| worker의 오류 응답 중 "poison" 코드(MalformedFrame, UnsupportedMessage, ProtocolVersion, FrameTooLarge, Internal, Unknown) | 응답을 전달한 뒤 worker 교체 | 해당 오류 코드 |
| 호출자 취소(future drop) | 계산 중인 worker kill (이전 응답을 다음 요청이 읽는 일을 막음) | — |
| 큐 가득 참 | 즉시 거부 | `BUDGET_EXCEEDED` |
| `RLIMIT_CPU`(worker 수명 전체 CPU 시간, 기본 3600초) 도달 | 커널이 worker를 죽이고 다음 요청에서 새로 시작 | 그 요청은 실패 |
| scan 중 read lease 만료 | scan이 결과를 내지 않는다(`scan.rs`) | 오류 |
| 교체 worker의 context digest가 처음 고정한 값과 다름 | worker kill | `CONTEXT_MISMATCH` |
| 시작 handshake가 `ckks.startup_timeout_ms`(서비스 기본 120초. `WorkerPoolConfig` 자체 기본은 60초) 초과 | worker kill | `UNAVAILABLE` |

모든 교체 worker는 다음을 통과한 뒤에만 요청을 받는다.

- 실행 파일 SHA-256 pin 검사
- `Hello`/`ContextInfo` handshake
- 고정된 context digest 확인

이전 worker의 검증된 context는 폐기된다. stderr는 바이트 수만 세고 내용은 기록하지 않는다.

운영 점검:

- worker 바이너리를 다시 빌드했으면 설정의 실행 파일 해시 pin을 새 값으로 갱신해야 한다. 불일치하면 spawn이 거부된다(`UNAVAILABLE`).
  배포 빌드는 OpenFHE를 정적으로 링크하므로(RUNPATH 없음) pin이 CKKS 코드 전체를 덮는다. 같은 toolchain으로 다시 빌드하면 해시는 `deploy/lock.toml` `[openfhe.reference_build]` worker 값과 같아야 한다(`docs/CRYPTO_PROFILES.md` §10). 공유 라이브러리 OpenFHE로 빌드한 개발용 worker에서는 pin이 `libOPENFHE*.so`를 덮지 않는다.
- 비밀 키·평가 키 파일에 group/other 권한이 생기거나, 키 파일·키 디렉터리의 소유자가 worker 사용자(또는 root)가 아니거나, 비밀 키를 가진 키 디렉터리에 group/other 권한이 있으면(0700이 아니면) worker(`serve`)가 키 로드를 거부한다(`workers/openfhe-ckks/src/engine.cpp`, `workers/openfhe-ckks/README.md`). 그러면 worker가 시작·handshake에 실패하고 요청은 오류로 끝난다. `chmod 700 <key_dir>`로 고친다.
- worker는 키를 읽은 뒤 스스로를 가둔다(Landlock + seccomp, `docs/SECURITY_MODEL.md` §7). 적용된 층은 worker stderr 첫 줄 `confinement: landlock=… seccomp=… threads=…`로 보인다(서비스는 stderr 내용을 기록하지 않으므로 직접 확인하려면 `openfhe-ckks-worker confinement-selftest`를 실행한다). 한 층이 `unavailable`이어도 worker는 나머지 층과 rlimit으로 계속 동작한다.
- pool 상태는 `WorkerPool::stats`(killed, timeouts 등 카운터)로 본다. 반복되는 kill과 timeout은 자원 한도(`ResourceLimits`)나 입력 크기를 점검하라는 신호다.

---

## 13. 오류 코드별 대응 (private 클라이언트)

| 코드 | 대표 상황 | 조치 |
| --- | --- | --- |
| `RECOVERY_REQUIRED` | 로컬 journal이 남아 있음. 또는 서버 collection이 `recovery_required` | `recover()` |
| `LEASE_FENCED` | 다른 세션이 열려 있음, fence가 오래됨, 세션 만료 | 세션 TTL 경과 후 `recover()` 또는 재시도 |
| `STALE_REVISION` | 서버 head가 checkpoint보다 새로움. commit의 old head 불일치 | 최신 checkpoint의 장치를 사용한다(§5). 해결할 수 없으면 재구축(§7) |
| `INTEGRITY_VIOLATION` | window, receipt, grant, head 검증 실패. 서버 rollback | 중단하고 조사한다(§5, §9). 승격된 상태는 바뀌지 않는다 |
| `SIGNATURE_INVALID` | grant나 receipt 서명 불일치 | 서비스 authority 키 설정(`ClientConfig::service_key`)을 확인한다 |
| `REPLAY_CONFLICT` | 같은 id·seq·chunk에 다른 내용 | 재실행하지 않는다. 구현 불일치 가능성(`docs/PRIVATE_INDEX.md` §15)을 점검한다 |
| `BUDGET_EXCEEDED` | genesis stash overflow, window 예산 초과, nonce 한도, CKKS 큐 | genesis면 `bulk_load`를 다시 실행(새 배치)하거나 `max_stash_blocks`를 키운 새 collection |
| `LIMIT_EXCEEDED` | writeback이 `private_writeback_bytes` 초과, 결과 레코드가 `B_r` 초과 | 검색 중이면 §7, bulk load면 매니페스트를 수정한다 |
| `OUTCOME_PENDING` | prepared 상태에서 ACK | commit 결과를 먼저 확정한다(§6) |
| `CONTEXT_MISMATCH` | checkpoint가 다른 collection이나 incarnation의 것 | `state_dir`을 확인한다 |
| `UNAVAILABLE` | 일시 장애, DB 직렬화 충돌 재시도 소진 | 재시도. 반복되면 부하·경합을 점검한다 |
| `FROZEN`에 의한 거부 (`UNAVAILABLE`) | 관리자 동결 또는 export 동결 | export 종료(§10) 또는 `admin set-status --status active` |

---

## 14. 스펙과의 차이와 미해결 위험

| 항목 | 스펙 | 구현 | 이유 / 영향 |
| --- | --- | --- | --- |
| stash overflow 후 처리 | 스펙 §13.2 "안전한 상태로 정리한 뒤 오류 반환" | genesis에서만 오류. 검색 뒤 overflow는 commit하고 checkpoint에 padding 없이 저장한다(soft bound) | read 이후 거부는 결정적 replay(스펙 §13.3 5번)와 양립하지 않아 collection을 가뒀다. 대가로 로컬 checkpoint 크기가 stash 크기를 드러낸다 |
| writeback 상한 | 스펙 §18 | `private_writeback_bytes` 초과는 read 이후에 판정되어 같은 operation을 완료할 수 없다. `abandon_unresolved`가 포기하고 상한 안의 refresh 여러 개로 공개된 position을 정리한다(§7.1, §7.2). 서버의 매니페스트 검증은 최악 writeback과 이 상한의 관계를 확인하지 않는다 | 클라이언트 `private_writeback_worst_case`·`private_index_advice`로 매니페스트 작성 시 최악값 이상으로 정한다 |
| 큰 journal | — | journal JSON이 64 MiB(AEAD 한 메시지 상한)를 넘으면 32 MiB chunk로 봉인한다(`journal.rs`) | journal 파일 상한은 1 GiB(`MAX_JOURNAL_BYTES`) |
| 관리자 해제 | 스펙 §15 "끝내지 못한 index는 차단" | `recovery_required`는 recovery commit으로만 풀린다. 관리 API로 강제 `active`가 불가능하다 | 스펙과 일치. 운영 탈출구는 삭제 후 재구축뿐이다 |
| 관리자 해제 예외 | 스펙 §15 | owner 서명 abandon(§7.1)이 미해결 세션을 포기하고 collection을 `active`로 되돌린다 | owner 결정만 허용한다. 관리자 단독으로는 여전히 불가능하다 |
| 서버 prepared 단계 | 스펙 §14.2 4단계, §15: 서버가 prepared commit을 기록하고 recovery 승인이 원래 요청·ciphertext digest를 binding | 서비스는 `prepare_commit`을 부르지 않는다. grant의 `original_commit_digest`는 항상 비어 있고 §4.4의 원본 일치 검사는 실행되지 않는다. recovery가 같은 writeback을 보내는 것은 클라이언트의 결정적 replay만 보장한다(§6) | 검증 전 prepared 기록은 서명은 맞지만 잘못된 commit으로 정상 commit을 막을 수 있어, 검증을 마친 commit만 prepared로 남기는 저장소 commit 경로를 두 트랜잭션으로 나눠야 한다. commit마다 fsync가 하나 늘고 막을 상대가 owner 자신뿐이어서 도입하지 않는다. 이 차이를 악용할 수 있는 것은 owner 자신의 클라이언트뿐이다 |
| Recovery 개시 | 스펙 §15 "원래 fence가 유효하면 동일 요청 처리" | 원래 세션이 열려 있으면 prepared 재전송은 그대로 동작한다. read만 있는 경우 `sec-state`는 원래 세션 만료 후에만 Recovery를 연다(그 전에는 `LEASE_FENCED`) | 클라이언트는 TTL만큼 기다린다. lease는 read·stage마다 갱신되므로(§4.1) 마지막 진행으로부터 TTL이다 |
| nonce floor | 설계 §14(c) | 복원·외부 writer·floor 없음·실행 중 high water 감지와 durable 정지(§8). 새 writer epoch는 floor 위에서 할당되고 nonce counter는 등록별 무작위 base로 갈린다 | floor는 한 호스트의 파일이다. 다른 호스트 인스턴스끼리의 관리형 쓰기는 공유 floor 없이는 멈춘다. floor를 DB와 함께 snapshot 복원하면 감지하지 못한다(nonce 분리는 확률적 2차 방어선뿐) |
| 요청 binding·멱등성 | 스펙 §11: 일반 요청이 expected revision·policy digest를 묶고, 커밋된 요청의 정확한 재시도는 만료 뒤에도 원래 receipt | `RequestMeta`는 `write_records`·`delete_records`와 private 경로만 받는다. `delete_collection`은 `request_id`로 멱등이다(§11.3). `create_export`는 `request_id`와 요청 digest로 멱등이지만(§10) `rotate_key`와 함께 expected revision·policy digest·만료·nonce를 묶지 않는다. 비-private committed operation의 receipt는 `history_retention_ms` 뒤 GC된다(§11.2) | 보존 기간이 요청 수명보다 길게 강제되므로 만료 창 안의 재시도는 항상 receipt를 찾는다. 그 뒤의 재시도는 receipt 대신 만료 오류다. 관리 연산의 응답이 유실되면 컬렉션·export 상태를 조회해 결과를 확인한다(SECURITY_MODEL §9 "요청 binding") |
| 요청 시한 | 스펙 §18 | 요청 전체 `limits.request_timeout_ms`(기본 300초), 본문 읽기 `body_read_timeout_ms`(기본 30초), PostgreSQL `statement_timeout`·`lock_timeout`·`idle_in_transaction_session_timeout`·pool 대기 시한. 실행 중에 요청 시한으로 끊기면 `OUTCOME_PENDING`(감사 로그에도 `OUTCOME_PENDING`·`detail = "cut_off"`로 남음), DB 시한은 `UNAVAILABLE` | 저장소 transaction은 원자적이므로 끊긴 요청은 커밋됐거나 아니거나 둘 중 하나다. 클라이언트는 같은 `request_id`로 재시도해 원래 결과를 받는다. `db migrate`는 시한 없이 실행되므로 서비스 시작 전에 따로 실행한다 |
| export paging | 스펙 §19 | `paged: true` export는 서명된 매니페스트 → 쪽 → 종료로 나뉜다(§10). 한 응답 export는 `max_response_bytes`를 넘는 즉시 `LIMIT_EXCEEDED`로 끝난다(메모리는 한도 안) | 매니페스트를 먼저 서명하려고 서버가 고정된 상태를 두 번 읽는다(digest 계산, 쪽 응답) |

### 미해결 위험

1. **genesis 재시도:** prepared binding은 서버에 등록되지 않는다(§6). Genesis 세션이 만료되면 operation 행이 없으므로 재바인딩한 commit이 `REPLAY_CONFLICT` 없이 받아들여진다.
2. **종단 crash 시험 범위:** `private_crash.rs`는 HTTP 응답 유실·요청 거부와 클라이언트 재시작을 서비스 앞에서 시험한다. 서비스 프로세스 자체의 crash는 시험하지 않는다.
3. **장치 간 동기화 없음:** owner가 여러 장치에서 같은 collection을 검색하면 뒤처진 장치는 `STALE_REVISION`이다. 스펙 §13.2의 단일 checkpoint owner 원칙대로 owner 측 coordinator가 직렬화해야 한다.
4. **journal 삭제:** ACK 뒤 journal은 unlink된다. 내용은 암호화되어 있지만 디스크에서 안전하게 지워지지는 않는다.
5. **창 없는 만료 검색 뒤 head 이동:** read window가 하나도 기록되지 않은 채 만료된 Search 세션을 원본으로 한 recovery는 head가 그 세션의 baseline과 같을 때만 열린다(`logic::is_recoverable_original`). 그 사이 다른 commit으로 head가 움직였는데 클라이언트 journal에는 그 세션의 read가 남아 있다면, recovery open은 `INTEGRITY_VIOLATION`으로 거부되고 owner abandon(§7.1)까지 막힌다. 단일 checkpoint owner 원칙(위 3번)을 지키면 발생하지 않는다.
6. **유실된 abandon 응답:** 같은 서명 요청의 재전송은 처음 공개된 `revealed_windows`를 다시 돌려준다(§7.1). migration 0006 전에 소비된 abandon은 저장된 목록이 없어 빈 목록이고, 클라이언트가 서명 요청 자체를 잃으면(재전송 전 종료) 새 abandon은 이미 포기된 operation을 다시 보고하지 않는다.
