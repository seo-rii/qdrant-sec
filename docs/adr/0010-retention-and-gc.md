# ADR-0010: 이력 보존 계약과 GC

- 상태: 채택 (2026-12-13)
- 관련: 스펙 §14, §15, §18, §20, ADR-0002, ADR-0009, `docs/RECOVERY.md` §11.1·§11.2

## 맥락

첫 구현은 record·bucket 버전 GC 함수만 있고 호출자가 없었다. 2차 게이트(N1)에서 read lease 행이 해제 뒤에도 `released=true`로 남아 `load_leases`가 검색 수에 비례해 느려지고, outbox·read window·세션·operation도 끝없이 늘어나는 것이 확인됐다.
반대로 GC가 지나치면 계약을 깬다: 스펙 §15는 committed 요청의 정확한 재시도가 만료 뒤에도 receipt를 받아야 하고, receipt는 ACK 뒤에도 incarnation 수명 동안 남아야 한다고 정한다. 1차 GC 구현은 ACK된 private commit operation을 지워 ACK 응답을 잃은 클라이언트가 `recover()`에서 영구히 막혔다(GC-1).

## 결정

- 서비스는 두 백그라운드 작업을 돌린다(`crates/sec-service/src/sweeper.rs`): 세션 만료 sweeper(`sessions.sweep_interval_ms`)와 GC(`sessions.gc_interval_ms`, `gc_collection`·`gc_all`). 한 컬렉션만 즉시 처리하려면 `qdrant-sec admin gc`를 쓴다.
- **버전 GC**: record·bucket 버전은 수평선 `min(head, acked access revision, live lease, open 또는 unresolved 세션의 baseline)` 아래만 지운다(`logic::bucket_horizon`, `record_horizon`).
- **owner version 표시**(`record_owner_marks`, `0005_grant_expiry_owner_marks.sql`): `client_ckks_storage` 논리 ID별 최고 owner record version은 버전 GC와 이력 GC가 지우지 않는다. 지우면 삭제된 ID에 옛 owner 서명 레코드를 다시 쓸 수 있게 된다(SECURITY_MODEL §2.3). 컬렉션 purge 때만 지운다. 크기는 컬렉션에 쓰인 서로 다른 논리 ID 수에 비례한다.
- **read lease**: 해제·export 종료·동결 해제 때 행을 삭제한다. 만료된 lease는 GC가 지운다. `load_leases`는 만료되지 않은 lease만 읽는다(`read_leases_expiry` index, `0003_retention.sql`).
- **이력 GC**(`StateStore::gc_history`): 기준은 `sessions.history_retention_ms`(기본 7일).
  - private 세션 그룹(원본 + Recovery)과 그 window·staged bucket: 열린 세션이 없고, 모두 기한보다 오래됐고, 원본을 Recovery open이 더 이상 가리킬 수 없을 때만 지운다(`logic::collectable_sessions`, `is_recoverable_original`).
  - operation: `aborted`이거나 세션이 없는 비-private committed operation만 지운다(`logic::operation_collectable`). `prepared` operation과 committed private operation(`private_bulk_load`·`private_commit`·`private_recover`)의 receipt와 request digest는 ACK 여부와 무관하게 incarnation 수명 동안 남긴다.
  - 끝난 export, 최신 하나를 뺀 `dropped` projection generation, 수락 창이 끝난 뒤 보존 기간이 지난 owner 요청 기록(ADR-0009).
- **outbox GC**(`gc_outbox`): `done` 행을 `sessions.outbox_retention_ms`(기본 1시간) 뒤 지운다.
- **쪽 단위 실행**: PostgreSQL은 한 트랜잭션에서 종류별로 `StoreConfig::history_gc_page`(기본 1000)행만 지우고 head lock을 놓는다. 버전 GC는 head lock 아래에서 수평선과 floor만 정하고, 삭제는 lock 없이 `StoreConfig::version_gc_page`(기본 1000)개의 새 버전씩 진행하며, 끝난 pass의 floor(`record_gc_done`·`bucket_gc_done`, `0004_lifecycle.sql`) 뒤에 쓰인 버전만 index로 찾는다.
- **삭제된 컬렉션**: 삭제가 claim한 projection generation을 GC가 다시 drop하고, 모두 `dropped`이며 삭제 뒤 `history_retention_ms`가 지나면 컬렉션의 행을 쪽 단위로 purge한다(`purge_deleted_collection`). `collections`·`collection_heads` 행은 tombstone으로 남는다(RECOVERY.md §11.3).
- **패배한 projection build**: active보다 작은 `building`/`ready` generation은 retired처럼 drop 대상이다(`logic::droppable`).
- **만료 시계**: 만료·보존 판단의 `now`는 서비스에서 DB 시계 + `policy.max_clock_skew_ms`로 제한한다(`StoreConfig::max_clock_ahead_ms`, RECOVERY.md §11.4).
- **설정 하한**: `Config::validate`는 `history_retention_ms ≥ max_request_ttl_ms + 2·max_clock_skew_ms + max_session_ttl_ms`를 요구한다. 아직 실행될 수 있는 요청의 정확한 재시도는 항상 receipt를 찾는다.
- 클라이언트도 방어한다: receipt를 검증하고 checkpoint를 승격한 뒤의 ACK가 `NOT_FOUND`이면 journal을 지운다(`crates/sec-private-index/src/client.rs` `finish_after_receipt`).

## 결과

- 시험: conformance `history_is_collected_after_retention`, `history_gc_pages_through_a_backlog`, `owner_requests_are_single_use`, `read_lease_lifecycle`(MemStore·PostgreSQL), `crates/sec-private-index/tests/durability.rs` `lost_ack_response_then_collected_operation_completes_recovery`.
- 지운 관리형 operation과 같은 request_id의 재시도는 멱등 결과 대신 새 요청으로 처리되지만, 그때는 요청 자체가 만료되어 거부된다.
- committed private operation은 private commit(검색 writeback 포함) 수에 비례해 늘어난다. 이를 줄이려면 스펙이 말하는 클라이언트 durable watermark 기반 GC가 필요하다(미구현). tenant별 보존 operation 수의 상한은 `[quotas]`가 둔다(`docs/OPERATIONS.md` §8.1).
- 시험(추가): conformance `delete_lifecycle_and_purge`, `losing_builds_are_droppable`, `sec-state/tests/gc_equivalence.rs`(Mem 대 PG 무작위 이력), `pg_locking.rs` `version_gc_is_paged`.
- GC 규칙은 Rust(`logic.rs`, MemStore)와 SQL(PgStore) 두 곳에 있다. 같은 결과는 conformance 사례와 무작위 이력 비교 시험으로만 보장된다.
