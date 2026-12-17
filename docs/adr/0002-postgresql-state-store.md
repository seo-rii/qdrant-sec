# ADR-0002: PostgreSQL 18을 초기 상태 저장소로 고정

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: 재시도 소진 오류, migration 규칙)
- 관련: 스펙 §14, §15, §19, ADR-0010

## 결정

- 상태 저장은 PostgreSQL 18 계열(개발·CI 검증 18.7, 이미지 digest는 `deploy/lock.toml` `[postgres]`)로 고정하고, ORAM bucket ciphertext도 초기에는 같은 DB(`bucket_versions`)에 둔다.
- 모든 store 호출은 짧은 `SERIALIZABLE` 트랜잭션 하나다(`crates/sec-state/src/pg/mod.rs`). head 전이는 head row lock + 조건부 update로 판단하고, 직렬화 실패·deadlock(40001/40P01)과 허용 목록의 unique 경합만 `StoreConfig::max_tx_retries`(기본 16)회까지 재시도한다. 재시도는 외부 암호 연산을 다시 실행하지 않는다. 재시도를 다 쓰면 `UNAVAILABLE`이다(`INTERNAL`이 아님). backoff 동안에는 연결을 pool에 돌려준다. 잠금 순서는 항상 `collections` 행 → `collection_heads` 행이다(만료 처리 포함).
- `StateStore` trait에 PostgreSQL 구현(`PgStore`)과 메모리 구현(`MemStore`)을 두고 같은 conformance 시험(`crates/sec-state/src/conformance`)을 통과시킨다. MemStore는 개발·시험 전용이며 서비스는 `dev_mode` 없이 거부한다. conformance 모듈은 기본 꺼진 `conformance` feature로, 시험의 `[dev-dependencies]`에서만 켠다.
- schema는 `crates/sec-state/migrations/NNNN_*.sql`을 순서대로 적용하고 `schema_migrations`에 checksum을 기록한다(`pg/migrate.rs`). 적용된 파일은 바꾸지 않고 변경은 새 파일로 추가한다(현재 0001–0004). 바이너리가 모르는 더 새로운 버전이 기록된 DB는 거부한다(되돌린 바이너리가 새 스키마에 쓰지 않도록).
- DB에는 private 키·position map·stash·checkpoint 본문을 넣지 않고 checkpoint commitment만 둔다.

## 결과

- Qdrant Raft를 수정해 분산 트랜잭션을 운영하는 부담이 없어진다. 대신 PostgreSQL 백업·HA 운영이 필요하다.
- PostgreSQL 트랜잭션은 악의적 저장소의 rollback이나 서명 위조를 막지 않는다. 최신성은 클라이언트 checkpoint와 owner 기준점이 판단한다. 관리형 프로파일의 DB 복원은 nonce floor가 감지한다(ADR-0007).
- 이력 테이블의 증가는 보존 계약과 GC로 제한한다(ADR-0010).
- HA(동기 복제·failover)는 스펙 §19의 시험을 통과하기 전까지 지원 표에 넣지 않는다.
