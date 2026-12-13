# ADR-0007: 관리형 AEAD nonce의 durable writer epoch와 복원 후 새 incarnation

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: tenant 결합, 실행 중 rollback·외부 writer 감지, 다중 인스턴스 제한), 갱신 (2026-12-13: fail-closed floor, 정지 기록, floor 위 할당, 무작위 counter base, `nonce-anchor`)
- 관련: 스펙 §4.4, §17, §19, 설계 문서 §14, ADR-0008, `docs/RECOVERY.md` §8·§9, `docs/SECURITY_MODEL.md` §8

## 결정

- 관리형 AEAD nonce = `writer_epoch(u32be) || counter(u64be)`. 하위 키는 `HKDF(master; ManagedAead{writer_epoch}, collection, incarnation, key_id, key_epoch)`에 tenant를 결합한 것이다(`KdfContext::with_tenant`, envelope v3, ADR-0008). 서비스의 관리형 열기 경로는 v3만 받는다(`SealedEnvelope::from_wire_tenant`). tenant 없는 v2 참조 모델 `ManagedAead`는 시험 전용이다.
- writer epoch는 프로세스가 그 키를 **처음 봉인할 때** 등록한다(lazy). 봉인하지 않는 관리 명령은 등록하지 않는다(`ServiceBuilder::without_managed_writes`).
- 등록은 `StateStore::register_writer_above(key_id, key_epoch, floor_max)`다. DB가 `max(DB 최대값, floor 최대값) + 1`을 원자적으로 할당한다. counter는 `reserve_nonces`로 예약한 범위에서만 쓰고, 실제 nonce의 counter는 예약한 값에 등록마다 새로 뽑은 64비트 무작위 base를 더한 값(mod 2^64)이다.
- DB 밖 append-only floor 파일(`nonce_floor_path`, 관리형 키가 있으면 `dev_mode`가 아닌 한 필수, `crates/sec-service/src/nonce_floor.rs`)이 `intent`·`intent_failed`·`writer`·`suspend`·`incarnation`·`anchor` 줄을 기록한다. 아무것도 등록하지 않은(실패·취소된) 등록은 `intent_failed`로 자기 intent를 해소하므로 `foreign` 판정의 여유가 실패할 때마다 늘지 않는다. 검사는 DB 최대값 → floor 스냅샷 → DB 최대값 순서로 읽어 판정하므로 동시 등록을 이상으로 오인하지 않는다.
  - `restore`(DB < floor), `foreign`(DB > floor + 해소되지 않은 intent), `unanchored`(floor에 기록이 없는데 DB에 writer가 있음), `rollback_under_process`(실행 중 범위 역행)는 그 키를 정지시키고 `suspend` 줄로 기록한다. 정지는 재시작으로 풀리지 않는다(fail closed). floor 파일을 열 수 없거나 손상되면 관리형 봉인은 `UNAVAILABLE`이다.
  - 해제는 둘 중 하나다. `admin reincarnate`는 추측할 수 없는 새 collection·incarnation id를 만들고 floor에 기록한다. 그 incarnation은 **다음 정지 전까지만** 봉인할 수 있다(영구 면제가 아니다). `admin nonce-anchor --acknowledge-suspension`은 floor·DB 위의 writer epoch를 등록한 뒤 운영자 승인(`anchor`)을 기록한다.
  - 실행 중인 서비스는 봉인 결정 전마다 floor를 이어 읽으므로 관리 명령의 결과가 재시작 없이 반영된다.
- (key_id, key_epoch)별 사용량 한도(기본 `2^32`)를 DB에서 집계한다. 넘으면 `BUDGET_EXCEEDED`. 이 한도는 같은 key id를 쓰는 모든 tenant가 공유한다(다중 tenant는 key id를 나눈다).
- 감지 상태는 `GET /readyz`의 `managed_writes`로 보인다. `ready`는 바꾸지 않는다.

## 결과

- floor가 남아 있는 한 DB를 몇 번, 어떤 백업으로 복원해도 floor가 기록한 writer epoch는 다시 발급되지 않는다. 같은 `(하위 키, nonce)`는 나오지 않는다.
- floor가 보지 못하는 경우(floor와 DB를 같은 snapshot으로 함께 복원, 또는 floor를 잃은 뒤 `unanchored`·`foreign` 정지를 승인)에는 같은 writer epoch가 다시 발급될 수 있다. 그때 nonce 분리는 무작위 counter base뿐이며 충돌 확률은 두 등록의 봉인 수 n1, n2에 대해 약 (n1 + n2) / 2^64다. 이 경우에는 `reincarnate`가 권장 절차다.
- floor는 인스턴스 로컬 파일이다. 여러 인스턴스가 관리형 쓰기를 하려면 floor 파일을 공유하거나 키 epoch를 나눠야 하며, 그렇지 않으면 `foreign`으로 정지한다(안전 쪽 실패).
- envelope·wire·DB schema는 바뀌지 않았다. nonce 배치도 그대로이고 counter 값만 무작위 base만큼 옮겨진다.
