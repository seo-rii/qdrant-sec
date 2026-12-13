# ADR-0007: 관리형 AEAD nonce의 durable writer epoch와 복원 후 새 incarnation

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: tenant 결합, 실행 중 rollback·외부 writer 감지, 다중 인스턴스 제한)
- 관련: 스펙 §4.4, §17, §19, 설계 문서 §14, ADR-0008

## 결정

- 관리형 AEAD nonce = `writer_epoch(u32be) || counter(u64be)`(`crates/sec-crypto/src/nonce.rs`). writer_epoch는 DB에서 `(key_id, key_epoch)`별로 단조 할당되고(`nonce_writers`, `nonce_usage`), counter 범위는 예약(`nonce_ranges`, 기본 `limits.nonce_lease_size` = 4096) 후에만 사용한다. 하위 키는 `HKDF(master; ManagedAead{writer_epoch}, collection, incarnation, key_id, key_epoch)`에 tenant를 결합한 것이다(`KdfContext::with_tenant`, envelope v3, ADR-0008).
- (key_id, key_epoch)별 사용량 한도(기본 `2^32`)를 DB에서 집계한다. 넘으면 `BUDGET_EXCEEDED`.
- DB 복원은 writer·사용량 표를 되돌리므로 복원 후에는 새 incarnation을 만든 뒤에만 암호화를 재개한다. 서비스는 DB 밖 append-only floor 파일(`nonce_floor_path`, 관리형 키가 있으면 `dev_mode`가 아닌 한 필수)로 복원을 감지한다(`crates/sec-service/src/nonce_floor.rs`). 감지되면 관리형 쓰기는 `RECOVERY_REQUIRED`이고 `qdrant-sec admin reincarnate`가 새 collection·incarnation으로 옮긴다.
- 실행 중에도 감지한다(`crates/sec-service/src/keyring.rs` `WriterState`): 다음 lease 시작이 이 프로세스가 받은 범위의 끝(`high_water`)보다 작으면 실행 중 rollback이고, 등록 시 DB에서 새로 받은 writer epoch가 floor 최대값 + 1보다 크면 floor가 보지 못한 writer가 있었다는 뜻이다(floor에 그 키의 기록이 없으면 둘 다 검사하지 않는다). 둘 다 그 키를 restored로 표시한다.
- 감지 상태는 `GET /readyz`의 `managed_writes`로 보인다(관리형 키가 있을 때만). `ready`는 바꾸지 않는다. 다른 프로파일은 계속 동작하기 때문이다.

## 결과

- 재시작·다중 프로세스에서 같은 `(writer_epoch, counter)`가 나오지 않는다. 숫자만 바꾸고 같은 키·nonce를 쓰는 회전은 허용하지 않는다.
- floor는 인스턴스 로컬 파일이다. 여러 인스턴스가 관리형 쓰기를 하려면 floor 파일을 공유하거나 인스턴스마다 관리형 키 epoch를 나눠야 한다. 그렇지 않으면 다른 인스턴스의 writer가 외부 writer로 감지되어 관리형 쓰기가 멈춘다. 두 인스턴스가 모두 빈 floor에서 시작한 경우는 감지하지 못한다(`docs/SECURITY_MODEL.md` §8.2, `docs/RECOVERY.md` §8, §14).
