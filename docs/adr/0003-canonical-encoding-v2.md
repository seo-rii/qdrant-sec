# ADR-0003: v2 canonical encoding과 레거시 바이트 보존

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: alpha 중 형식 변경 기록, 노트 경로)
- 관련: 스펙 §10, §20, §25

## 맥락

레거시 포크에는 같은 목적의 메시지에 서로 다른 framing이 공존한다(문자열 길이 u32/u64, list count u32/u64, domain prefix 유무, base64 문자열 서명 등; `docs/legacy/01-legacy-encodings.md` §0).

## 결정

- v2의 모든 서명·digest·AAD 입력은 하나의 문법(`sec_protocol::canonical`)으로 만든다: `u32be` 길이의 domain tag, `u32be` 길이의 bytes/str, 고정 폭 big-endian 정수, `0/1` bool·option tag, 원시 32바이트 digest.
- v2 domain은 모두 `qdrant-sec/v2/` 접두어를 가지며 `sec_protocol::domains`에만 정의한다(`domains::ALL` 중복 시험).
- 레거시 test vector(`testdata/legacy/*.json`, 레거시 저장소의 9개 `docs/*.json`과 `lib/crypto/testdata/private_oram_activation_authority_v1.json`의 바이트 동일 사본)는 `sec_crypto::legacy`가 바이트 단위로 재현한다(`crates/sec-crypto/tests/legacy_vectors.rs`가 검사). 이 코드는 migration 전용이다. `sec-crypto`의 `legacy` 기능 뒤에 있고 `sec-migrate`만 켜므로 serving 바이너리에는 링크되지 않는다(CI가 `cargo tree`로 확인). 레거시 봉인·wrap 경로처럼 vector 재현에만 쓰는 코드는 `legacy-vectors` 기능에만 있다(`cargo test -p sec-crypto --test legacy_vectors`).
- v2 메시지 자체의 고정 bytes는 `crates/sec-protocol/testdata/v2-vectors.json`으로 고정한다(`crates/sec-protocol/tests/vectors.rs`, 재생성은 `SEC_REGENERATE_VECTORS=1`). record 서명·write/delete body digest·manifest/state head/private commit 서명 메시지와 migration certificate digest도 고정한다. Rust 구현을 쓰지 않는 독립 구현 `tools/check-v2-vectors.py`(표준 라이브러리만, Ed25519는 `cryptography`가 있을 때)가 같은 값을 다시 계산한다.

## 결과

- 출시 후의 바이너리 메시지 형식 변경은 새 domain 또는 schema version과 구버전 reader·이전 절차를 함께 요구한다. 의미가 바뀐 메시지는 domain에 버전을 붙였다(`ckks-query/2`, `projection-point/2`). 관리형 envelope은 AAD version 3(tenant 결합)으로 쓰고 version 2는 열기만 한다(ADR-0008).
- 2.0.0-alpha.1 출시 전에는 같은 domain의 `PRIVATE_OPEN`·`PRIVATE_ABANDON` 메시지 끝에 `u64 expires_at_unix_ms`를 추가하고 vector를 다시 만들었다(ADR-0009). 이전 형식을 쓰는 배포가 없어 구버전 reader를 두지 않았다. 이 예외는 alpha 이전에만 허용한다.
