# ADR-0005: 실제 OpenFHE worker와 결합된 복호 권한

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: 질의 서명 v2와 재사용 차단, context의 tenant 한정)
- 관련: 스펙 §4.2, §12, ADR-0012

## 맥락

레거시 저장소에는 실제 OpenFHE bridge가 없었고(`docs/legacy/03-ckks.md` §0), 시험은 shell fake로만 수행됐다. bridge는 비밀 키를 out-of-band로 보유한 사실상의 복호 oracle이었다.

## 결정

- `workers/openfhe-ckks`에 OpenFHE v1.6.1(`b59e1f2`) 기반 C++ worker를 둔다. 키는 worker의 `keygen`이 만들고 worker가 시작 시 `--key-dir`에서 읽는다. 서비스 프로세스는 CKKS 비밀 키를 보지 않는다.
- worker 명령에는 임의 ciphertext 복호 **명령**이 없다. `ScoreBatch`는 plan(operation id·query digest·context digest·기대 개수·metric)에 대해 내적 점수(선택적으로 one-hot mask 후)를 평문으로 반환한다. worker가 실제로 검사하는 것은 context digest·query digest·기대 개수·metric·암호문 신선도이고, operation id·revision·owner 질의 서명은 검사하지 않는다(서명은 `sec-policy`가 검증).
- 최초 trusted CKKS 검색은 pinned revision 전체 스캔이다. ANN은 별도 품질·누출·비용 기준을 통과한 뒤 추가한다.
- 실제 backend와 fake backend는 `real_backend` 표식으로 구분하고, 정책 계층(`crates/sec-policy/src/checks.rs`)이 `allow_fake_ckks` 없이는 fake 결과를 거부한다. 서비스 설정 `ckks.allow_fake`는 `dev_mode = true`에서만 허용된다.
- 서비스는 worker 실행 파일의 SHA-256(hex, `ckks.worker_sha256`)을 spawn마다 검사하고, 교체 worker의 context digest가 처음 고정한 값과 같아야 요청을 보낸다(`crates/sec-ckks/src/pool.rs`).
- 암호문 질의의 owner 서명은 `CKKS_QUERY/2`로 filter digest·`with_public`·결과 수·만료를 묶고, request id당 한 번만 받는다(ADR-0012).

## 결과

- 신뢰 worker의 메모리에는 평문 점수가 존재한다(`trusted_ckks` 계약). private 프로파일은 이 worker를 만들거나 호출할 수 없다.
- **이 결정은 복호 oracle을 없애지 않는다.** worker 키는 context마다 하나이고 점수는 평문이므로, 단위 벡터 `e_i`를 질의(평문 질의 또는 공개 키로 만든 `Enc(e_i)`)로 쓰면 점수가 곧 레코드 벡터의 i번째 성분이다. 서비스·운영자뿐 아니라, 같은 context를 쓰는 컬렉션에 `write_data`+`search` 권한이 있는 API 호출자도 다른 컬렉션에서 얻은 암호문을 자기 컬렉션에 ingest해 복원할 수 있다(SECURITY_MODEL §2.6).
- 완화로 `[[ckks.contexts]] tenants = [...]`를 두어 context(=worker 키)를 tenant에 한정한다. 범위 밖 tenant의 모든 CKKS 요청은 `CONTEXT_MISMATCH`다. 같은 tenant 안의 oracle과 컬렉션별 키는 남은 과제다. 평문/암호문 질의 모드의 상호 배타화는 암호문 질의도 평문 점수를 받으므로 oracle을 닫지 못해 택하지 않았다.
