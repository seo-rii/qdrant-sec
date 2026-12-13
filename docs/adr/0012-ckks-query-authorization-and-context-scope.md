# ADR-0012: CKKS 질의 서명 v2와 context의 tenant 한정

- 상태: 채택 (2026-12-13)
- 관련: 스펙 §4.2, §12.3, ADR-0005, `docs/SECURITY_MODEL.md` §2.6

## 맥락

`trusted_ckks`의 worker는 점수를 평문으로 복호한다(ADR-0005). 리뷰에서 두 문제가 확인됐다.

- 첫 질의 서명(`ckks-query`)은 filter와 `with_public`, 만료를 묶지 않아, 가로챈 owner 서명 질의를 다른 filter로 몇 번이든 다시 보낼 수 있었다(medium).
- 단위 벡터 `e_i`로 질의하면 점수가 곧 레코드 벡터의 i번째 성분이다. 같은 worker 키(context)를 쓰는 컬렉션에 쓰기·검색 권한이 있는 호출자는 다른 컬렉션(다른 tenant 포함)의 암호문을 자기 컬렉션에 ingest해 복원할 수 있었다(medium, API 수준 복호 oracle).

## 결정

- 질의 서명을 `CKKS_QUERY/2`(`qdrant-sec/v2/ckks-query/2`)로 올린다. 메시지는 tenant, collection, incarnation, request_id, context digest, 암호문 digest, 선택적 revision, 결과 수(`limit`), public filter digest(`PUBLIC_FILTER`), `with_public`, `expires_at_unix_ms`를 묶는다(`crates/sec-protocol/src/wire.rs` `ckks_query_signing_message`).
- 서명된 질의는 만료(+ skew)까지 `(tenant, collection, request_id)`당 한 번만 받는다(`crates/sec-service/src/commands/search.rs`, 인스턴스 메모리의 replay 캐시, 상한 `limits.max_replay_entries`, tenant별 `limits.max_replay_entries_per_tenant`).
- context(= worker 키)를 tenant에 한정할 수 있게 한다: `[[ckks.contexts]] tenants = [...]`. 범위 밖 tenant의 모든 CKKS 요청(생성·ingest·검색·공개 재료 조회)은 `CONTEXT_MISMATCH`이고 capabilities에도 보이지 않는다(`crates/sec-service/src/config.rs` `CkksContextConfig`, `ckks.rs`).
- 평문/암호문 질의 모드의 상호 배타화는 택하지 않았다. 암호문 질의도 평문 점수를 받으므로 oracle을 닫지 못한다.
- (후속 리뷰) `client_ckks_storage`는 서비스 context(worker 키)를 쓸 수 없다. 그 context의 암호문은 운영자가 복호할 수 있고 위 oracle로 다른 컬렉션에 옮겨 복원될 수 있기 때문이다. 매니페스트의 context digest가 설정된 서비스 context와 같으면 생성을 `CONTEXT_MISMATCH`로 거부하고, SDK는 owner가 만든 `ClientCkksContext`로만 이 프로파일의 매니페스트·레코드를 만든다(`crates/sec-policy/src/checks.rs` `check_client_ckks_context`, `docs/SECURITY_MODEL.md` §2.3).

## 결과

- 가로챈 서명 질의는 다른 filter·`with_public`·결과 수로 쓸 수 없고 만료 뒤에는 쓸 수 없다. replay 캐시는 인스턴스별이므로 여러 인스턴스가 있으면 같은 서명 질의를 인스턴스 수만큼 받을 수 있다(`docs/SECURITY_MODEL.md` §4).
- tenant 범위 밖의 oracle은 막힌다. **같은 tenant 안의 oracle과 `tenants`가 없는(공유) context의 oracle은 남는다.** 컬렉션별 키와 질의 횟수 정책은 미구현이다(`docs/SECURITY_MODEL.md` §2.6, §9).
- 시험: `crates/sec-service/tests/routes_mem.rs` `tenant_scoped_ckks_context_is_refused_to_other_tenants`, `crates/sec-protocol/testdata/v2-vectors.json`(CKKS_QUERY/2 vector), `crates/sec-policy/tests/rules.rs` `ckks_query_signature_binds_request`.
