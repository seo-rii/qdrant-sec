# ADR-0008: tenant를 묶은 식별자 (전역 collection id, projection·point·envelope의 tenant 결합)

- 상태: 채택 (2026-12-13)
- 관련: 스펙 §10, §11, §16, §17, ADR-0001, ADR-0007

## 맥락

첫 구현은 DB row key에 `(tenant_id, collection_id)`를 넣었지만, tenant 밖으로 나가는 이름과 암호 binding은 collection id만 썼다.
리뷰에서 다음 경로가 확인됐다(high).

- 다른 tenant가 이미 쓰는 collection id로 컬렉션을 만들거나 import할 수 있었다.
- Qdrant projection 이름(`secp_<uuid>_g<n>`)과 point id가 collection id에서만 유도되어, 같은 id를 가진 두 tenant의 projection이 Qdrant에서 같은 컬렉션·point를 가리켰다.
- 관리형 envelope의 AAD와 하위 키에 tenant가 없어, 같은 collection id로 옮긴 암호문이 다른 tenant 아래에서 열릴 수 있었다.
- compat passthrough가 평문 Qdrant 컬렉션 이름을 그대로 전달해, 어떤 tenant든 다른 tenant의 평문 컬렉션을 나열·읽기·쓰기·삭제할 수 있었다.

## 결정

- **collection id는 tenant를 가로질러 전역 유일**이다. PostgreSQL은 `collections_global_id` unique index(`crates/sec-state/migrations/0002_hardening.sql`, 삭제된 컬렉션 포함), MemStore는 같은 검사를 한다. 다른 tenant가 쓰는 id로 만들거나 import하면 `ALREADY_EXISTS`다.
- **projection 이름**은 `secp_<tenant tag>_<collection uuid simple>_g<generation>`이고 tenant tag는 `SHA256(canonical(PROJECTION_NAME; tenant))`의 앞 8바이트(16 hex)다(`crates/sec-qdrant-adapter/src/projection.rs` `tenant_tag`).
- **point id**는 `UUIDv8(SHA256(canonical(PROJECTION_POINT/2; tenant, collection, incarnation, logical_id))[..16])`이다. 의미가 바뀌었으므로 domain을 `projection-point/2`로 올렸다.
- **관리형 envelope v3**: AAD에 `tenant_id`를 넣고(`ENVELOPE_AAD` version 3), 하위 키도 `KdfContext::with_tenant`로 tenant를 묶는다(`crates/sec-crypto/src/envelope.rs`, `kdf.rs`, `crates/sec-service/src/keyring.rs`). 열 때 v3는 요청 tenant와 같아야 한다. tenant 결합 전에 쓰인 v2 관리형 envelope은 읽기만 허용하고 새 seal은 항상 v3다. 클라이언트 키 envelope과 ORAM bucket은 v2 그대로다(클라이언트 키 자체가 owner별이다).
- **compat passthrough namespace**: 평문 컬렉션 이름 `n`은 Qdrant에서 `t<tag>_n`이고 tag는 `SHA256(canonical(COMPAT_NAMESPACE; tenant))`의 앞 8바이트다(`crates/sec-service/src/compat.rs` `tenant_namespace`). 경로·본문의 컬렉션 참조·목록·오류 본문을 모두 바꾼다. passthrough는 기본 꺼짐이다(ADR-0001).

## 대안

- tenant별 collection id 공간(복합 키)만 두고 tenant tag로 외부 이름을 구분하는 방식: 이름 충돌은 막지만, 같은 id를 가진 두 컬렉션이 서명·AAD·로그·운영 도구에서 혼동될 여지가 남는다. 전역 유일성과 tenant tag를 함께 둔다(방어를 겹친다).
- 컬렉션마다 별도 Qdrant API 키: Qdrant v1.20.2의 공개 API만으로는 컬렉션 단위 격리를 운영 부담 없이 만들 수 없다.

## 결과

- 시험: conformance `collection_ids_are_global`(MemStore·PostgreSQL), `crates/sec-qdrant-adapter/tests/qdrant_live.rs` `tenants_and_collections_are_isolated`, `crates/sec-crypto/src/envelope.rs` `tenant_bound_v3_roundtrip_and_isolation`, `crates/sec-service/src/compat.rs` `namespaces_are_per_tenant_and_never_reserved`, `crates/sec-service/tests/compat_proxy.rs`.
- 다른 tenant의 id로 만들기를 시도하면 그 id가 쓰이고 있다는 사실(존재)만 드러난다(`docs/SECURITY_MODEL.md` §3.4).
- tenant 결합 이전 형식의 projection 이름·point id를 읽는 코드는 없다(Qdrant projection은 원본이 아니라 DB에서 다시 만드는 파생 데이터다).
