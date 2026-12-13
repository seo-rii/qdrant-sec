# ADR-0001: 수정하지 않은 Qdrant와 독립 qdrant-sec 서비스의 결합

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: compat passthrough 격리, projection 이름의 tenant 결합)
- 관련: 스펙 §5, §6, §7, §16, §24, ADR-0008

## 맥락

레거시 포크(`sec` 브랜치, v1.17.1 기반)는 492개 파일·약 48만 줄을 Qdrant 내부(REST/gRPC, collection, storage, segment, Raft)에 걸쳐 추가했다(스펙 §2).
최신 Qdrant도 `ScoreType = f32`, 평문 `RawScorer`, 점수 비교 기반 HNSW, WAL 선기록, optimizer offset 재배치, 구성요소 단위 snapshot을 유지한다(스펙 §5).
따라서 CKKS metric이나 `VectorStorage` 하나를 추가하는 방식은 강한 비공개 검색을 주지 못하고 같은 유지보수 문제를 반복한다.

## 결정

- Qdrant v1.20.2(`23065a0`)를 **소스 수정 없이** 사용한다. 공식 릴리스 바이너리를 checksum과 commit으로 고정한다(`deploy/lock.toml` `[qdrant]`, `tools/dev/qdrant.sh`).
- Qdrant는 공개 REST API로만 호출한다. projection은 `sec-qdrant-adapter`(`QdrantClient`, `ProjectionBuilder`)가, compat passthrough 전달은 `sec-service`의 `compat::Upstream`이 담당한다.
- 보안 컬렉션의 원본(암호문·정책·revision·ORAM bucket·session·operation)은 qdrant-sec가 소유하는 PostgreSQL이다(ADR-0002).
- Qdrant에는 `managed_payload`의 허용된 공개 projection만 immutable generation 단위로 보내고(`ProjectionTarget::validate`), 활성 generation 포인터는 보안 DB에 둔다. 다른 프로파일은 Qdrant를 쓰지 않는다.
- projection 이름은 `secp_<tenant tag>_<collection uuid>_g<n>`이다(ADR-0008). compat 계층은 `secp_` 접두어 컬렉션을 항상 거부한다.
- 일반(비보안) Qdrant 컬렉션의 중계(`[compat] passthrough`)는 **기본 꺼짐**이다. 켜면 컬렉션 이름을 호출자 tenant의 namespace `t<16 hex>_<name>`으로 바꾸고, 본문의 컬렉션 참조·목록·오류 본문까지 다시 쓴다(`crates/sec-service/src/compat.rs`). 중계는 allowlist 라우트만 하며 호출자의 token은 Qdrant로 보내지 않는다.

## 결과

- upstream 업데이트 파급이 공개 API 계약으로 제한된다. 호환 시험은 외부 Qdrant 프로세스를 대상으로 한다(`crates/sec-qdrant-adapter/tests/qdrant_live.rs`, `crates/sec-service/tests/managed_qdrant.rs`, `compat_proxy.rs`).
- PostgreSQL·서비스 운영 비용이 생긴다. 단일 바이너리가 필수라면 스펙 §24의 fork 대안을 별도 ADR로 다시 검토한다.
- private ANN은 Qdrant HNSW·샤딩을 사용하지 않는다(클라이언트 HNSW + Path ORAM, ADR-0004).
- passthrough로 만든 평문 컬렉션은 tenant 분리 외에는 서비스가 보호하지 않는다. Qdrant에 직접 만든(접두어 없는) 컬렉션은 compat 경로로 보이지 않는다.
