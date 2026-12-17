# ADR-0006: gRPC v1 메시지는 REST DTO JSON을 담는 envelope

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: frame 한도 오류, 본문 전 admission, 비용 재평가)
- 관련: 스펙 §11

## 결정

`qdrant_sec.v1.SecService`의 각 RPC는 REST route와 1:1이며 `JsonRequest{path, body}`/`JsonResponse{body}`로 REST와 동일한 DTO JSON을 전달한다.
같은 serde 검증(`deny_unknown_fields`), 같은 canonical request digest, 같은 command handler·권한·오류 코드를 공유하는 것이 목적이다.

## 결과

- 두 transport의 의미 차이가 구조적으로 생기지 않는다(`crates/sec-service/tests/grpc_parity.rs` `rest_and_grpc_are_equivalent`).
- frame 크기 한도는 `limits.max_request_bytes`에 path map용 작은 여유(`ENVELOPE_ALLOWANCE`)를 더한 값이다. 넘는 frame은 tonic이 `OUT_OF_RANGE`로 거부하고 서비스가 `x-sec-error-code: LIMIT_EXCEEDED`를 붙인다(`crates/sec-service/src/grpc.rs` `tag_out_of_range`).
- admission은 tonic이 메시지를 읽기 전에 HTTP 계층(`grpc.rs` `AdmissionLayer`)에서 REST와 같은 순서로 한다: 전역 permit → bearer 인증(`authorization` header) → tenant permit → route 한도 + `ENVELOPE_ALLOWANCE` + gRPC prefix 5바이트까지 `body_read_timeout_ms` 안에서 본문 읽기. 인증 실패·한도 초과·정체한 본문은 나머지 본문을 읽지 않고 답한다(`tests/transport_limits.rs` `grpc_unauthenticated_frame_is_refused_before_its_body`, `grpc_oversized_or_stalled_bodies_are_refused_and_free_permits`). 연결당 HTTP/2 stream 수는 `limits.grpc_max_concurrent_streams`(기본 64), keepalive ping은 30초(20초 응답 제한)다.
- 응답 encode 한도는 gRPC frame 길이 prefix의 최대값(`u32::MAX`)이다. 실제 응답 크기는 command 계층이 매니페스트 `max_response_bytes`로 먼저 제한하므로 별도 한도를 두지 않는다.
- 강타입 protobuf 메시지는 스키마 생성기와 함께 후속(R4)에서 검토한다.

## 알려진 비용 (2026-12-13 재평가)

- gRPC 사용자는 타입 있는 스키마·코드 생성을 얻지 못한다. path map과 JSON 본문을 손으로 만들어야 하고, 바이너리 필드는 JSON 안 base64로 한 번 더 감싸진다.
- 1차 gRPC 클라이언트는 없다. `sec-client`·`sec-client-py`는 REST만 쓴다.
- RPC 이름과 REST route 이름이 일부 다르다(`StagePrivateBuckets`↔`PrivateStage`, `AdvancedQuery`↔`Advanced`, `GetCkksPublic`↔`CkksPublic`). 대응표는 `grpc.rs` `RPC_ROUTES` 하나다.
- 두 번째 listener는 인증·한도·시한을 REST와 같은 함수(`api::authenticate`, `rest::read_body`, `AppState::admit_*`)로 공유하므로 보안 표면이 따로 갈라지지는 않는다. `listen.grpc`를 설정하지 않으면 gRPC listener는 열리지 않는다.
- 결정 유지: REST와 의미가 구조적으로 같다는 이점이 위 비용보다 크다고 본다. 강타입 메시지를 도입하면 이 ADR을 대체한다.
