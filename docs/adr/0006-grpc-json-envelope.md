# ADR-0006: gRPC v1 메시지는 REST DTO JSON을 담는 envelope

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: frame 한도 오류)
- 관련: 스펙 §11

## 결정

`qdrant_sec.v1.SecService`의 각 RPC는 REST route와 1:1이며 `JsonRequest{path, body}`/`JsonResponse{body}`로 REST와 동일한 DTO JSON을 전달한다.
같은 serde 검증(`deny_unknown_fields`), 같은 canonical request digest, 같은 command handler·권한·오류 코드를 공유하는 것이 목적이다.

## 결과

- 두 transport의 의미 차이가 구조적으로 생기지 않는다(`crates/sec-service/tests/grpc_parity.rs` `rest_and_grpc_are_equivalent`).
- frame 크기 한도는 `limits.max_request_bytes`에 path map용 작은 여유(`ENVELOPE_ALLOWANCE`)를 더한 값이다. 넘는 frame은 tonic이 `OUT_OF_RANGE`로 거부하고 서비스가 `x-sec-error-code: LIMIT_EXCEEDED`를 붙인다(`crates/sec-service/src/grpc.rs` `tag_out_of_range`).
- 강타입 protobuf 메시지는 스키마 생성기와 함께 후속(R4)에서 검토한다.
