# ADR-0009: owner가 서명한 private 세션 open·abandon (만료, 단일 사용, 멱등 open)

- 상태: 채택 (2026-12-13)
- 관련: 스펙 §13, §15, ADR-0004, ADR-0010

## 맥락

private 세션 open은 처음에 `search` 권한만 요구했다. 그러나 세션은 read path를 서버에 공개하고, read가 기록된 채 만료되면 컬렉션을 `recovery_required`로 만든다.
`search` 권한만 가진 호출자가 세션을 열고 window를 읽은 뒤 버리면 owner의 index가 막혔다(리뷰 high).
첫 수정으로 open을 owner 서명으로 바꾸고 owner abandon을 추가했지만, 서명 메시지에 만료·nonce가 없고 서버가 소비한 서명을 기억하지 않아, 가로챈 open 서명을 같은 head에서 재전송해 세션을 다시 열거나 가로챈 abandon으로 나중의 미해결 operation을 포기시킬 수 있었다(2차 게이트 N2).

## 결정

- **open은 owner가 서명한다**(`canonical(PRIVATE_OPEN; tenant, collection, incarnation, request_id, kind, ttl_ms, baseline_revision, expires_at_unix_ms)`, `crates/sec-protocol/src/wire.rs`). `sec-policy`(`crates/sec-policy/src/private.rs`)가 매니페스트의 owner 키로 검증한다. 서명이 틀리면 `SIGNATURE_INVALID`, baseline이 head와 다르면 `STALE_REVISION`이다.
- **abandon도 owner가 서명한다**(`canonical(PRIVATE_ABANDON; tenant, collection, incarnation, request_id, baseline_revision, expires_at_unix_ms)`). 미해결 원본 세션과 그 Recovery 세션, 그 prepared operation을 `aborted`로 바꾸고 `recovery_required`를 `active`로 되돌린다(`frozen`은 그대로). 관리자 단독으로는 `recovery_required`를 풀 수 없다(스펙 §15).
- **만료**: 두 서명 메시지 끝에 `u64 expires_at_unix_ms`가 있다. 서버는 `(now − max_clock_skew_ms, now + max_request_ttl_ms + max_clock_skew_ms]` 밖이면 `INVALID_ARGUMENT`다(`check_expiry`). 클라이언트는 `OWNER_AUTHORIZATION_TTL_MS`(5분, `crates/sec-protocol/src/wire.rs`)로 서명하고, 서비스 설정 검증은 `policy.max_request_ttl_ms`가 이 값 이상이기를 요구한다.
- **단일 사용 기록**: 서버는 소비한 owner 요청(메시지 sha256)을 컬렉션별로 durable하게 기록한다(PG `owner_requests`, `0003_retention.sql`. MemStore는 메모리). open 서명 하나는 세션 하나만 연다. 같은 서명 요청의 재전송은 그 세션이 열려 있는 동안 같은 grant를, 세션이 끝난 뒤에는 `REPLAY_CONFLICT`를 받는다. abandon 서명은 한 번만 실행되고 재전송은 `abandoned: 0`과 처음 공개된 window(`owner_requests.revealed_windows`, `0006`)다. 같은 request_id에 다른 메시지는 `REPLAY_CONFLICT`다(`logic::check_abandon_replay`). 기록은 수락 창 끝 + `history_retention_ms`까지 남는다(ADR-0010).
- **멱등 open**: 같은 request_id·kind·owner의 open은 같은 grant를 돌려준다(응답 유실 대비). Recovery open은 원래 operation의 request_id를 쓰고, 원 세션이 아직 lease 중이면 `LEASE_FENCED`다.
- 클라이언트(`sec-private-index`)는 open 만료를 journal에 기록한다. 첫 grant 전의 재전송은 바이트가 같고, 새 세션을 여는 open(Recovery, 세션이 죽은 genesis 재개)은 더 늦은 만료로 새로 서명해 journal에 먼저 기록한 뒤 보낸다.

## 결과

- 이 변경으로 `PRIVATE_OPEN`·`PRIVATE_ABANDON`의 canonical 형식이 바뀌었고 `crates/sec-protocol/testdata/v2-vectors.json`의 두 vector만 다시 만들었다(alpha 이전 예외, ADR-0003).
- 시험: conformance `open_is_idempotent_per_request`, `abandon_unresolved_groups`, `owner_requests_are_single_use`; `crates/sec-service/tests/private_e2e.rs` `opens_are_owner_signed_idempotent_and_abandonable`, `captured_owner_signatures_cannot_be_replayed`; `crates/sec-client/tests/private_crash.rs` `journal_lost`.
- `search` 권한만 가진 principal은 private 컬렉션의 세션을 열 수 없다. private 검색은 owner 키를 가진 클라이언트만 수행한다(스펙 §13.2의 단일 checkpoint owner).
- 남은 위험: 창 없이 만료된 검색 뒤 head가 움직이면 그 세션의 read가 journal에 남은 클라이언트는 recovery open이 `INTEGRITY_VIOLATION`이고 owner abandon이 필요하다(`docs/RECOVERY.md` §14 7번).
