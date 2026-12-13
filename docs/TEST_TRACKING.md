# 레거시 보안 시험 추적 (스펙 §25)

스펙 §25는 v2가 대체한 레거시 보안 시험마다 그 시험이 지키던 불변식과 새 시험의 위치를 남기라고 요구한다.
레거시 시험 목록과 그룹 번호는 `docs/legacy/04-policy-api-tests.md` (e) 절을 따른다. 레거시 그룹 하나는 v2에서
여러 파일로 나뉘거나, 기능 자체가 v2에 없어서(스펙 §9) 대응 시험이 없을 수 있다. 그런 경우 "대응 없음"과 이유를
적는다.

표기:

- 경로는 저장소 루트 기준이다. `X tests`는 그 소스 파일 안의 `#[cfg(test)]` 단위 시험이다.
- (PG), (Qdrant), (OpenFHE)는 그 백엔드가 있어야 실행되고, `SEC_REQUIRE_PG`/`SEC_REQUIRE_QDRANT`/
  `SEC_REQUIRE_OPENFHE=1`이면 없을 때 실패하는 시험이다. CI `integration` 잡은 셋을 모두 요구한다.
- `--ignored`는 CI `integration` 잡의 release `--ignored` 단계에서만 실행된다.

## e.1 바이트 호환 KAT

| 레거시 | 불변식 | v2 시험 |
| --- | --- | --- |
| `testdata/legacy/*.json` 10개 (서명 메시지·digest·HMAC token·AES-GCM wrap) | 레거시 바이트 형식을 그대로 검증·복호할 수 있다(이전 도구가 레거시 데이터를 읽는 근거) | `crates/sec-crypto/tests/legacy_vectors.rs` (모든 vector + managed KDF·payload KAT), `crates/sec-crypto/src/legacy/*.rs` tests |

v2 자체의 바이트 회귀 기준은 레거시와 별개다: `crates/sec-protocol/tests/vectors.rs`,
`crates/sec-crypto/tests/v2_vectors.rs`, `workers/openfhe-ckks/testdata/frame-fixtures.txt`
(`tools/gen-frame-fixtures.py`로 독립 재생성, CRYPTO_PROFILES §10).

## e.2 그룹별 대응

| # | 레거시 그룹 | 지키던 불변식 | v2 시험 위치 | 비고 |
| --- | --- | --- | --- | --- |
| 1 | AEAD·envelope 무결성, nonce 예산, keyring, rotation | AAD가 tenant·collection·incarnation·field·key epoch를 묶어 다른 위치로 옮긴 암호문이 열리지 않음. nonce가 키당 재사용되지 않음. rotation 뒤 새 epoch로만 봉인 | `crates/sec-crypto/src/{aead,envelope,nonce,kdf}.rs` tests, `crates/sec-crypto/tests/v2_vectors.rs`, `crates/sec-state/tests/{mem,pg}_conformance.rs`(nonce 범위·writer epoch, PG), `crates/sec-service/tests/routes_mem.rs` `rotate_key_reseals_under_the_new_epoch`, `nonce_floor_detects_restore_and_reincarnate_recovers` | 레거시의 프로세스 내 nonce 카운터는 DB writer epoch + floor 파일로 대체(ADR-0007) |
| 2 | client payload 서명, blind index, replay | owner 서명 레코드만 받음, 같은 request의 재전송 거부 | `crates/sec-crypto/tests/signatures.rs` `record_signature_binds_identity_and_contents`, `crates/sec-policy/tests/rules.rs`(`idempotency_key_matches_plan_digest`, `request_expiry`, `policy_digest_mismatch`), `crates/sec-client/tests/ckks_profiles.rs` | blind index는 v2에 없음(스펙 §9). 이전 도구는 blind index를 쓰는 컬렉션을 legacy에 남긴다(`crates/sec-migrate/tests/inventory_verify.rs`) |
| 3 | CKKS envelope, context digest, client query 서명, nonce replay | 다른 context·다른 키 집합의 암호문 거부, 질의 서명이 request id·filter·만료를 묶음, 같은 서명 질의 1회 | `crates/sec-ckks/src/{profile,protocol}.rs` tests, `crates/sec-ckks/tests/real_openfhe.rs`(OpenFHE), `crates/sec-service/tests/trusted_openfhe.rs`(OpenFHE), `crates/sec-client/tests/ckks_profiles.rs`, `crates/sec-policy/tests/rules.rs` `ckks_context_scoped_to_other_tenants_is_refused`, `crates/sec-service/tests/routes_mem.rs` `tenant_scoped_ckks_context_is_refused_to_other_tenants` | 질의 서명 replay는 인스턴스별 캐시(SECURITY_MODEL §4) |
| 4 | OpenFHE bridge 프로세스 hardening | 실행 파일 pin, 시간·출력 한도, 크래시·garbage 시 교체, 비결과 slot 미노출 | `crates/sec-ckks/tests/pool.rs`(`executable_pin_is_enforced`, `timeout_kills_and_replaces_the_worker`, `stderr_flood_is_counted_not_logged_and_replaces_the_worker`, `worker_cannot_write_files`, `cpu_limit_kills_a_spinning_worker`, `public_only_workers_refuse_scoring` 등), `workers/openfhe-ckks/tests/fixtures_test.cpp` | 레거시의 landlock·netns는 없음(SECURITY_MODEL §7, §9 "worker 격리") |
| 5 | 런타임 설정·정책 검증, Debug redaction | 허용 목록 밖 설정 거부, 비밀이 Debug·로그에 나오지 않음 | `crates/sec-service/src/config.rs` tests, `crates/sec-policy/tests/unknown_fields.rs`, `crates/sec-policy/tests/rules.rs`, `crates/sec-service/tests/leakage.rs`(PG, Qdrant) | |
| 6 | capability parity·fingerprint | REST·gRPC가 같은 의미, capability 표가 유일한 결정 근거 | `crates/sec-policy/tests/capability_table.rs`, `crates/sec-service/tests/grpc_parity.rs`, CI의 `docs/SPEC.md` 표 생성 diff | fingerprint 바이트는 v2에 없음 |
| 7 | 연산 fail-closed (query·update·point ops) | 지원하지 않는 연산·필드는 평문 경로로 새지 않고 거부 | `crates/sec-policy/tests/capability_table.rs` `unsupported_is_reported_before_anything_else`, `crates/sec-policy/tests/rules.rs` `advanced_command_only_names_advanced_operations`, `crates/sec-service/tests/routes_mem.rs` `every_route_on_memstore`, `crates/sec-service/tests/routes_pg.rs`(PG), `crates/sec-service/tests/compat_proxy.rs` | |
| 8 | read mode·RBAC (payload_decrypt, export) | 권한 없는 복호·export 거부, tenant 간 접근은 `NOT_FOUND` | `crates/sec-policy/tests/rules.rs`(`permissions_are_enforced`, `decrypt_is_managed_payload_only`, `cross_tenant_access_is_not_found_for_every_operation`), `crates/sec-service/tests/routes_mem.rs` | |
| 9 | private HNSW client: Path ORAM codec, 고정 예산, Merkle, 검색, bulk build | 고정 transcript, Merkle 검증 후에만 복호, recall 목표 | `crates/sec-private-index/tests/{codec_props,transcript,integrity,behaviour,recall}.rs`, `crates/sec-private-index/src/{oram,search,hnsw}.rs` tests, `crates/sec-crypto/tests/merkle_props.rs`, `crates/sec-private-index/tests/quality_grid.rs`(`--ignored`) | 중복 벡터 회귀: `hnsw.rs` `exact_duplicates_keep_the_graph_connected_and_searchable`, `recall.rs` `recall_at_10_with_exact_duplicates` |
| 10 | 결과 ORAM client | 결과 ID·payload가 서버에 보이지 않음, 결과 단계 고정 shape | `crates/sec-private-index/tests/transcript.rs`, `crates/sec-service/tests/private_e2e.rs` `pg_ids_hidden_leaves_no_ids_vectors_or_qdrant_collections`(PG, Qdrant) | |
| 11 | hnsw·result·mutation·append·activation 서명 KAT | 서명 메시지 바이트 고정 | 레거시: `crates/sec-crypto/tests/legacy_vectors.rs`. v2: `crates/sec-crypto/tests/signatures.rs`, `crates/sec-protocol/tests/vectors.rs` | |
| 12 | 서버 ORAM 저장소 durability·권한 (crash window, symlink, file mode, fsync) | commit은 원자적, 부분 상태 없음 | `crates/sec-state/tests/{mem,pg}_conformance.rs` (`commit_validations_leave_no_partial_state` 등, PG) | 서버 저장소가 파일에서 PostgreSQL로 바뀜(ADR-0002). 클라이언트 파일(checkpoint·journal)의 원자적 쓰기는 `crates/sec-private-index/tests/durability.rs` |
| 13 | 세션 registry, single writer, lease | 컬렉션당 active 세션 하나, fence 단조 증가, 만료 뒤 recovery | `crates/sec-state/src/conformance/cases.rs`(Mem + PG), `crates/sec-service/tests/private_e2e.rs`(`lease_expiry_requires_recovery_which_completes_the_operation`, `opens_are_owner_signed_idempotent_and_abandonable`), `crates/sec-policy/tests/rules.rs` `recovery_required_gates_everything_but_recovery` | |
| 14 | mutation v2 append 프로토콜·journal | (append 기능) | 대응 없음 | private append는 v2 초기 릴리스에 없음(스펙 §9). 이전 도구가 V2 append 컬렉션을 legacy에 남긴다 |
| 15 | owner lifecycle, cleanup, reservation | (append·다중 owner 기능) | 대응 없음 | 같은 이유. 단일 checkpoint owner(스펙 §13.2) |
| 16 | activation·peer identity | (분산 owner 기능) | 대응 없음 | 분산 owner·resharding은 legacy에 남음(스펙 §9, `sec-migrate` inventory) |
| 17 | consensus·분산 | (Qdrant Raft 위 보안 상태) | 대응 없음 | 보안 상태는 PostgreSQL(ADR-0002). 분산 private은 legacy |
| 18 | 외부 recovery·snapshot preflight | 복원 뒤 nonce 재사용 없음, export가 pin된 상태와 일치 | `crates/sec-service/tests/routes_mem.rs` `nonce_floor_detects_restore_and_reincarnate_recovers`, `crates/sec-service/tests/private_e2e.rs` `private_export_pins_roots_and_checkpoint`, `crates/sec-client/tests/private_crash.rs`, `crates/sec-private-index/tests/durability.rs` | snapshot 파일 형식은 v2에 없음(export/import) |
| 19 | redaction·no-leak | 평문·비밀이 로그·dump·저장소 밖으로 나가지 않음 | `crates/sec-service/tests/leakage.rs`(DB row, `pg_dump`, WAL(양성 대조 포함), Qdrant storage·snapshot, trace 로그, audit, OpenFHE worker stderr; PG, Qdrant, OpenFHE), `crates/sec-ckks/tests/pool.rs`(`stderr_flood_is_counted_not_logged_and_replaces_the_worker`, `stderr_tap_captures_worker_stderr`) | 서비스는 worker stderr 내용을 저장·로그하지 않는다(바이트 수만 센다). 시험은 `testing` 기능의 tap으로 내용을 복사해 검사한다. 세부는 아래 "leak scan" |
| 20 | crypto migration 상태 기계·resource key | 운영자 권한만으로 client 키 데이터를 재암호화하지 않음, 원본 동결 | `crates/sec-migrate/tests/{e2e,inventory_verify,legacy_fixtures,cli}.rs`, `crates/sec-migrate/src/validate.rs` tests(점수 기준 recall) | 절차는 `docs/MIGRATION.md` |
| 21 | CKKS sidecar HNSW graph | (암호문 그래프 검색) | 대응 없음 | trusted CKKS는 전체 스캔만(ADR-0005). 그래프 반례는 `crates/sec-ckks/src/topk.rs` tests |
| 22 | fuzz·stress | 디코더 무 panic, ORAM 장시간 불변식 | `crates/sec-private-index/tests/codec_props.rs`(proptest), `crates/sec-crypto/tests/merkle_props.rs`(proptest), `crates/sec-private-index/tests/stash.rs`(약 79k 접근, soft bound overflow) | |
| 23 | 다중 프로세스 e2e (Python) | 실제 서버 경유 세션·durability·crash matrix·leak scan | `crates/sec-client/tests/private_crash.rs`(Mem + PG), `crates/sec-service/tests/private_e2e.rs`, `crates/sec-service/tests/leakage.rs`, `crates/sec-client-py/tests/test_smoke.py`(Python 바인딩 경유 private 흐름, `tools/dev/python-smoke.sh`) | v2 Python 시험은 바인딩 스모크 시험이다. crash matrix는 Rust 시험으로 옮겼다 |

## leak scan (`crates/sec-service/tests/leakage.rs`)

- **WAL.** 클러스터 WAL 중 최근에 수정된 segment 32개를 읽어 보호 필드 sentinel(원문·hex·base64·base64url)이
  없는지 본다. 먼저 SQL(`pg_ls_waldir()` + `pg_read_binary_file('pg_wal/…')`)로 읽는다. superuser이거나
  `pg_monitor`·`pg_read_server_files` 역할이 있으면 되고, 서버가 다른 컨테이너에 있어도 동작한다. SQL로 읽을 수
  없으면 `$SEC_TEST_PG_DATA_DIR/pg_wal`을 읽고, 이 변수가 없으면 `SHOW data_directory`(같은 호스트)를 읽는다.
  CHECKPOINT는 강제하지 않는다. 강제하면 이 시험의 쓰기가 담긴 segment가 먼저 재활용될 수 있기 때문이다.
- **양성 대조.** sentinel과 같은 레코드·같은 트랜잭션에 넣은 public marker(평문 저장 허용 필드)가 WAL에서
  반드시 발견되어야 한다. 발견되지 않으면 실패한다. 스캔이 이 시험의 쓰기를 읽지 못한 채 통과하는 일을 막는다.
  `wal_compression`이 `off`가 아니면 full-page image 안의 평문을 볼 수 없으므로, WAL을 읽을 수 없는 경우와
  같게 취급한다.
- **필수 모드.** `SEC_REQUIRE_PG`가 설정되어 있는데 WAL을 읽을 수 없으면 실패한다(건너뛰지 않는다).
- **CI.** CI의 PostgreSQL은 `postgres:18` service container이다. runner에서 data directory는 보이지 않지만, 시험
  역할 `postgres`가 superuser이므로 SQL 경로로 읽는다. 따라서 CI는 `SEC_TEST_PG_DATA_DIR`이 필요 없다. 이 변수는
  superuser가 아닌 역할로 시험할 때만 쓴다. 그때는 data directory를 읽을 수 있게 mount하고 경로를 지정한다.
- **OpenFHE worker stderr.** worker가 stderr에 쓴 모든 바이트를 검사한다. 대상은 keygen 출력, 그리고 서비스 pool의
  모든 worker이다. pool worker의 stderr는 `sec_ckks::pool::stderr_tap`(`testing` 기능 전용, 프로세스 전역,
  16 MiB 상한)이 복사한다. worker는 라이브러리 출력을 stderr로 돌리므로 OpenFHE 경고도 여기에 들어온다.
  운영 빌드에는 tap이 없다.
- **Qdrant storage.** `SEC_TEST_QDRANT_STORAGE_DIR` 아래 모든 파일을 검사한다. 같은 Qdrant에서 도는 다른 시험의
  collection도 포함하므로 수 GB가 될 수 있다. 검색은 `memchr::memmem`으로 한다. 개발 프로필에서도 이 crate는
  `opt-level = 3`으로 빌드한다(루트 `Cargo.toml`).

## projector 동시성 (`crates/sec-service/tests/projector_concurrency.rs`, PG + Qdrant)

| 시험 | 확인하는 불변식 |
| --- | --- |
| `concurrent_projector_passes_converge_to_one_generation` | 쓰기 도중 projector pass 4개가 동시에 돌아도 결국 active generation은 하나뿐이고 그것이 head를 반영한다. 그 generation만 Qdrant에 남고, 검색은 전수 계산 top-k와 같다 |
| `activation_cas_conflict_keeps_the_winner` | 경쟁 builder가 projector의 active 포인터 읽기와 CAS 사이에 activate하면 projector의 CAS가 실패한다. 진 build는 Qdrant에서 지워진다. 같은 pass가 다시 읽어 outbox 행을 claim TTL을 기다리지 않고 완료하며, 재빌드는 없다. 반대 순서(projector 승리)에서는 경쟁 쪽 CAS가 `STALE_REVISION`이고, 더 오래된 generation은 activate할 수 없다. 두 경우 모두 검색은 승자를 쓴다 |
| `retire_racing_searches` | projection lease를 가진 retired generation은 drop claim이 거부되고, 계속 검색할 수 있다. 이때 projector는 행을 claim한 채 두고, 쓰기가 더 없어도 claim TTL 뒤에 drop한다. 쓰기·pass·검색이 섞여도 검색은 실패하지 않는다. 검색이 읽은 generation이 lease 직전에 drop claim되면 handler가 active를 다시 읽는다. 각 검색은 완전한 한 revision의 정확한 top-k를 보고, 한 검색자가 보는 revision은 줄지 않는다. 끝나면 Qdrant에는 active generation 하나만 남는다 |

마지막 시험의 경합 창은 확률적으로 맞는다. handler의 재읽기를 빼면 대략 실행 두 번에 한 번 실패한다.

## 실행

```sh
source <env>   # SEC_TEST_DATABASE_URL, SEC_TEST_QDRANT_URL, SEC_OPENFHE_WORKER, SEC_REQUIRE_*=1
cargo test --workspace                          # 상시 시험
cargo test --workspace --release -- --ignored --skip quality_grid   # 품질 시험
tools/dev/python-smoke.sh                       # Python 바인딩(maturin wheel + 스모크, CI core 잡)
```

평가 grid(`quality_grid`)는 CI에서 별도 단계로 실행되고 결과를 artifact로 남긴다(`docs/SPEC.md`).

`cargo build/clippy/test --workspace`는 Python 개발 헤더나 인터프리터를 요구하지 않는다. `sec-client-py`는
pyo3 `abi3-py39` + `extension-module`이고 Rust 시험 대상이 없다(`test = false`). Python은 위 스모크 스크립트에만
필요하다(`crates/sec-client-py/README.md`).
