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
| 1 | AEAD·envelope 무결성, nonce 예산, keyring, rotation | AAD가 tenant·collection·incarnation·field·key epoch를 묶어 다른 위치로 옮긴 암호문이 열리지 않음. nonce가 키당 재사용되지 않음. rotation 뒤 새 epoch로만 봉인 | `crates/sec-crypto/src/{aead,envelope,nonce,kdf}.rs` tests, `crates/sec-crypto/tests/v2_vectors.rs`, `crates/sec-state/tests/{mem,pg}_conformance.rs`(nonce 범위·writer epoch, PG), `crates/sec-service/tests/routes_mem.rs` `rotate_key_reseals_under_the_new_epoch`, `nonce_floor_detects_restore_and_reincarnate_recovers`, `crates/sec-service/src/{keyring,nonce_floor}.rs` tests(`snapshot_restore_of_floor_and_database_never_repeats_a_nonce`, `lost_floor_and_restore_acknowledged_never_repeats_a_nonce`, `concurrent_registration_is_not_an_anomaly`, `interleaved_registrations_resolve_one_intent_each`, `failed_registration_does_not_mask_a_foreign_epoch`, `failed_or_cancelled_registration_resolves_its_intent` 등 이중 복원·floor 분실·관리 명령 가시성·실패한 등록), `crates/sec-protocol/tests/vectors.rs` `vectors_match_the_independent_implementation` | 레거시의 프로세스 내 nonce 카운터는 DB writer epoch + floor 파일 + 등록별 무작위 counter base로 대체(ADR-0007) |
| 2 | client payload 서명, blind index, replay | owner 서명 레코드만 받음, 같은 request의 재전송 거부 | `crates/sec-crypto/tests/signatures.rs` `record_signature_binds_identity_and_contents`, `crates/sec-policy/tests/rules.rs`(`idempotency_key_matches_plan_digest`, `request_expiry`, `policy_digest_mismatch`), `crates/sec-client/tests/ckks_profiles.rs` | blind index는 v2에 없음(스펙 §9). 이전 도구는 blind index를 쓰는 컬렉션을 legacy에 남긴다(`crates/sec-migrate/tests/inventory_verify.rs`) |
| 3 | CKKS envelope, context digest, client query 서명, nonce replay | 다른 context·다른 키 집합의 암호문 거부, 질의 서명이 request id·filter·만료를 묶음, 같은 서명 질의 1회 | `crates/sec-ckks/src/{profile,protocol}.rs` tests, `crates/sec-ckks/tests/real_openfhe.rs`(OpenFHE), `crates/sec-service/tests/trusted_openfhe.rs`(OpenFHE), `crates/sec-client/tests/ckks_profiles.rs`, `crates/sec-policy/tests/rules.rs` `ckks_context_scoped_to_other_tenants_is_refused`, `crates/sec-service/tests/routes_mem.rs` `tenant_scoped_ckks_context_is_refused_to_other_tenants` | 질의 서명 replay는 DB에 예약(SECURITY_MODEL §4, `batch_export_replay.rs` `single_use_survives_a_restart_*`) |
| 4 | OpenFHE bridge 프로세스 hardening | 실행 파일 pin, 시간·출력 한도, 크래시·garbage 시 교체, 비결과 slot 미노출 | `crates/sec-ckks/tests/pool.rs`(`executable_pin_is_enforced`, `timeout_kills_and_replaces_the_worker`, `stderr_flood_is_counted_not_logged_and_replaces_the_worker`, `worker_cannot_write_files`, `cpu_limit_kills_a_spinning_worker`, `public_only_workers_refuse_scoring` 등), `crates/sec-ckks/tests/real_openfhe.rs`(`worker_confines_itself_after_load`, `unreduced_ciphertext_coefficients_are_rejected`, `key_directory_must_be_private`, `keygen_tightens_an_existing_directory_to_0700`, OpenFHE), `workers/openfhe-ckks/tests/fixtures_test.cpp` | 레거시의 landlock은 로드 후 자기 격리(Landlock + seccomp-bpf, `confine.cpp`)로 대체. netns는 없음(배포 계층, SECURITY_MODEL §7, §9 "worker 격리") |
| 5 | 런타임 설정·정책 검증, Debug redaction | 허용 목록 밖 설정 거부, 비밀이 Debug·로그에 나오지 않음 | `crates/sec-service/src/config.rs` tests, `crates/sec-policy/tests/unknown_fields.rs`, `crates/sec-policy/tests/rules.rs`, `crates/sec-service/tests/leakage.rs`(PG, Qdrant) | |
| 6 | capability parity·fingerprint | REST·gRPC가 같은 의미, capability 표가 유일한 결정 근거 | `crates/sec-policy/tests/capability_table.rs`, `crates/sec-service/tests/grpc_parity.rs`, CI의 `docs/SPEC.md` 표 생성 diff | fingerprint 바이트는 v2에 없음 |
| 7 | 연산 fail-closed (query·update·point ops) | 지원하지 않는 연산·필드는 평문 경로로 새지 않고 거부 | `crates/sec-policy/tests/capability_table.rs` `unsupported_is_reported_before_anything_else`, `crates/sec-policy/tests/rules.rs` `advanced_command_only_names_advanced_operations`, `crates/sec-service/tests/routes_mem.rs` `every_route_on_memstore`, `crates/sec-service/tests/routes_pg.rs`(PG), `crates/sec-service/tests/compat_proxy.rs` | |
| 8 | read mode·RBAC (payload_decrypt, export) | 권한 없는 복호·export 거부, tenant 간 접근은 `NOT_FOUND` | `crates/sec-policy/tests/rules.rs`(`permissions_are_enforced`, `decrypt_is_managed_payload_only`, `cross_tenant_access_is_not_found_for_every_operation`), `crates/sec-service/tests/routes_mem.rs` | |
| 9 | private HNSW client: Path ORAM codec, 고정 예산, Merkle, 검색, bulk build | 고정 transcript, Merkle 검증 후에만 복호, recall 목표 | `crates/sec-private-index/tests/{codec_props,transcript,integrity,behaviour,recall}.rs`, `crates/sec-private-index/src/{oram,search,hnsw}.rs` tests, `crates/sec-crypto/tests/merkle_props.rs`, `crates/sec-private-index/tests/quality_grid.rs`(`--ignored`) | 중복 벡터 회귀: `hnsw.rs` `exact_duplicates_keep_the_graph_connected_and_searchable`, `recall.rs` `recall_at_10_with_exact_duplicates`. real/dummy 결합 구별 불가: `transcript.rs` `real_and_dummy_slots_are_jointly_indistinguishable`, `oram.rs` `real_and_dummy_slots_repeat_earlier_leaves_at_the_same_rate`. window bucket 생략: `transcript.rs`(window마다 `sent + elided = 합집합`), conformance `load_window_verifies_against_head`. upper 단계 예산 소진: `search.rs` `exhausted_upper_budget_enters_the_base_at_the_best_fetched_node` |
| 10 | 결과 ORAM client | 결과 ID·payload가 서버에 보이지 않음, 결과 단계 고정 shape | `crates/sec-private-index/tests/transcript.rs`, `crates/sec-service/tests/private_e2e.rs` `pg_ids_hidden_leaves_no_ids_vectors_or_qdrant_collections`(PG, Qdrant) | |
| 11 | hnsw·result·mutation·append·activation 서명 KAT | 서명 메시지 바이트 고정 | 레거시: `crates/sec-crypto/tests/legacy_vectors.rs`. v2: `crates/sec-crypto/tests/signatures.rs`, `crates/sec-protocol/tests/vectors.rs` | |
| 12 | 서버 ORAM 저장소 durability·권한 (crash window, symlink, file mode, fsync) | commit은 원자적, 부분 상태 없음 | `crates/sec-state/tests/{mem,pg}_conformance.rs` (`commit_validations_leave_no_partial_state` 등, PG) | 서버 저장소가 파일에서 PostgreSQL로 바뀜(ADR-0002). 클라이언트 파일(checkpoint·journal)의 원자적 쓰기, `state_dir` 단일 소유(`state_dir_is_owned_by_one_client`), I/O 오류 종류(`local_io_errors_keep_their_kind`), receipt 뒤 journal 축소(`journal_drops_the_writeback_after_the_receipt`)는 `crates/sec-private-index/tests/durability.rs` |
| 13 | 세션 registry, single writer, lease | 컬렉션당 active 세션 하나, fence 단조 증가, 만료 뒤 recovery | `crates/sec-state/src/conformance/cases.rs`(Mem + PG), `crates/sec-service/tests/private_e2e.rs`(`lease_expiry_requires_recovery_which_completes_the_operation`, `opens_are_owner_signed_idempotent_and_abandonable`), `crates/sec-policy/tests/rules.rs` `recovery_required_gates_everything_but_recovery` | lease는 진행 기준 갱신: conformance `reads_renew_the_session_lease`, `durability.rs` `slow_reads_renew_the_lease`. 갱신 뒤 멱등 재-open이 같은 grant를 받음: conformance `reopen_after_renewal_keeps_the_grant`. grant digest가 없는 Recovery commit 거부: conformance `recovery_of_windowless_original`. abandon과 refresh: `crates/sec-private-index/tests/abandon.rs`, `crates/sec-client/tests/private_crash.rs`(`journal_lost`, `writeback_limit_abandon_*`), conformance `abandon_unresolved_groups`(`revealed`) |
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

마지막 시험의 경합 창은 확률적으로 맞는다. handler의 재읽기를 빼면 대략 실행 두 번에 한 번 실패한다. `activation_cas_conflict_keeps_the_winner`에서 projector가 먼저 이기면, 경쟁자의 `ready` generation은 active보다 번호가 작은 패배한 build로서 같은 pass에서 Qdrant에서 지워지고 `dropped`가 된다.

## 상태 저장소 수명주기·잠금

| 시험 | 확인하는 불변식 |
| --- | --- |
| conformance `delete_lifecycle_and_purge` (Mem·PG) | 삭제는 한 단계에서 generation을 `dropping`으로 claim하고 lease를 지운다. 같은 `request_id`의 재삭제는 `replayed`, 다른 id는 `NOT_FOUND`. 모든 generation이 `dropped`이고 보존 기간이 지나야 purge되며, purge 뒤에도 tombstone이 남아 id를 재사용할 수 없다. 삭제 목록은 (tenant, collection) 순서로 쪽 단위 |
| conformance `losing_builds_are_droppable` (Mem·PG) | active보다 작은 `building`/`ready` generation은 droppable이고(lease가 잡고 있으면 제외), active보다 큰 build는 아니다 |
| conformance `projection_generations` | 목록은 살아 있는 generation만, `dropped`는 키 조회로만 보인다 |
| conformance `frozen_collection_stays_frozen_on_expiry` | 동결 중 만료된 미해결 세션: unfreeze는 `recovery_required`, 두 번째 `active`는 `RECOVERY_REQUIRED`, owner abandon 뒤 `active` |
| `sec-state/tests/gc_equivalence.rs` (Mem 대 PG) | 같은 seed의 무작위 이력(쓰기·lease·projection·export·private 세션 commit/abort/만료/abandon)에서 모든 연산 결과와 `gc_history`·버전 GC 보고가 두 저장소에서 같다 |
| `sec-state/tests/pg_locking.rs` `expiry_and_writers_share_one_lock_order` | 만료 처리가 collection 행 → head 행 순서로 잠근다. 예전 순서(head 먼저)로는 40P01 deadlock이 난다(되돌려 확인) |
| `pg_locking.rs` `lock_waits_are_bounded_and_free_the_pool` | `lock_timeout`에 걸린 쓰기는 빠르게 `UNAVAILABLE`이고, 연결 하나짜리 pool로 다른 collection은 계속 처리된다 |
| `pg_locking.rs` `version_gc_is_paged` | 버전 GC가 `version_gc_page`개씩 여러 transaction으로 지우고, 새 버전이 없는 pass는 0 transaction이며, 결과가 MemStore와 같다 |
| `pg_locking.rs` `expiry_clock_is_bounded_by_the_database_clock` | `max_clock_ahead_ms`가 있으면 하루 앞선 호출 시계로도 살아 있는 세션을 만료시키거나 lease 잡힌 generation을 drop하지 못한다. 제한이 없으면 예전처럼 된다 |
| `pg_locking.rs` `migrate_refuses_newer_schema_and_names_changed_migrations` | 더 새로운 스키마 버전은 migrate와 연결 모두 거부, 바뀐 migration은 이름과 `checksum mismatch`로 보고 |
| `sec-state/tests/pg_roles.rs` `service_runs_with_a_dml_only_role` | 소유 역할이 migrate한 뒤 DML 권한만 가진 역할로 서비스 저장소가 시작하고 쓴다. 그 역할은 테이블을 만들지 못한다. 예전 migrator(`CREATE TABLE IF NOT EXISTS`)는 `permission denied for schema public`으로 시작하지 못했다(되돌려 확인) |
| `sec-state` 단위 `hot_reads_do_not_scan_history` (PG) | 2만 개의 끝난 세션·dropped generation이 있어도 미해결 세션 조회·live generation 목록·키 조회가 읽는 행 수가 작다(`EXPLAIN ANALYZE`). 0004의 부분 index를 지우면 2만 행을 읽는다(되돌려 확인) |
| `sec-state` 단위 `upsert_op_refuses_another_digest` (PG), `put_op_refuses_another_digest` (Mem) | 같은 request id의 다른 digest operation 행은 덮어쓰지도 조용히 무시하지도 않고 `REPLAY_CONFLICT` |
| `sec-state/tests/feature_gate.rs` | `sec-service`·`sec-client`·`sec-migrate`의 production 의존성에 `sec-state/conformance`가 켜지지 않는다 |
| `sec-service/tests/state_lifecycle.rs` `interrupted_rotation_resumes_with_the_same_request_id` | 20개 batch를 commit하고 중단된 rotation이 같은 `request_id`로 이어서 끝난다. 이전 코드는 `UNAVAILABLE`(되돌려 확인) |
| `state_lifecycle.rs` `delete_is_retryable_and_cleaned_up_by_gc` | Qdrant 장애 중 삭제도 성공하고 generation은 `dropping`으로 남는다. 같은 id 재시도는 200, 다른 id는 404, 권한 없는 재시도는 `PERMISSION_DENIED`. 장애가 끝난 뒤 GC가 drop하고 보존 기간 뒤 purge |
| `state_lifecycle.rs` `admin_unfreeze_with_an_unresolved_session_requires_recovery` | 관리자 unfreeze가 거부 대신 `recovery_required`로 넘긴다 |

## 전송 견고성 (`crates/sec-service/tests/transport_limits.rs`)

| 시험 | 확인하는 불변식 |
| --- | --- |
| `grpc_unauthenticated_frame_is_refused_before_its_body` | 인증 없는 gRPC 호출이 60 MB frame을 예고하고 60 KB만 보내도 `UNAUTHENTICATED`로 즉시 답하고 permit을 잡지 않는다(raw HTTP/2) |
| `grpc_oversized_or_stalled_bodies_are_refused_and_free_permits` | 인증된 gRPC 호출이 route 한도를 넘으면 `LIMIT_EXCEEDED`, 본문이 멈추면 `body_read_timeout_ms` 뒤 `UNAVAILABLE`. 두 경우 모두 전역·tenant permit이 풀린다 |
| `rest_tenant_cap_and_body_deadline` | REST에서 한 tenant의 정체한 업로드가 tenant 몫을 다 써도 다른 tenant는 처리되고, 정체한 본문은 시한 뒤 끊긴다 |
| `readyz_burst_probes_backends_once` | 인증 없는 `/readyz` 동시 요청 다수가 backend 검사를 한 번만 실행한다 |
| `refused_writes_do_not_fill_the_replay_cache` | 존재하지 않는 컬렉션으로 가는 쓰기는 재전송 표를 채우지 않고, 표가 작아도 다른 tenant의 정상 쓰기는 계속된다 |
| `reserved_public_field_names_are_refused_at_create` | `_sec_`로 시작하는 공개 필드 이름은 생성에서 `INVALID_ARGUMENT` |
| `audit_failure_fails_closed` | `audit.on_failure = "fail_closed"`에서 감사 쓰기가 실패하면(`/dev/full`) 이후 요청이 `UNAVAILABLE`이고 `/readyz`의 `audit`이 `false` |
| `routes_mem.rs` `request_cut_off_by_the_deadline_is_audited` | `limits.request_timeout_ms`로 끊긴 요청도 감사 줄을 남긴다(`OUTCOME_PENDING`, `detail = "cut_off"`) |
| `serve_exits_cleanly_on_sigterm` | `qdrant-sec serve`가 SIGTERM에 처리 중인 요청을 마치고 종료 코드 0으로 끝난다 |
| `postgres_deadlines_are_applied` | pool 대기 시한과 `statement_timeout`이 `UNAVAILABLE`로 끝난다(PG) |
| `postgres_verify_full_never_falls_back_to_plaintext` | `database.tls = "verify_full"`은 TLS가 없는 서버에 평문으로 떨어지지 않고 연결을 거부한다(PG) |

| `metrics_count_results_and_refusals` | 메트릭 리스너는 `/metrics`만 제공하고, 감사와 같은 결과 수·한도 거부·permit·구성 요소 상태를 낸다. API 리스너에는 `/metrics`가 없다 |
| `configured_quotas_are_enforced` | `[quotas]` 설정이 저장소까지 전달되어 컬렉션 수·동시 export를 넘는 요청이 `BUDGET_EXCEEDED`이고, 재시도와 다른 tenant에는 영향이 없다 |

단위 시험: `sec-service` `app.rs` `per_tenant_bound_isolates_tenants`, `audit.rs` `write_failure_policy`·`dropped_request_is_still_audited`,
`keyring.rs` `busy_key_does_not_block_other_keys`, `config.rs` `database_tls_mode_resolution`·
`qdrant_plaintext_needs_loopback_or_opt_in`·`tenant_shares_default_to_three_quarters`, `sec-state` `pg/tls.rs`
`rejects_empty_or_invalid_ca_files`·`pg/mod.rs` `session_deadlines_are_unavailable`, `sec-qdrant-adapter`
`transport.rs` `plaintext_only_to_loopback_unless_allowed`, `sec-client` `client.rs`
`plaintext_only_to_loopback_unless_allowed`·`redirects_are_not_followed`·`retry_keeps_outcome_pending_after_a_definitive_looking_error`,
`sec-migrate` `scroll.rs` `http_scroll_refuses_plaintext_to_remote_hosts`·`http_scroll_caps_pages_without_content_length`.
compat 감사 이벤트의 연산 분류와 대상 pseudonym은 `compat_proxy.rs`가 확인한다.

## batch 검색·paged export·단일 사용·기준점

| 시험 | 확인하는 불변식 |
| --- | --- |
| `sec-ckks` `scan.rs` `shared_scan_answers_like_single_scans`, `shared_scan_rejects_bad_arguments_and_sources` | 한 스캔을 나눠 쓰는 각 질의의 결과·횟수가 혼자 스캔했을 때와 같다(batch 크기 무관). 다른 revision·중복 id·만료된 lease는 오류 |
| `sec-service/tests/batch_export_replay.rs` `batch_search_*` | batch 결과가 단일 검색과 같고, 하나라도 거부되면 전체가 거부된다(Mem·PG) |
| `batch_export_replay.rs` `single_use_survives_a_restart_*` | 서명된 질의·요청 nonce의 재사용이 서비스 재시작 뒤에도 `REPLAY_CONFLICT`, 질의 예산이 재시작을 넘어 유지된다(Mem·PG) |
| `batch_export_replay.rs` `slow_batch_*` | 한 쪽의 채점이 scan lease보다 오래 걸려도 batch가 끝난다(Mem·PG) |
| `batch_export_replay.rs` `dropped_paged_exports_do_not_block_their_retry_pg` | 끊긴 요청이 다시 고정한 export는 중단되고, 끊긴 요청에 합류한 재시도는 성공한다(PG) |
| `batch_export_replay.rs` `paged_export_*` | 쪽을 합치면 고정된 상태 전체이고 응답 한도 안이다. 같은 요청은 같은 export를 잇고, 끝난 export의 쪽은 `LEASE_FENCED`, 다른 요청은 `REPLAY_CONFLICT`(Mem·PG) |
| `sec-client/tests/freshness_export.rs` | `HeadFreshness`가 옛 상태·삭제 부활·바뀐 매니페스트를 거부하고 정당한 재시도·키 회전은 받아들인다. 빠지거나 바뀐 쪽은 완료되지 않는다. private paged export는 끝날 때까지 동결한다 |
| `sec-state` conformance(할당량, `single_use_*`, 멱등 export, abandon 재전송) | 두 저장소가 같은 규칙을 지킨다 |
| `sec-state/tests/pg_locking.rs` `migration_0006_counts_existing_operations`, `gc_equivalence.rs` | 0006이 기존 operation을 세고, 무작위 이력 뒤에도 counter가 실제 행 수와 같다(PG) |

## `client_ckks_storage`와 이전 도구

| 시험 | 확인하는 불변식 |
| --- | --- |
| `sec-policy/tests/rules.rs` `client_ckks_storage_needs_a_client_owned_context` | 서비스 context digest를 쓴 `client_ckks_storage` 매니페스트는 `CONTEXT_MISMATCH`, 모르는 profile·slot 초과 dimension 거부, 클라이언트 context는 통과 |
| `sec-service/tests/common/suite.rs` `client` (routes_mem·routes_pg) | REST 경유: 서비스 context 매니페스트 거부, version 없는 레코드 `INVALID_ARGUMENT`, 같거나 오래된 owner version 재제출 `STALE_REVISION`, 새 version 수락, 삭제된 레코드의 옛 서명 레코드 재제출 `STALE_REVISION`, 조회가 `owner_version`을 돌려줌 |
| conformance `owner_version_marks_survive_delete_and_gc`(MemStore·PG) | 논리 ID별 최고 owner version이 삭제와 버전 GC 뒤에도 남아 그 이하 version을 `STALE_REVISION`으로 거부, `i64::MAX`를 넘는 version도 순서 유지 |
| `sec-client/tests/ckks_profiles.rs` `client_ckks_storage_mem_fake`, `client_ckks_storage_pg_fake_detects_db_tampering`(PG), `client_ckks_storage_pg_openfhe`(PG, OpenFHE) | CKKS worker 없는 서비스에서 owner가 만든 context로 저장·조회. DB에서 두 레코드의 암호문을 맞바꾸면 SDK 읽기가 `INTEGRITY_VIOLATION`(서명 검증), 최신 version 행을 지워 옛 version으로 되돌리면 기준점이 있는 클라이언트는 `INTEGRITY_VIOLATION`(기준점 없는 클라이언트는 옛 version을 받음), 삭제 뒤 부활 거부. owner 키를 고정한 클라이언트는 다른 owner 키로 서명된 매니페스트를 `SIGNATURE_INVALID`로 거부하고, 기준점의 매니페스트 고정은 명시적 `revision` 읽기에도 적용(`owner_pins_and_manifest_anchor_bind_reads`) |
| `sec-client/tests/ckks_profiles.rs` `trusted_ckks_openfhe_client_encrypted_query`(OpenFHE) | service context 출처의 encryptor로 `client_ckks_storage` 레코드를 만들면 SDK가 `CONTEXT_MISMATCH`, 서비스도 생성 거부 |
| `sec-client` 단위 `ckks::tests::protocol_profile_table_matches_sec_ckks`, `client_context_digest_and_limits` | `sec-protocol`의 profile slot 표가 `sec-ckks`와 같고, 클라이언트 context digest가 `context_digest` 정의와 같다 |
| `sec-client` 단위 `keys::tests::load_refuses_a_key_file_in_a_writable_directory`, `sec-migrate/tests/legacy_fixtures.rs` `keyring_files_must_be_private_and_worker_needs_ack` | key·keyring·평문 파일은 `O_NOFOLLOW`+fstat 한 번으로 검사하고 읽으며, symlink나 남이 쓸 수 있는 디렉터리 안의 파일은 거부(sticky 제외) |
| `sec-state` 단위 `codec::tests::owner_version_roundtrip_keeps_format_1_unchanged` | version 없는 레코드는 format 1 바이트 그대로, version 있는 레코드는 format 2 |
| `sec-protocol/tests/vectors.rs`, `tools/check-v2-vectors.py` | `record-signature/2`, `record-write/2`, export item 태그 3, certificate v2 서명 메시지를 독립 구현으로 재계산 |
| `sec-protocol/tests/views_golden.rs` `response_views_are_pinned`, `route_templates_are_pinned` | 서비스와 SDK가 공유하는 응답 DTO(`sec_protocol::views`)의 JSON 형태와 22개 route template 고정 |
| `sec-migrate/tests/e2e.rs` `client_ckks_rebind_migration`(PG, Qdrant) | 클라이언트 context와 다른 context의 encryptor는 `CONTEXT_MISMATCH`(목적지 삭제), 클라이언트 context 없으면 `PERMISSION_DENIED`, 길이가 다른 평문 export `INTEGRITY_VIOLATION`, 재확인한 원본 digest가 다르면 `STALE_REVISION`+"was deleted", 성공하면 `owner_attested_plaintext`·`source_rechecked` |
| `sec-migrate/tests/e2e.rs` `managed_payload_migration`, `trusted_ckks_plaintext_ingest_migration`, `private_ann_rebuild_migration` | 관리형은 `legacy_decryption`, trusted·private은 `owner_attested_plaintext`이고 `check-certificate --plaintext`가 digest를 다시 계산. private 검증 검색은 replica에서만(production access revision = bulk receipt, replica 디렉터리 삭제), bulk build 실패 시 목적지와 `state_dir` 삭제 |
| `sec-migrate/tests/inventory_verify.rs` `extraction_rebinds_only_verified_data` | 신뢰 근거 기록, 평문 export 없는 client 추출 `PERMISSION_DENIED`, 암호문 길이와 맞지 않는 평문 `INTEGRITY_VIOLATION` |
| `sec-migrate` 단위 `classify::tests::dotted_key_colliding_with_a_nested_key_is_refused`, `certificate::tests::signing_message_is_pinned` | 평탄화 경로 충돌 거부, certificate v2 메시지 고정 |
| `crates/sec-client-py/tests/test_smoke.py` | `SecError` 메시지에 입력 값이 없음, `meta`·`get_operation`·`take_recovered`·`recover()` dict |

## 빌드·배포·시험 도구

| 시험 | 확인하는 것 |
| --- | --- |
| `python3 -I -m unittest discover -s tools/tests` (`tools/tests/test_tools.py`, CI `core`) `LockCheck` | `tools/lock.py check`: CI의 `OPENFHE_TAG`/`OPENFHE_COMMIT` 누락·불일치, CMake commit 어긋남, SHA로 고정하지 않은 action, lock에 없는 toolchain, 예시 설정의 worker digest ≠ 기준 빌드, Dockerfile base image·compose Qdrant image 어긋남을 실패로 보고. provenance가 `unverified`인 build record는 불일치(종료 코드 3) |
| 같은 파일 `BuildScriptPrefixStamp` | `tools/build-openfhe-worker.sh`가 stamp 없는 prefix와 다른 commit의 stamp를 가진 prefix를 cmake 실행 전에 거부 |
| 같은 파일 `Layering` | `tools/check-layering.py`: 허용 표 밖의 crate 의존, `sec-client`의 서버 crate 의존, `sec-testkit`의 비-dev 의존, 순수 crate의 네트워크 client 의존을 거부하고 현재 워크스페이스가 표와 맞음 |
| `crates/sec-testkit` 단위 `pg::tests::host_and_port_come_from_the_url`, `malformed_urls_are_rejected` | 시험의 PostgreSQL 접속(`pg_dump` 포함)은 `SEC_TEST_DATABASE_URL`의 host·port·user에서만 온다(고정 포트·경로 없음) |
| `sec-service/tests/private_e2e.rs`, `leakage.rs` (PG) | `pg_dump` 기반 누출 검사가 `sec_testkit::pg::pg_dump`를 쓴다. 다른 포트(55433)의 두 번째 PostgreSQL 18 클러스터로 실행해 확인했다 |
| `sec-private-index/tests/quality_grid.rs` `grid_child_output_is_drained_while_it_runs`, `killed_grid_child_leaves_no_temp_files` | grid 칸 자식 프로세스의 stdout·stderr를 동시에 비워 pipe가 막히지 않고, 시한 초과로 죽인 칸의 임시 디렉터리가 남지 않음 |
| `sec-service` 단위 `telemetry::tests::colours_only_for_text_on_a_terminal`, `sec-service/tests/log_format.rs` `redirected_text_logs_have_no_ansi_escapes`, `json_log_format_writes_one_object_per_line` | stderr가 terminal이 아니거나 `NO_COLOR`면 ANSI escape 없음, `QDRANT_SEC_LOG_FORMAT=json`은 줄마다 JSON 객체 하나 |
| `sec-service/tests/deploy_artifacts.rs` `compose_config_is_a_production_configuration`, `every_file_the_compose_config_names_is_mounted`, `published_ports_are_loopback_only_and_stop_grace_covers_the_drain`, `the_image_runs_unprivileged_and_bakes_in_no_secrets` | compose 설정 template이 `dev_mode = false`로 검증을 통과하고, 설정이 가리키는 파일이 모두 마운트되며 nonce floor가 별도 볼륨, 공개 포트는 loopback, systemd `TimeoutStopSec`·compose `stop_grace_period`가 shutdown grace보다 김, Dockerfile이 non-root이고 비밀을 COPY하지 않음 |
| `tools/dev/selftest.sh qdrant` (CI `integration`), `tools/dev/selftest.sh postgres` (수동, root와 PostgreSQL 18 바이너리 필요) | `qdrant.sh`: pipe로 넘겨도 `start`가 돌아오고, pid 파일이 실제 Qdrant이며, `0.0.0.0`에 listen하지 않고, 두 번째 `start`는 "already running", `stop`이 프로세스와 pid 파일을 정리. `postgres.sh`: 부모 디렉터리와 무관한 파일의 소유자를 바꾸지 않고, `postgres`가 지나갈 수 없는 부모는 거부 |
| CI `msrv` 잡, `supply-chain` 잡 | `cargo check --workspace --all-targets --locked`를 MSRV 1.94.0으로, `cargo-deny`(`deny.toml`: advisory, license, 중복 버전, 출처) |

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
