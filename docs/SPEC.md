# SPEC

<!-- capability-table:begin -->

| operation | permission | `managed_payload` | `trusted_ckks` | `client_ckks_storage` | `private_ann_ids_visible` | `private_ann_ids_hidden` |
| --- | --- | --- | --- | --- | --- | --- |
| `create_collection` | create | yes | yes | yes | yes | yes |
| `get_manifest` | search | yes | yes | yes | yes | yes |
| `delete_collection` | delete | yes | yes | yes | yes | yes |
| `write_records` | write_data | yes | yes | yes | no | no |
| `delete_records` | write_data | yes | yes | yes | no | no |
| `get_records` | read_ciphertext | yes | yes | yes | no | no |
| `search` | search | yes (eventual) | yes (authoritative) | no | no | no |
| `search_by_stored_point` | search | no | no | no | no | no |
| `recommend` | search | no | no | no | no | no |
| `discover` | search | no | no | no | no | no |
| `group` | search | no | no | no | no | no |
| `mmr` | search | no | no | no | no | no |
| `fusion` | search | no | no | no | no | no |
| `matrix` | search | no | no | no | no | no |
| `facet` | search | no | no | no | no | no |
| `order_by` | search | no | no | no | no | no |
| `private_bulk_load` | write_data | no | no | no | yes | yes |
| `private_open_session` | search | no | no | no | yes | yes |
| `private_read` | search | no | no | no | yes | yes |
| `private_commit` | search | no | no | no | yes | yes |
| `private_abort` | search | no | no | no | yes | yes |
| `private_recover` | search | no | no | no | yes | yes |
| `get_operation` | search | yes | yes | yes | yes | yes |
| `ack_operation` | search | yes | yes | yes | yes | yes |
| `create_export` | export | yes | yes | yes | yes | yes |
| `import` | create + restore | yes | yes | yes | yes | yes |
| `managed_decrypt` | managed_decrypt | yes | no | no | no | no |
| `rotate_key` | rotate_key | yes | no | no | no | no |
| `search_batch` | search | no | yes (authoritative) | no | no | no |

Rejection reasons and notes:

- `managed_payload` / `write_records`: protected fields sealed by the gateway before first durable write
- `trusted_ckks` / `write_records`: trusted plaintext ingest or client CKKS ciphertext
- `client_ckks_storage` / `write_records`: signed opaque CKKS envelopes
- `private_ann_ids_visible` / `write_records`: private collections are bulk-built; append is a later release (spec §9)
- `private_ann_ids_hidden` / `write_records`: private collections are bulk-built; append is a later release (spec §9)
- `managed_payload` / `delete_records`: tombstones by logical id
- `trusted_ckks` / `delete_records`: tombstones by logical id
- `client_ckks_storage` / `delete_records`: tombstones by logical id
- `private_ann_ids_visible` / `delete_records`: private collections are bulk-built; append is a later release (spec §9)
- `private_ann_ids_hidden` / `delete_records`: private collections are bulk-built; append is a later release (spec §9)
- `managed_payload` / `get_records`: ciphertext unless the caller also holds managed_decrypt
- `trusted_ckks` / `get_records`: ciphertext only
- `client_ckks_storage` / `get_records`: ciphertext only
- `private_ann_ids_visible` / `get_records`: private profiles search only through client ORAM sessions
- `private_ann_ids_hidden` / `get_records`: private profiles search only through client ORAM sessions
- `managed_payload` / `search`: Qdrant projection of the public vector; result carries applied revision
- `trusted_ckks` / `search`: full scan of a pinned revision; scores visible to the trusted worker
- `client_ckks_storage` / `search`: opaque_storage_only: the server cannot score client CKKS ciphertexts
- `private_ann_ids_visible` / `search`: private profiles search only through client ORAM sessions
- `private_ann_ids_hidden` / `search`: private profiles search only through client ORAM sessions
- `managed_payload` / `search_by_stored_point`: not in the initial release (spec §9)
- `trusted_ckks` / `search_by_stored_point`: not in the initial release (spec §9)
- `client_ckks_storage` / `search_by_stored_point`: not in the initial release (spec §9)
- `private_ann_ids_visible` / `search_by_stored_point`: not in the initial release (spec §9)
- `private_ann_ids_hidden` / `search_by_stored_point`: not in the initial release (spec §9)
- `managed_payload` / `recommend`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `recommend`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `recommend`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `recommend`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `recommend`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `discover`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `discover`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `discover`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `discover`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `discover`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `group`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `group`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `group`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `group`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `group`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `mmr`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `mmr`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `mmr`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `mmr`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `mmr`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `fusion`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `fusion`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `fusion`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `fusion`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `fusion`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `matrix`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `matrix`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `matrix`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `matrix`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `matrix`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `facet`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `facet`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `facet`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `facet`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `facet`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `order_by`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `trusted_ckks` / `order_by`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `client_ckks_storage` / `order_by`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_visible` / `order_by`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `private_ann_ids_hidden` / `order_by`: rejected until a per-feature numeric, permission, leakage and budget contract exists (spec §9)
- `managed_payload` / `private_bulk_load`: only for private_ann profiles
- `trusted_ckks` / `private_bulk_load`: only for private_ann profiles
- `client_ckks_storage` / `private_bulk_load`: only for private_ann profiles
- `private_ann_ids_visible` / `private_bulk_load`: single active session, single checkpoint owner
- `private_ann_ids_hidden` / `private_bulk_load`: single active session, single checkpoint owner
- `managed_payload` / `private_open_session`: only for private_ann profiles
- `trusted_ckks` / `private_open_session`: only for private_ann profiles
- `client_ckks_storage` / `private_open_session`: only for private_ann profiles
- `private_ann_ids_visible` / `private_open_session`: single active session, single checkpoint owner
- `private_ann_ids_hidden` / `private_open_session`: single active session, single checkpoint owner
- `managed_payload` / `private_read`: only for private_ann profiles
- `trusted_ckks` / `private_read`: only for private_ann profiles
- `client_ckks_storage` / `private_read`: only for private_ann profiles
- `private_ann_ids_visible` / `private_read`: single active session, single checkpoint owner
- `private_ann_ids_hidden` / `private_read`: single active session, single checkpoint owner
- `managed_payload` / `private_commit`: only for private_ann profiles
- `trusted_ckks` / `private_commit`: only for private_ann profiles
- `client_ckks_storage` / `private_commit`: only for private_ann profiles
- `private_ann_ids_visible` / `private_commit`: single active session, single checkpoint owner
- `private_ann_ids_hidden` / `private_commit`: single active session, single checkpoint owner
- `managed_payload` / `private_abort`: only for private_ann profiles
- `trusted_ckks` / `private_abort`: only for private_ann profiles
- `client_ckks_storage` / `private_abort`: only for private_ann profiles
- `private_ann_ids_visible` / `private_abort`: single active session, single checkpoint owner
- `private_ann_ids_hidden` / `private_abort`: single active session, single checkpoint owner
- `managed_payload` / `private_recover`: only for private_ann profiles
- `trusted_ckks` / `private_recover`: only for private_ann profiles
- `client_ckks_storage` / `private_recover`: only for private_ann profiles
- `private_ann_ids_visible` / `private_recover`: single active session, single checkpoint owner
- `private_ann_ids_hidden` / `private_recover`: single active session, single checkpoint owner
- `managed_payload` / `create_export`: pins a revision; ciphertext only; whole or in pages
- `trusted_ckks` / `create_export`: pins a revision; ciphertext only; whole or in pages
- `client_ckks_storage` / `create_export`: pins a revision; ciphertext only; whole or in pages
- `private_ann_ids_visible` / `create_export`: blocks new sessions and pins a revision; owner keeps the matching checkpoint
- `private_ann_ids_hidden` / `create_export`: blocks new sessions and pins a revision; owner keeps the matching checkpoint
- `managed_payload` / `import`: creates a new collection/incarnation; records also need write_data
- `trusted_ckks` / `import`: creates a new collection/incarnation; records also need write_data
- `client_ckks_storage` / `import`: creates a new collection/incarnation; records also need write_data
- `private_ann_ids_visible` / `import`: creates an empty collection; the owner bulk-loads it
- `private_ann_ids_hidden` / `import`: creates an empty collection; the owner bulk-loads it
- `managed_payload` / `managed_decrypt`: trusted gateway decrypts; requires managed_decrypt
- `trusted_ckks` / `managed_decrypt`: no managed decryption authority in this profile
- `client_ckks_storage` / `managed_decrypt`: no managed decryption authority in this profile
- `private_ann_ids_visible` / `managed_decrypt`: no managed decryption authority in this profile
- `private_ann_ids_hidden` / `managed_decrypt`: no managed decryption authority in this profile
- `managed_payload` / `rotate_key`: new authority-signed manifest at the newest configured key epoch, then re-encrypts protected fields (data-key change)
- `trusted_ckks` / `rotate_key`: not in the initial release (spec §9)
- `client_ckks_storage` / `rotate_key`: not in the initial release (spec §9)
- `private_ann_ids_visible` / `rotate_key`: not in the initial release (spec §9)
- `private_ann_ids_hidden` / `rotate_key`: not in the initial release (spec §9)
- `managed_payload` / `search_batch`: send one search per query: eventual searches of the projection share no snapshot
- `trusted_ckks` / `search_batch`: one scan of one pinned revision for up to 32 queries; each query is authorized, single-use and answered like a single search
- `client_ckks_storage` / `search_batch`: opaque_storage_only: the server cannot score client CKKS ciphertexts
- `private_ann_ids_visible` / `search_batch`: private profiles search only through client ORAM sessions
- `private_ann_ids_hidden` / `search_batch`: private profiles search only through client ORAM sessions
<!-- capability-table:end -->

## 서비스 라우트 보충 (표 밖의 계약)

위 표는 `sec_protocol::capability`에서 생성된다. 아래는 표로 표현되지 않는 서비스 계약이며 직접 작성한다.

### 라우트 표 (스펙 §4.5, §11)

REST 라우트는 `crates/sec-service/src/rest/mod.rs`, gRPC 메서드는 `proto/qdrant_sec/v1/sec.proto`
(`qdrant_sec.v1.SecService`, 본문은 같은 JSON)에 있다. 두 경로는 같은 `commands::handle`을 호출한다
(`crates/sec-service/tests/grpc_parity.rs` `rest_and_grpc_are_equivalent`). 권한은 위 capability 표의 연산 권한이다.
"시험"의 `routes_*`는 `crates/sec-service/tests/routes_mem.rs` `every_route_on_memstore`와
`routes_pg.rs` `every_route_on_postgres`(PG)이며 둘 다 `tests/common/suite.rs`를 실행한다. 이 suite가 거치는 라우트는
`/healthz`, `/readyz`, capabilities, CKKS 공개 자료, collection 생성·manifest·삭제, records write/get/delete, search,
operation 조회·ack, export 생성·조회, import다. `search:batch`와 export 쪽·종료는 `batch_export_replay.rs`가 두 저장소에서 확인한다. private 세션 라우트(open/read/stage/commit/abort), `private/abandon`,
`query/{operation}`, `keys:rotate`는 이 suite에 없고 표에 적은 다른 시험이 확인한다. 그 외 시험은 해당 계약을 직접 확인하는 것이다.

| REST | gRPC | 연산(권한) | 프로파일 | 시험 |
| --- | --- | --- | --- | --- |
| `GET /sec/v1/capabilities` | `GetCapabilities` | 인증만 | 전체(호출자 tenant에 허용된 CKKS profile만 표시) | `routes_*`, `routes_mem.rs` `tenant_scoped_ckks_context_is_refused_to_other_tenants` |
| `GET /sec/v1/ckks/{context_digest}/public` | `GetCkksPublic` | 인증만(범위 밖 tenant는 `CONTEXT_MISMATCH`) | `trusted_ckks`, `client_ckks_storage` | `routes_mem.rs` 위 시험, `crates/sec-client/tests/ckks_profiles.rs`(OpenFHE) |
| `POST /sec/v1/collections` | `CreateCollection` | `create_collection`(create) | 전체 | `routes_*`, `crates/sec-policy/tests/rules.rs` |
| `GET /sec/v1/collections/{id}/manifest` | `GetManifest` | `get_manifest`(search) | 전체 | `routes_*` |
| `DELETE /sec/v1/collections/{id}` | `DeleteCollection` | `delete_collection`(delete) | 전체 | `routes_*`, `state_lifecycle.rs` `delete_is_retryable_and_cleaned_up_by_gc` |
| `POST /sec/v1/collections/{id}/records:write` | `WriteRecords` | `write_records`(write_data) | 비-private | `routes_*`, `crates/sec-client/tests/managed.rs`, `ckks_profiles.rs` |
| `POST /sec/v1/collections/{id}/records:delete` | `DeleteRecords` | `delete_records`(write_data) | 비-private | `routes_*` |
| `POST /sec/v1/collections/{id}/records:get` | `GetRecords` | `get_records`(read_ciphertext, 복호 시 + managed_decrypt) | 비-private | `routes_*`, `rules.rs` `decrypt_is_managed_payload_only` |
| `POST /sec/v1/collections/{id}/search` | `Search` | `search`(search) | `managed_payload`(Qdrant, eventual), `trusted_ckks`(전체 스캔) | `crates/sec-service/tests/managed_qdrant.rs`(Qdrant), `trusted_openfhe.rs`(OpenFHE), `routes_mem.rs` |
| `POST /sec/v1/collections/{id}/search:batch` | `SearchBatch` | `search_batch`(search) | `trusted_ckks`(검색 1~32개, 한 revision, 한 번의 스캔) | `batch_export_replay.rs` `batch_search_*`, `grpc_parity.rs`, `crates/sec-ckks/src/scan.rs` `shared_scan_answers_like_single_scans` |
| `POST /sec/v1/collections/{id}/query/{operation}` | `AdvancedQuery` | 고급 연산(search) | 현재 전부 `UNSUPPORTED_CAPABILITY` | `grpc_parity.rs` `rest_and_grpc_are_equivalent`(REST·gRPC 모두 `UNSUPPORTED_CAPABILITY`), `rules.rs` `advanced_command_only_names_advanced_operations` |
| `POST /sec/v1/collections/{id}/private/sessions` | `OpenPrivateSession` | kind별 `private_bulk_load`(write_data) / `private_open_session` / `private_recover`(search) | private | `crates/sec-service/tests/private_e2e.rs`, `crates/sec-client/tests/private_crash.rs` |
| `POST .../private/sessions/{sid}/read` | `ReadPrivateWindow` | `private_read`(search) | private | `private_e2e.rs` `read_retries_are_identical_and_tampered_commits_are_refused` |
| `POST .../private/sessions/{sid}/stage` | `StagePrivateBuckets` | `private_commit`(search) | private | `private_e2e.rs`, `private_crash.rs` |
| `POST .../private/sessions/{sid}/commit` | `CommitPrivateSession` | `private_commit`(search) | private | `private_e2e.rs`, `private_crash.rs` |
| `POST .../private/sessions/{sid}/abort` | `AbortPrivateSession` | `private_abort`(search) | private | `private_e2e.rs`, `private_crash.rs` `after_intent` |
| `POST /sec/v1/collections/{id}/private/abandon` | `AbandonPrivateOperations` | `private_abort`(search) | private | `private_e2e.rs` `opens_are_owner_signed_idempotent_and_abandonable`, `private_crash.rs` `journal_lost` |
| `GET /sec/v1/operations/{request_id}?collection_id={id}` | `GetOperation` | `get_operation`(search) | 전체 | `routes_*`, `private_crash.rs` |
| `POST /sec/v1/operations/{request_id}/ack` | `AckOperation` | `ack_operation`(search) | 전체 | `private_e2e.rs` `ids_hidden_genesis_many_searches_receipts_and_acks` |
| `POST /sec/v1/collections/{id}/exports` | `CreateExport` | `create_export`(export) | 전체 | `routes_*`, `private_e2e.rs` `private_export_pins_roots_and_checkpoint` |
| `POST /sec/v1/exports/{export_id}/page` | `GetExportPage` | `create_export`(export). `paged` export의 다음 쪽 | 전체 | `batch_export_replay.rs` `paged_export_*`, `crates/sec-client/tests/freshness_export.rs` |
| `POST /sec/v1/exports/{export_id}/finish` | `FinishExport` | `create_export`(export). `completed`·`aborted` | 전체 | 위와 같음 |
| `GET /sec/v1/exports/{export_id}?collection_id={id}` | `GetExport` | export(`collection_id`는 필수. 호출자 tenant의 collection이 아니면 `NOT_FOUND`) | 전체 | `routes_*` |
| `POST /sec/v1/imports` | `Import` | `import`(create + restore, 레코드가 있으면 + write_data) | 전체 | `routes_*`, `rules.rs` `create_and_import_refuse_existing_collections` |
| `POST /sec/v1/collections/{id}/keys:rotate` | `RotateKey` | `rotate_key`(rotate_key) | `managed_payload` | `routes_mem.rs` `rotate_key_reseals_under_the_new_epoch`, `state_lifecycle.rs` `interrupted_rotation_resumes_with_the_same_request_id` |
| `/compat/qdrant/...` | — | 보안 collection: search, 일반 collection 중계: 종류별 | `managed_payload`, 중계(기본 꺼짐) | `crates/sec-service/tests/compat_proxy.rs`(Qdrant) |
| `GET /healthz`, `GET /readyz` | — | 인증 없음. `/readyz`의 backend 검사(DB·Qdrant·CKKS worker·감사 로그)는 1초 캐시·단일 실행·검사당 2초 제한 | — | `routes_*`, `transport_limits.rs` `readyz_burst_probes_backends_once` |

`listen.metrics`를 설정하면 별도 리스너가 `GET /metrics`(Prometheus text, 인증 없음)만 제공한다(`transport_limits.rs`
`metrics_count_results_and_refusals`, OPERATIONS.md §8).

별도의 bulk load 라우트는 없다. private bulk load는 `OpenPrivateSession(kind = genesis)` + stage + commit이다.
오류 코드와 HTTP 상태는 `crates/sec-protocol/src/error.rs`(`ErrorCode::http_status`)가 정한다.

### 추가 라우트

| 라우트 | 명령 | 비고 |
| --- | --- | --- |
| `POST /sec/v1/collections/{id}/private/abandon` | `abandon_private_operations` (gRPC 동일 이름) | owner가 `PRIVATE_ABANDON`(request_id, baseline_revision, expires_at_unix_ms)을 서명한다. 서명된 요청은 한 번만 실행된다(재전송은 `abandoned: 0`과 처음 공개된 `revealed_windows`). 미해결 private 세션을 commit 없이 포기한다. 응답 `revealed_windows`는 포기한 세션들이 기록한 read window이고, 클라이언트는 그 leaf를 refresh로 재무작위화한다. 권한은 `search`. `docs/RECOVERY.md` §7.1, §7.2 |
| `POST /sec/v1/collections/{id}/query/{operation}` | `advanced_query` | 표의 고급 연산(`sec_policy::ADVANCED_OPERATIONS`: `recommend`, `discover`, `facet` 등)을 이름으로 받는다. 본문은 해석하지 않는다. 현재 모든 프로파일에서 `UNSUPPORTED_CAPABILITY`다. 고급 연산이 아닌 이름(`search` 포함)은 `INVALID_ARGUMENT`다 |

`POST .../private/sessions`(open)는 owner 서명(`PRIVATE_OPEN`)과 `baseline_revision`, `expires_at_unix_ms`를 요구한다. 서명이 틀리면 `SIGNATURE_INVALID`, baseline이 head와 다르면 `STALE_REVISION`, 만료 창 밖이면 `INVALID_ARGUMENT`, 이미 끝난 세션을 연 서명 요청을 다시 보내면 `REPLAY_CONFLICT`다(`docs/RECOVERY.md` §4.2).

### 프로파일 계약 보충

- **`client_ckks_storage` context**: 매니페스트의 CKKS context는 클라이언트가 비밀 키를 가진 자신의 context
  (`ClientCkksContext`)다. 서비스는 profile을 모르거나, `dimension`이 profile slot 수를 넘거나, digest가 설정된
  서비스 context(`trusted_ckks` worker 키)와 같으면 생성을 거부한다(`check_client_ckks_context`,
  `CONTEXT_MISMATCH`/`INVALID_ARGUMENT`). 서비스에 CKKS worker가 없어도 이 프로파일은 동작한다.
- **`client_ckks_storage` 레코드 version**: `write_records`의 레코드마다 `owner_version`(u64)이 있어야 하고(없으면
  `INVALID_ARGUMENT`), owner 서명(`record-signature/2`)이 이를 묶는다. 그 논리 ID에 지금까지 쓰인 가장 높은 version(삭제·GC 뒤에도 유지) 이하이면 `STALE_REVISION`, 요청의
  `expected_revision`은 현재 revision과 같아야 한다. `get_records`·export 응답은 `owner_version`을 돌려주고 SDK가 서명과
  freshness 기준점으로 검사한다(SECURITY_MODEL §2.3). 다른 프로파일의 레코드에 `owner_version`이 있으면
  `INVALID_ARGUMENT`.
- **`trusted_ckks` 다중 질의 batch**: `search:batch`는 검색 1~32개(`MAX_SEARCH_BATCH`)를 한 revision에서 한 번의 전체 스캔으로
  답한다. 각 검색은 `search`와 같은 본문이고(서명된 질의면 서명·만료·단일 사용도 각각 검사), 결과는 순서대로 온다. 평가는
  질의마다 따로 하므로 각 결과는 그 검색을 혼자 보냈을 때와 같다. 전부 성공하거나 전부 실패하며, `revision`을 준 검색은 모두
  같은 값이어야 한다. 예산(`[ckks.query_budget]`)은 검색 수만큼 센다. 서비스는 어떤 질의들이 한 요청으로 묶였는지 안다.

### `request_id` 멱등성 (스펙 §11)

| 명령 | 같은 `request_id` 재시도 |
| --- | --- |
| `write_records`, `delete_records`, `private_commit` | 같은 canonical digest면 저장된 서명 receipt를 돌려준다. 다른 digest면 `REPLAY_CONFLICT` |
| `private_open_session` | 같은 kind·owner면 같은 grant를 돌려준다. 다르면 `REPLAY_CONFLICT`. Recovery가 아직 lease 중인 원 세션과 같은 id를 쓰면 `LEASE_FENCED` |
| `create_collection`, `import` | 같은 매니페스트면 같은 collection을 돌려주거나 중단된 import를 이어 간다. 이미 레코드를 받은 import를 다른 `request_id`로 다시 보내면 `ALREADY_EXISTS` |
| `create_export` | 같은 요청(같은 tenant·revision·`paged`)이면 같은 export의 같은 서명된 매니페스트를 돌려주고, 끝났거나 만료된 export면 상태가 그대로인 한 다시 고정한다. 한 응답 export의 재시도는 항목도 다시 돌려주고, 먼저 보낸 것이 아직 만들어지는 중이면 `OUTCOME_PENDING`이다. 다른 요청이면 `REPLAY_CONFLICT`, 고정했던 상태나 매니페스트가 더는 없으면(키 회전은 만들어지는 중인 export에도 해당한다) `STALE_REVISION`이다(`docs/RECOVERY.md` §10) |
| `rotate_key` | 결과를 저장해 돌려주는 방식의 멱등은 아니지만 수렴한다. 매니페스트 전환은 `request_id`에서 유도한 하위 id로 한 번만 commit되고, 재시도는 설정된 최신 epoch로 아직 봉인되지 않은 레코드만 다시 봉인한다. 재봉인 batch의 하위 id와 digest는 batch 내용(key id, 목표 epoch, logical id와 각 레코드의 version generation 목록)에서 유도하므로(`rotate_key_v3`), 중단된 rotation을 같은 `request_id`로 재시도해도 앞선 시도가 commit한 batch와 충돌하지 않고 이어서 진행한다. rotation 뒤 옛 epoch로 다시 쓰인 레코드(rotation 전 매니페스트로 계획된 쓰기)는 version이 달라 새 하위 요청이 되므로, 같은 id 집합이어도 commit된 batch의 영수증 재응답으로 끝나지 않고 다시 봉인된다(`routes_mem.rs` `rotate_key_reseals_under_the_new_epoch`). collection은 keyset cursor로 한 번 훑고 끝에서 처음부터 한 번 더 확인한다. 결과는 `get_manifest`로 확인한다 |
| `delete_collection` | `request_id`(쿼리 매개변수)로 멱등이다. 삭제한 요청과 같은 `request_id`의 재시도는 같은 응답(`status: deleted`)을 받고 남은 projection 삭제를 다시 시도한다. 다른 `request_id`나 `request_id` 없는 요청(서버가 무작위 id를 만든다)은 이미 삭제된 collection에 `NOT_FOUND`다. 삭제 수명주기는 RECOVERY §11.3 |
| 읽기(`get_records`, `search`, `private_read`, `get_manifest` 등) | 상태를 바꾸지 않으므로 `request_id`를 저장하지 않는다. `trusted_ckks` 검색은 서명된 query의 `request_id`를 DB에 예약해 만료까지 한 번만 받는다(`docs/SECURITY_MODEL.md` §4) |

`create_export`·`rotate_key`·`delete_collection`은 §11의 `RequestMeta` binding(policy digest, expected revision, expiry, nonce)을 받지 않는다. 이 차이는 `docs/SECURITY_MODEL.md` §9 "요청 binding"과 `docs/RECOVERY.md` §14에 있다.

### 할당량

`[quotas]`(tenant별)와 `[ckks.query_budget]`(컬렉션별)을 넘은 요청은 `BUDGET_EXCEEDED`다. DB에서 모든 인스턴스를 합쳐 센다
(`transport_limits.rs` `configured_quotas_are_enforced`, conformance). import와 `rotate_key`는 중간에 멈출 수 있고, 여유가 생긴 뒤 같은
요청을 다시 보내면 이어진다. 기본값과 의미는 `deploy/qdrant-sec.example.toml`, 근거는 `docs/SECURITY_MODEL.md` §9 "할당량".

### 크기 한도

- 서비스 설정 `limits.max_request_bytes`는 decode 전에 요청 본문을 제한한다. gRPC frame이 한도를 넘으면 `OUT_OF_RANGE`(grpc-status 11)와 `x-sec-error-code: LIMIT_EXCEEDED`를 돌려준다.
- 매니페스트 `public_fields`의 경로 첫 segment는 예약 접두어 `_sec_`로 시작할 수 없다(projection payload의 서비스 필드와 충돌). 생성·import에서 `INVALID_ARGUMENT`다(`sec_protocol::manifest::RESERVED_FIELD_PREFIX`).

### 요청 admission과 시한

REST와 gRPC는 같은 순서로 요청을 받아들인다. 본문은 인증과 permit이 끝난 뒤에만 읽는다.

1. 전역 permit(`limits.global_concurrency`). 없으면 `UNAVAILABLE`.
2. bearer 인증. 실패하면 `UNAUTHENTICATED`(gRPC는 본문 frame을 읽지 않고 답한다). `audit.on_failure = "fail_closed"`이고 감사 로그가 실패한 뒤이면 `UNAVAILABLE`.
3. tenant permit(`limits.tenant_concurrency`, 기본 전역의 3/4). 없으면 `UNAVAILABLE`("tenant is at its concurrency limit").
4. 본문을 route 한도까지 `limits.body_read_timeout_ms`(기본 30000) 안에 읽는다. 넘으면 `LIMIT_EXCEEDED`, 늦으면 `UNAVAILABLE`.
5. 명령 실행. 요청 전체가 `limits.request_timeout_ms`(기본 300000)를 넘으면 `OUTCOME_PENDING`(결과 불명. 같은 `request_id`로 재시도).

gRPC listener는 연결당 HTTP/2 stream을 `limits.grpc_max_concurrent_streams`(기본 64)로 제한하고 keepalive ping을 보낸다.
PostgreSQL은 `[database]`의 `connect_timeout_ms`(10000), `pool_wait_timeout_ms`(10000), `statement_timeout_ms`(60000), `lock_timeout_ms`(20000), `idle_in_transaction_timeout_ms`(60000)로 제한되고, 이 시한은 `UNAVAILABLE`이다. `qdrant-sec db migrate`는 시한 없이 실행되므로 서비스 시작 전에 실행한다.
`SIGTERM`·`SIGINT`를 받으면 새 연결을 받지 않고 처리 중인 요청을 `listen.shutdown_grace_ms`(기본 30000)까지 기다린 뒤 감사 로그를 닫고 종료 코드 0으로 끝난다.

저장소 링크: `database.tls`(`auto` 기본, `verify_full`, `disable`)와 `database.ca_file`, `qdrant.ca_file`과 `qdrant.allow_insecure_http`(원격 `http://` 허용, 기본 거부). 규칙은 `docs/SECURITY_MODEL.md` §1.
- collection 데이터를 담은 응답이 매니페스트의 `limits.max_response_bytes`를 넘으면(예: 큰 export) `LIMIT_EXCEEDED`다. 큰 collection은 `paged: true` export로 받는다(RECOVERY.md §10). export는 레코드를 쪽 단위로 읽으며 크기를 누적해 한도를 넘는 즉시 중단하므로 서버 메모리도 이 한도 안이다.
- CKKS 컬렉션의 생성·import·reincarnate는 worker context의 공개 재료·평가 키 크기가 매니페스트의 `max_public_context_bytes`·`max_eval_key_bytes`를 넘으면 `LIMIT_EXCEEDED`다.
- `sec-client`는 응답을 `max_response_bytes`(기본 256 MiB, builder로 변경)까지만 받는다. 넘으면 `LIMIT_EXCEEDED`다.
- private 클라이언트의 stage chunk는 bucket 수(`stage_chunk_buckets`)와 바이트(`stage_chunk_bytes`, 기본 16 MiB)로 나뉜다. `stage_chunk_bytes`는 서버 `max_request_bytes`의 약 60% 이하로 둔다.

### Qdrant 호환 프록시 (`/compat/qdrant`)

- 보안 collection(`managed_payload`)은 `points/query`와 `points` retrieve만 매핑한다. 나머지는 `UNSUPPORTED_CAPABILITY`다.
- 일반 Qdrant collection 중계(`compat.passthrough`)는 **기본 꺼짐**이다. 켜면 collection 이름에 tenant별 namespace(`t<16 hex>_`)를 붙여 전달하고, URL과 본문의 collection 참조를 모두 바꾼다. 목록은 호출자 namespace만 보여 준다. 다른 tenant의 일반 collection은 `404`다. `secp_` 접두어는 항상 거부한다.

## 평가 grid와 지원 규모 (스펙 §22)

`docs/PRIVATE_INDEX.md` §13.5와 아래 두 시험이 `N ∈ {1k, 10k, 100k} × d ∈ {128, 768, 1536} × corpus ∈ {uniform,
clustered, duplicate, near_tie, outlier}`의 모든 칸을 passed / failed / aborted(사유)로 기록한다. CI `integration`
잡이 실행하고 `target/quality-grid/`를 artifact `quality-grid`로 올린다(private: N=1k, 칸당 900초
`SEC_GRID_N=1000 SEC_GRID_CELL_TIMEOUT_S=900`; CKKS: N=1k, 질의 2개. N=10k 칸은 CI가 돌리지 않고 아래처럼 수동으로
측정한 값이다. N=100k를 포함한 전체 grid는 기본값으로 수동 실행한다). 칸 하나가 실패해도 CI는 실패하지 않는다. 결과는 기록이고, 지원 규모 선언의 근거다.

```sh
cargo test --release -p sec-private-index --test quality_grid -- --ignored --nocapture
SEC_OPENFHE_WORKER=... cargo test --release -p sec-ckks --test quality_grid -- --ignored --nocapture
# 범위: SEC_GRID_N, SEC_GRID_D, SEC_GRID_CORPORA, SEC_GRID_QUERIES, SEC_GRID_CELL_TIMEOUT_S, SEC_GRID_MEM_BUDGET_MB
```

| 시험 | 통과 기준 | 측정값 |
| --- | --- | --- |
| `crates/sec-private-index/tests/quality_grid.rs` | recall@10 평균 ≥ 0.95, p10 ≥ 0.90 (점수 기준, 동점 허용) | 지연 p50/p95/p99, 처리량, 질의당 전송 바이트, peak RSS, build 시간, checkpoint 크기·로드 시간, 복구 시간 |
| `crates/sec-ckks/tests/quality_grid.rs` | 최대 절대 오차 ≤ 1e-4, 반환 hit이 평문 10번째 점수 − 2e-4 이상 | 지연 p50/p95/p99, 처리량, 암호문 바이트/point, 암호화 시간, peak RSS |

### 측정 결과 (private 2026-12-13, CKKS 2026-12-12; 4코어·15 GiB 개발 머신, 다른 빌드·시험과 동시 실행, PostgreSQL·Qdrant 없이 FakeServer)

N=1k 행은 read window bucket 생략을 넣은 뒤 다시 잰 값이고, N=10k 행은 생략 전 측정값이다(아래 "read window bucket 생략" 참고).

**private ANN** (`private_ann_ids_hidden`, cosine, k=10, 질의 20개; N=1k 행은 CI grid와 같은 설정, N=10k 행은 수동 측정). grid 파라미터(`quality_grid.rs` `cell_params`)는
권장 파라미터 `sec_private_index::tuning::recommended`(`docs/PRIVATE_INDEX.md` §13.2)다: HNSW `m`=16,
`ef_construction`=200, `L = ceil(log_16 N)`(N=1k 3, 10k 4), `F`=32; Z=4, 트리 높이 `ceil(log2(2N/Z))`; `P`=64,
`upper`=2, `base = ceil(f·N/64) + 1`, `ef_search = base × 64`, `R_r`=2, `P_r`=5. 층 0 fetch 비율 `f`는 d=128에서
N=1k 0.85, N=10k 0.5, d ≥ 512에서 1.0(그래프 전체 순회)이다. 시간 상한은 칸당 600–1500초로 늘려 실행했다. 열:
recall@10 평균/p10, 지연 ms p50/p95/p99, 질의당 전송 MB, peak RSS MiB(클라이언트와 FakeServer를 함께 담은 시험
프로세스), build 초, 사유.

| N | d | corpus | 결과 | recall 평균 / p10 | 지연 p50 / p95 / p99 | MB/질의 | RSS MiB | build s | 사유 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1000 | 128 | uniform | passed | 0.995 / 1.00 | 69 / 87 / 88 | 6.4 | 38 | 0 |  |
| 1000 | 128 | clustered | passed | 1.000 / 1.00 | 69 / 83 / 84 | 6.4 | 38 | 0 |  |
| 1000 | 128 | duplicate | passed | 1.000 / 1.00 | 72 / 99 / 138 | 6.4 | 38 | 0 |  |
| 1000 | 128 | near_tie | passed | 1.000 / 1.00 | 64 / 81 / 149 | 6.4 | 38 | 0 |  |
| 1000 | 128 | outlier | passed | 1.000 / 1.00 | 71 / 94 / 132 | 6.4 | 38 | 0 |  |
| 1000 | 768 | uniform | passed | 1.000 / 1.00 | 246 / 312 / 340 | 27.1 | 179 | 2 |  |
| 1000 | 768 | clustered | passed | 1.000 / 1.00 | 215 / 249 / 269 | 27.1 | 145 | 1 |  |
| 1000 | 768 | duplicate | passed | 1.000 / 1.00 | 190 / 228 / 234 | 27.2 | 192 | 1 |  |
| 1000 | 768 | near_tie | passed | 1.000 / 1.00 | 202 / 215 / 255 | 27.1 | 145 | 1 |  |
| 1000 | 768 | outlier | passed | 1.000 / 1.00 | 192 / 230 / 230 | 27.1 | 179 | 1 |  |
| 1000 | 1536 | uniform | passed | 1.000 / 1.00 | 395 / 448 / 473 | 51.7 | 241 | 3 |  |
| 1000 | 1536 | clustered | passed | 1.000 / 1.00 | 372 / 438 / 474 | 51.8 | 243 | 3 |  |
| 1000 | 1536 | duplicate | passed | 1.000 / 1.00 | 422 / 455 / 464 | 51.9 | 241 | 3 |  |
| 1000 | 1536 | near_tie | passed | 1.000 / 1.00 | 411 / 457 / 510 | 51.9 | 257 | 2 |  |
| 1000 | 1536 | outlier | passed | 1.000 / 1.00 | 391 / 444 / 448 | 51.8 | 240 | 3 |  |
| 10000 | 128 | uniform | passed | 0.980 / 0.90 | 1304 / 1430 / 1619 | 188.7 | 461 | 10 |  |
| 10000 | 128 | clustered | passed | 1.000 / 1.00 | 1291 / 1336 / 1351 | 188.6 | 461 | 6 |  |
| 10000 | 128 | duplicate | passed | 1.000 / 1.00 | 1126 / 1307 / 1325 | 188.6 | 461 | 7 |  |
| 10000 | 128 | near_tie | passed | 1.000 / 1.00 | 1186 / 1315 / 1320 | 188.7 | 461 | 6 |  |
| 10000 | 128 | outlier | passed | 1.000 / 1.00 | 1310 / 1358 / 1496 | 188.8 | 461 | 8 |  |
| 10000 | 768 | uniform | passed | 1.000 / 1.00 | 5680 / 6420 / 6733 | 1342.2 | 1669 | 40 |  |
| 10000 | 768 | clustered | passed | 1.000 / 1.00 | 5700 / 6130 / 6248 | 1342.5 | 1906 | 27 |  |
| 10000 | 768 | duplicate | passed | 1.000 / 1.00 | 4930 / 5518 / 5612 | 1342.2 | 1670 | 29 |  |
| 10000 | 768 | near_tie | passed | 1.000 / 1.00 | 5184 / 5825 / 5848 | 1342.3 | 1664 | 22 |  |
| 10000 | 768 | outlier | passed | 1.000 / 1.00 | 5901 / 6790 / 6898 | 1342.8 | 1665 | 26 |  |
| 10000 | 1536 | uniform | passed | 1.000 / 1.00 | 9944 / 11686 / 11695 | 2546.8 | 3113 | 87 |  |
| 10000 | 1536 | clustered | passed | 1.000 / 1.00 | 9083 / 10022 / 10264 | 2547.5 | 3001 | 53 |  |
| 10000 | 1536 | duplicate | passed | 1.000 / 1.00 | 9217 / 10154 / 10228 | 2545.8 | 3109 | 55 |  |
| 10000 | 1536 | near_tie | passed | 1.000 / 1.00 | 9976 / 11226 / 11948 | 2546.0 | 3001 | 46 |  |
| 10000 | 1536 | outlier | passed | 1.000 / 1.00 | 9099 / 10257 / 10588 | 2545.8 | 3097 | 49 |  |

N=10k d=1536 outlier는 첫 실행에서 디스크가 가득 차(`local state storage failed`) 중단돼 같은 바이너리로 다시 실행한
값이다. N=100k는 이 파라미터로 측정하지 않았다(d=128의 권장 예산은 N의 25%로 약 25,000 fetch, 개발 머신 디스크
부족). CI는 N=1k grid만 돌린다(`SEC_GRID_N=1000 SEC_GRID_CELL_TIMEOUT_S=900`, 약 2–3분). N=10k 칸은 칸당 3–7분이라
수동으로 `SEC_GRID_N=10000 SEC_GRID_CELL_TIMEOUT_S=1200`을 지정해 release 모드로 측정한다.

- recall은 층 0 fetch 예산이 결정한다. HNSW 그래프와 planner는 예산이 없으면 교과서 HNSW와 같은 recall을 낸다
  (`docs/PRIVATE_INDEX.md` §13.2). 권장 예산의 대가는 전송량과 지연이다. 균일 분포가 아닌 데이터는 N=10k에서 N의
  20% 예산으로도 목표를 만족하므로(같은 §13.2 표) 실제 임베딩은 자기 데이터로 측정한 뒤 예산을 줄일 수 있다.
- **read window bucket 생략(2026-12-13):** 서버가 같은 transcript의 앞선 window가 이미 보낸 bucket을 다시 보내지
  않는다(`docs/PRIVATE_INDEX.md` §7.5, §13.5). 같은 실행에서 잰 질의당 바이트(생략 후 / 생략 없음): N=1k d=128 6.4 /
  17.8 MB, d=768 27.1 / 82.2 MB, d=1536 51.8 / 157 MB(각 5 corpus, recall 모두 통과), N=10k d=128 clustered 75.0 /
  185.0 MB(recall 1.0, p50 1735 ms). N=10k d=768·1536은 생략 뒤 다시 재지 않았다. writeback은 줄지 않는다.
- peak RSS는 클라이언트와 FakeServer를 함께 담은 시험 프로세스 값이다. FakeServer는 읽을 수 없는 bucket 버전과 끝난
  세션의 stage 사본을 정리한다.

**trusted CKKS** (`ckks-v2-n8192-d2-s50`, 실제 OpenFHE worker, 전체 스캔, 질의 2개, N=1,000): d ∈ {128, 768, 1536} × 5 corpus
15칸 모두 통과. 최대 절대 오차 d=128 ≤ 5.5e-8, d=768 ≤ 4.3e-7, d=1536 ≤ 8.8e-7(기준 1e-4), 순위 조건 모두 만족.
질의 지연 13–22초(N=1,000, private grid와 동시에 실행), 처리량 0.05–0.08 qps, 암호문 394,463 B/point, 1,000개 암호화
2.8–3.2초, peak RSS(시험 프로세스) 500–610 MiB. N=10k·100k는 이 실행에서 측정하지 않았다(질의당 시간이 N에 비례하므로
N=10k에서 약 2–3분/질의로 추정, 측정값 아님).

### 지원 규모 선언

스펙 §22에 따라 **통과한 칸만** 지원 규모로 선언한다.

| 프로파일 | 선언하는 지원 규모 | 근거 / 선언하지 않는 범위 |
| --- | --- | --- |
| `private_ann_*` | **N ∈ {1,000, 10,000}, d ∈ {128, 768, 1536}**, 다섯 corpus 모두(균일 분포 포함), 권장 파라미터(`tuning::recommended`, `PrivateParamsBuilder` 기본값) | 위 30칸이 모두 통과했다(N=10k 15칸은 수동 측정이고 CI는 N=1k 15칸만 다시 확인한다). 측정한 N에만 선언한다(그 사이 N은 같은 규칙의 예산으로 통과할 것으로 보지만 측정값은 아니다). 비용: N=10k에서 질의당 189 MB(d=128)–2.5 GB(d=1536), 1.1–10초(FakeServer, 네트워크 없음, bucket 생략 전 측정. 생략 뒤 N=10k d=128은 75 MB). 예산을 줄이면(`fetch_fraction`, `budget`) 균일 분포 recall이 §13.2 표대로 떨어지므로 다시 측정해야 한다. N=100k는 측정하지 않았으므로 선언하지 않는다 |
| `trusted_ckks` | **N ≤ 1,000, d ≤ 1,536** | 15칸 모두 통과. 더 큰 N은 측정하지 않았으므로 선언하지 않는다 |
| `managed_payload` | grid 대상 아님 | 검색은 Qdrant 평문 projection(eventual)이며 recall은 Qdrant HNSW의 성질이다 |

DB WAL 바이트는 private grid가 FakeServer를 쓰므로 기록하지 않았다(null). PostgreSQL 경유 측정은 `sec-service` 시험
범위에서만 한다.

## Python 바인딩 (스펙 §8)

`crates/sec-client-py`(pyo3 + maturin, 모듈 `qdrant_sec`)가 `sec-client`를 감싼다. 서명·정규 인코딩·AEAD·ORAM
상태와 복구는 Rust 코드가 그대로 수행한다. 노출 범위와 빌드는 `crates/sec-client-py/README.md`, 시험은
`tools/dev/python-smoke.sh`(CI `core` 잡: wheel 빌드, dev 서비스 기동, private 컬렉션 생성·bulk build·검색·재열기).
현재 바인딩은 private 컬렉션 흐름(복구 결과 dict 포함), 일반 REST 명령(JSON: 레코드 쓰기·조회·삭제, 검색,
`meta`, operation 조회·ack), owner 키·매니페스트·레코드 서명만 노출한다. 관리형 레코드 빌더, export/import, CKKS
로컬 암호화와 `RecordFreshness` 기준점은 Rust SDK에만 있다.

