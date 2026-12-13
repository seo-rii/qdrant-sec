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
- `managed_payload` / `create_export`: pins a revision; ciphertext only
- `trusted_ckks` / `create_export`: pins a revision; ciphertext only
- `client_ckks_storage` / `create_export`: pins a revision; ciphertext only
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
<!-- capability-table:end -->

## 서비스 라우트 보충 (표 밖의 계약)

위 표는 `sec_protocol::capability`에서 생성된다. 아래는 표로 표현되지 않는 서비스 계약이며 직접 작성한다.

### 라우트 표 (스펙 §4.5, §11)

REST 라우트는 `crates/sec-service/src/rest/mod.rs`, gRPC 메서드는 `proto/qdrant_sec/v1/sec.proto`
(`qdrant_sec.v1.SecService`, 본문은 같은 JSON)에 있다. 두 경로는 같은 `commands::handle`을 호출한다
(`crates/sec-service/tests/grpc_parity.rs` `rest_and_grpc_are_equivalent`). 권한은 위 capability 표의 연산 권한이다.
"시험"의 `routes_*`는 `crates/sec-service/tests/routes_mem.rs` `every_route_on_memstore`와
`routes_pg.rs` `every_route_on_postgres`(PG)이며 모든 라우트를 거친다. 그 외 시험은 해당 계약을 직접 확인하는 것이다.

| REST | gRPC | 연산(권한) | 프로파일 | 시험 |
| --- | --- | --- | --- | --- |
| `GET /sec/v1/capabilities` | `GetCapabilities` | 인증만 | 전체(호출자 tenant에 허용된 CKKS profile만 표시) | `routes_*`, `routes_mem.rs` `tenant_scoped_ckks_context_is_refused_to_other_tenants` |
| `GET /sec/v1/ckks/{context_digest}/public` | `GetCkksPublic` | 인증만(범위 밖 tenant는 `CONTEXT_MISMATCH`) | `trusted_ckks`, `client_ckks_storage` | `routes_mem.rs` 위 시험, `crates/sec-client/tests/ckks_profiles.rs`(OpenFHE) |
| `POST /sec/v1/collections` | `CreateCollection` | `create_collection`(create) | 전체 | `routes_*`, `crates/sec-policy/tests/rules.rs` |
| `GET /sec/v1/collections/{id}/manifest` | `GetManifest` | `get_manifest`(search) | 전체 | `routes_*` |
| `DELETE /sec/v1/collections/{id}` | `DeleteCollection` | `delete_collection`(delete) | 전체 | `routes_*` |
| `POST /sec/v1/collections/{id}/records:write` | `WriteRecords` | `write_records`(write_data) | 비-private | `routes_*`, `crates/sec-client/tests/managed.rs`, `ckks_profiles.rs` |
| `POST /sec/v1/collections/{id}/records:delete` | `DeleteRecords` | `delete_records`(write_data) | 비-private | `routes_*` |
| `POST /sec/v1/collections/{id}/records:get` | `GetRecords` | `get_records`(read_ciphertext, 복호 시 + managed_decrypt) | 비-private | `routes_*`, `rules.rs` `decrypt_is_managed_payload_only` |
| `POST /sec/v1/collections/{id}/search` | `Search` | `search`(search) | `managed_payload`(Qdrant, eventual), `trusted_ckks`(전체 스캔) | `crates/sec-service/tests/managed_qdrant.rs`(Qdrant), `trusted_openfhe.rs`(OpenFHE), `routes_mem.rs` |
| `POST /sec/v1/collections/{id}/query/{operation}` | `AdvancedQuery` | 고급 연산(search) | 현재 전부 `UNSUPPORTED_CAPABILITY` | `routes_*`, `rules.rs` `advanced_command_only_names_advanced_operations` |
| `POST /sec/v1/collections/{id}/private/sessions` | `OpenPrivateSession` | kind별 `private_bulk_load`(write_data) / `private_open_session` / `private_recover`(search) | private | `crates/sec-service/tests/private_e2e.rs`, `crates/sec-client/tests/private_crash.rs` |
| `POST .../private/sessions/{sid}/read` | `ReadPrivateWindow` | `private_read`(search) | private | `private_e2e.rs` `read_retries_are_identical_and_tampered_commits_are_refused` |
| `POST .../private/sessions/{sid}/stage` | `StagePrivateBuckets` | `private_commit`(search) | private | `private_e2e.rs`, `private_crash.rs` |
| `POST .../private/sessions/{sid}/commit` | `CommitPrivateSession` | `private_commit`(search) | private | `private_e2e.rs`, `private_crash.rs` |
| `POST .../private/sessions/{sid}/abort` | `AbortPrivateSession` | `private_abort`(search) | private | `private_e2e.rs`, `private_crash.rs` `after_intent` |
| `POST /sec/v1/collections/{id}/private/abandon` | `AbandonPrivateOperations` | `private_abort`(search) | private | `private_e2e.rs` `opens_are_owner_signed_idempotent_and_abandonable`, `private_crash.rs` `journal_lost` |
| `GET /sec/v1/operations/{request_id}?collection_id={id}` | `GetOperation` | `get_operation`(search) | 전체 | `routes_*`, `private_crash.rs` |
| `POST /sec/v1/operations/{request_id}/ack` | `AckOperation` | `ack_operation`(search) | 전체 | `private_e2e.rs` `ids_hidden_genesis_many_searches_receipts_and_acks` |
| `POST /sec/v1/collections/{id}/exports` | `CreateExport` | `create_export`(export) | 전체 | `routes_*`, `private_e2e.rs` `private_export_pins_roots_and_checkpoint` |
| `GET /sec/v1/exports/{export_id}` | `GetExport` | export | 전체 | `routes_*` |
| `POST /sec/v1/imports` | `Import` | `import`(create + restore, 레코드가 있으면 + write_data) | 전체 | `routes_*`, `rules.rs` `create_and_import_refuse_existing_collections` |
| `POST /sec/v1/collections/{id}/keys:rotate` | `RotateKey` | `rotate_key`(rotate_key) | `managed_payload` | `routes_mem.rs` `rotate_key_reseals_under_the_new_epoch` |
| `/compat/qdrant/...` | — | 보안 collection: search, 일반 collection 중계: 종류별 | `managed_payload`, 중계(기본 꺼짐) | `crates/sec-service/tests/compat_proxy.rs`(Qdrant) |
| `GET /healthz`, `GET /readyz` | — | 인증 없음 | — | `routes_*` |

별도의 bulk load 라우트는 없다. private bulk load는 `OpenPrivateSession(kind = genesis)` + stage + commit이다.
오류 코드와 HTTP 상태는 `crates/sec-protocol/src/error.rs`(`ErrorCode::http_status`)가 정한다.

### 추가 라우트

| 라우트 | 명령 | 비고 |
| --- | --- | --- |
| `POST /sec/v1/collections/{id}/private/abandon` | `abandon_private_operations` (gRPC 동일 이름) | owner가 `PRIVATE_ABANDON`(request_id, baseline_revision, expires_at_unix_ms)을 서명한다. 서명된 요청은 한 번만 실행된다(재전송은 `abandoned: 0`). 미해결 private 세션을 commit 없이 포기한다. 권한은 `search`. `docs/RECOVERY.md` §7.1 |
| `POST /sec/v1/collections/{id}/query/{operation}` | `advanced_query` | 표의 고급 연산(`sec_policy::ADVANCED_OPERATIONS`: `recommend`, `discover`, `facet` 등)을 이름으로 받는다. 본문은 해석하지 않는다. 현재 모든 프로파일에서 `UNSUPPORTED_CAPABILITY`다. 고급 연산이 아닌 이름(`search` 포함)은 `INVALID_ARGUMENT`다 |

`POST .../private/sessions`(open)는 owner 서명(`PRIVATE_OPEN`)과 `baseline_revision`, `expires_at_unix_ms`를 요구한다. 서명이 틀리면 `SIGNATURE_INVALID`, baseline이 head와 다르면 `STALE_REVISION`, 만료 창 밖이면 `INVALID_ARGUMENT`, 이미 끝난 세션을 연 서명 요청을 다시 보내면 `REPLAY_CONFLICT`다(`docs/RECOVERY.md` §4.2).

### `request_id` 멱등성 (스펙 §11)

| 명령 | 같은 `request_id` 재시도 |
| --- | --- |
| `write_records`, `delete_records`, `private_commit` | 같은 canonical digest면 저장된 서명 receipt를 돌려준다. 다른 digest면 `REPLAY_CONFLICT` |
| `private_open_session` | 같은 kind·owner면 같은 grant를 돌려준다. 다르면 `REPLAY_CONFLICT`. Recovery가 아직 lease 중인 원 세션과 같은 id를 쓰면 `LEASE_FENCED` |
| `create_collection`, `import` | 같은 매니페스트면 같은 collection을 돌려주거나 중단된 import를 이어 간다. 이미 레코드를 받은 import를 다른 `request_id`로 다시 보내면 `ALREADY_EXISTS` |
| `create_export` | **멱등이 아니다.** 재시도는 새 `export_id`와 새 pin(private이면 새 동결)을 만든다. 중단된 export는 lease 만료 뒤 자동으로 `aborted`되고 동결이 풀린다. 즉시 풀려면 `qdrant-sec admin export-abort`를 쓴다 |
| `rotate_key` | 결과를 저장해 돌려주는 방식의 멱등은 아니지만 수렴한다. 매니페스트 전환은 `request_id`에서 유도한 하위 id로 한 번만 commit되고, 재시도는 설정된 최신 epoch로 아직 봉인되지 않은 레코드만 다시 봉인한다. 결과는 `get_manifest`로 확인한다 |
| `delete_collection` | **멱등이 아니다.** `request_id`를 저장하지 않으며, 재시도의 결과는 그때의 collection 상태에 따른다(이미 삭제되었으면 오류). 결과는 collection 조회로 확인한다 |
| 읽기(`get_records`, `search`, `private_read`, `get_manifest` 등) | 상태를 바꾸지 않으므로 `request_id`를 저장하지 않는다. `trusted_ckks` 검색은 서명된 query의 `request_id`를 인스턴스 메모리의 replay 캐시로 한 번만 받는다(`docs/SECURITY_MODEL.md` §4) |

멱등이 아닌 명령은 §11의 `RequestMeta` binding(policy digest, expected revision, expiry, nonce)도 받지 않는다. 호출자는 재시도 전에 상태를 조회해야 한다.

### 크기 한도

- 서비스 설정 `limits.max_request_bytes`는 decode 전에 요청 본문을 제한한다. gRPC frame이 한도를 넘으면 `OUT_OF_RANGE`(grpc-status 11)와 `x-sec-error-code: LIMIT_EXCEEDED`를 돌려준다.
- collection 데이터를 담은 응답이 매니페스트의 `limits.max_response_bytes`를 넘으면(예: 큰 export) `LIMIT_EXCEEDED`다. export paging은 없다. export는 레코드를 쪽 단위로 읽으며 크기를 누적해 한도를 넘는 즉시 중단하므로 서버 메모리도 이 한도 안이다.
- CKKS 컬렉션의 생성·import·reincarnate는 worker context의 공개 재료·평가 키 크기가 매니페스트의 `max_public_context_bytes`·`max_eval_key_bytes`를 넘으면 `LIMIT_EXCEEDED`다.
- `sec-client`는 응답을 `max_response_bytes`(기본 256 MiB, builder로 변경)까지만 받는다. 넘으면 `LIMIT_EXCEEDED`다.
- private 클라이언트의 stage chunk는 bucket 수(`stage_chunk_buckets`)와 바이트(`stage_chunk_bytes`, 기본 16 MiB)로 나뉜다. `stage_chunk_bytes`는 서버 `max_request_bytes`의 약 60% 이하로 둔다.

### Qdrant 호환 프록시 (`/compat/qdrant`)

- 보안 collection(`managed_payload`)은 `points/query`와 `points` retrieve만 매핑한다. 나머지는 `UNSUPPORTED_CAPABILITY`다.
- 일반 Qdrant collection 중계(`compat.passthrough`)는 **기본 꺼짐**이다. 켜면 collection 이름에 tenant별 namespace(`t<16 hex>_`)를 붙여 전달하고, URL과 본문의 collection 참조를 모두 바꾼다. 목록은 호출자 namespace만 보여 준다. 다른 tenant의 일반 collection은 `404`다. `secp_` 접두어는 항상 거부한다.

## 평가 grid와 지원 규모 (스펙 §22)

`docs/PRIVATE_INDEX.md` §13.5와 아래 두 시험이 `N ∈ {1k, 10k, 100k} × d ∈ {128, 768, 1536} × corpus ∈ {uniform,
clustered, duplicate, near_tie, outlier}`의 모든 칸을 passed / failed / aborted(사유)로 기록한다. CI `integration`
잡이 실행하고 `target/quality-grid/`를 artifact `quality-grid`로 올린다(private: N ∈ {1k, 10k}, 칸당 150초; CKKS: N=1k,
질의 2개. N=100k를 포함한 전체 grid는 기본값으로 수동 실행한다). 칸 하나가 실패해도 CI는 실패하지 않는다. 결과는 기록이고, 지원 규모 선언의 근거다.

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

**private ANN** (`private_ann_ids_hidden`, cosine, k=10, 질의 20개). grid 파라미터(`quality_grid.rs` `cell_params`)는
권장 파라미터 `sec_private_index::tuning::recommended`(`docs/PRIVATE_INDEX.md` §13.2)다: HNSW `m`=16,
`ef_construction`=200, `L = ceil(log_16 N)`(N=1k 3, 10k 4), `F`=32; Z=4, 트리 높이 `ceil(log2(2N/Z))`; `P`=64,
`upper`=2, `base = ceil(f·N/64) + 1`, `ef_search = base × 64`, `R_r`=2, `P_r`=5. 층 0 fetch 비율 `f`는 d=128에서
N=1k 0.85, N=10k 0.5, d ≥ 512에서 1.0(그래프 전체 순회)이다. 시간 상한은 칸당 600–1500초로 늘려 실행했다. 열:
recall@10 평균/p10, 지연 ms p50/p95/p99, 질의당 전송 MB, peak RSS MiB(클라이언트와 FakeServer를 함께 담은 시험
프로세스), build 초, 사유.

| N | d | corpus | 결과 | recall 평균 / p10 | 지연 p50 / p95 / p99 | MB/질의 | RSS MiB | build s | 사유 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1000 | 128 | uniform | passed | 0.995 / 1.00 | 69 / 75 / 94 | 17.9 | 38 | 0 |  |
| 1000 | 128 | clustered | passed | 1.000 / 1.00 | 68 / 80 / 80 | 17.9 | 38 | 0 |  |
| 1000 | 128 | duplicate | passed | 1.000 / 1.00 | 67 / 73 / 81 | 17.9 | 38 | 0 |  |
| 1000 | 128 | near_tie | passed | 1.000 / 1.00 | 68 / 73 / 79 | 17.9 | 38 | 0 |  |
| 1000 | 128 | outlier | passed | 1.000 / 1.00 | 67 / 73 / 76 | 17.9 | 38 | 0 |  |
| 1000 | 768 | uniform | passed | 1.000 / 1.00 | 324 / 404 / 407 | 82.3 | 182 | 1 |  |
| 1000 | 768 | clustered | passed | 1.000 / 1.00 | 353 / 370 / 376 | 82.3 | 147 | 1 |  |
| 1000 | 768 | duplicate | passed | 1.000 / 1.00 | 356 / 369 / 375 | 82.4 | 147 | 1 |  |
| 1000 | 768 | near_tie | passed | 1.000 / 1.00 | 352 / 363 / 372 | 82.3 | 146 | 1 |  |
| 1000 | 768 | outlier | passed | 1.000 / 1.00 | 348 / 357 / 362 | 82.3 | 182 | 1 |  |
| 1000 | 1536 | uniform | passed | 1.000 / 1.00 | 679 / 698 / 705 | 157.8 | 248 | 3 |  |
| 1000 | 1536 | clustered | passed | 1.000 / 1.00 | 681 / 698 / 700 | 157.5 | 246 | 2 |  |
| 1000 | 1536 | duplicate | passed | 1.000 / 1.00 | 683 / 703 / 705 | 157.5 | 247 | 3 |  |
| 1000 | 1536 | near_tie | passed | 1.000 / 1.00 | 672 / 688 / 704 | 157.6 | 247 | 2 |  |
| 1000 | 1536 | outlier | passed | 1.000 / 1.00 | 584 / 641 / 641 | 157.6 | 247 | 2 |  |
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

**이전 grid 파라미터와 비교** (2026-12-12 측정: `m`=16, `ef_c`=100, `ef_s`=128, `L`=4, `P`=16, `upper`=4, 층 0 예산 =
N의 25%):

| N, d | 이전: 통과 칸 / recall 평균 범위 | 이전 MB/질의, p50 ms, RSS MiB | 이후: 통과 칸 / recall 평균 범위 | 이후 MB/질의, p50 ms, RSS MiB |
| --- | --- | --- | --- | --- |
| 1k, 128 | 2/5, 0.795–0.970 | 9.6, 52–58, 140–147 | 5/5, 0.995–1.000 | 17.9, 67–69, 38 |
| 1k, 768 | 1/5, 0.665–1.000 | 37.7, 187–222, 522–529 | 5/5, 1.000 | 82.3, 324–356, 146–182 |
| 1k, 1536 | 1/5, 0.660–1.000 | 71.5, 386–433, 985–992 | 5/5, 1.000 | 157.6, 584–683, 246–248 |
| 10k, 128 | 4/4 (uniform 기록 없음), 0.970–1.000 | 117, 770–872, 1424–1435 | 5/5, 0.980–1.000 | 188.7, 1126–1310, 461 |
| 10k, 768 | 1/5, 0.610–0.965 | 463, 2567–2976, 5304–5694 | 5/5, 1.000 | 1342, 4930–5901, 1664–1906 |
| 10k, 1536 | 0/5 (시간·메모리 상한으로 중단) | — | 5/5, 1.000 | 2546, 9083–9976, 3001–3113 |

- 낮은 recall의 원인은 예산 절단이었다. HNSW 그래프와 planner는 예산이 없으면 교과서 HNSW와 같은 recall을 낸다
  (`docs/PRIVATE_INDEX.md` §13.2). 대가는 전송량(1.6–2.9배)과 지연이다. 균일 분포가 아닌 데이터는 N=10k에서 N의
  20% 예산으로도 목표를 만족하므로(같은 §13.2 표) 실제 임베딩은 자기 데이터로 측정한 뒤 예산을 줄일 수 있다.
- peak RSS 감소는 FakeServer가 이제 읽을 수 없는 bucket 버전과 끝난 세션의 stage 사본을 정리한 결과다. 이전
  5.3 GiB(N=10k d=768)는 질의 수에 비례해 늘던 FakeServer 보관분이었고 클라이언트 메모리가 아니었다.

**trusted CKKS** (`ckks-v2-n8192-d2-s50`, 실제 OpenFHE worker, 전체 스캔, 질의 2개, N=1,000): d ∈ {128, 768, 1536} × 5 corpus
15칸 모두 통과. 최대 절대 오차 d=128 ≤ 5.5e-8, d=768 ≤ 4.3e-7, d=1536 ≤ 8.8e-7(기준 1e-4), 순위 조건 모두 만족.
질의 지연 13–22초(N=1,000, private grid와 동시에 실행), 처리량 0.05–0.08 qps, 암호문 394,463 B/point, 1,000개 암호화
2.8–3.2초, peak RSS(시험 프로세스) 500–610 MiB. N=10k·100k는 이 실행에서 측정하지 않았다(질의당 시간이 N에 비례하므로
N=10k에서 약 2–3분/질의로 추정, 측정값 아님).

### 지원 규모 선언

스펙 §22에 따라 **통과한 칸만** 지원 규모로 선언한다.

| 프로파일 | 선언하는 지원 규모 | 근거 / 선언하지 않는 범위 |
| --- | --- | --- |
| `private_ann_*` | **N ∈ {1,000, 10,000}, d ∈ {128, 768, 1536}**, 다섯 corpus 모두(균일 분포 포함), 권장 파라미터(`tuning::recommended`, `PrivateParamsBuilder` 기본값) | 위 30칸이 모두 통과했다. 측정한 N에만 선언한다(그 사이 N은 같은 규칙의 예산으로 통과할 것으로 보지만 측정값은 아니다). 비용: N=10k에서 질의당 189 MB(d=128)–2.5 GB(d=1536), 1.1–10초(FakeServer, 네트워크 없음). 예산을 줄이면(`fetch_fraction`, `budget`) 균일 분포 recall이 §13.2 표대로 떨어지므로 다시 측정해야 한다. N=100k는 측정하지 않았으므로 선언하지 않는다 |
| `trusted_ckks` | **N ≤ 1,000, d ≤ 1,536** | 15칸 모두 통과. 더 큰 N은 측정하지 않았으므로 선언하지 않는다 |
| `managed_payload` | grid 대상 아님 | 검색은 Qdrant 평문 projection(eventual)이며 recall은 Qdrant HNSW의 성질이다 |

DB WAL 바이트는 private grid가 FakeServer를 쓰므로 기록하지 않았다(null). PostgreSQL 경유 측정은 `sec-service` 시험
범위에서만 한다.

## Python 바인딩 (스펙 §8)

`crates/sec-client-py`(pyo3 + maturin, 모듈 `qdrant_sec`)가 `sec-client`를 감싼다. 서명·정규 인코딩·AEAD·ORAM
상태와 복구는 Rust 코드가 그대로 수행한다. 노출 범위와 빌드는 `crates/sec-client-py/README.md`, 시험은
`tools/dev/python-smoke.sh`(CI `core` 잡: wheel 빌드, dev 서비스 기동, private 컬렉션 생성·bulk build·검색·재열기).
현재 바인딩은 private 컬렉션 흐름과 일반 REST 명령(JSON), owner 키·매니페스트 서명만 노출한다. 관리형 레코드
빌더, export/import, CKKS 로컬 암호화는 Rust SDK에만 있다.

