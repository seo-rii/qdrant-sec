# sec-client-py — qdrant-sec v2 Python 바인딩 (`qdrant_sec`)

spec §8의 Python 바인딩입니다. 타입이 있는 API와 asyncio 클라이언트는 `qdrant-sec-python`의 `qdrant_client.sec`가 이
모듈 위에 얹습니다. pyo3 + maturin으로 [`sec-client`](../sec-client/README.md)를 **감싸기만**
합니다. 서명·정규 인코딩·AEAD 엔벨로프·ORAM 상태/저널/체크포인트·복구는 모두 Rust SDK 코드가
그대로 수행하고, Python 쪽에는 재구현이 없습니다. 값은 와이어 JSON 형태(`dict`/`list`)로 주고받으며,
모든 오류는 `qdrant_sec.SecError(code, message)`로 올라옵니다(속성 `.code`, `.message`. `code`는 `INVALID_ARGUMENT`,
`OUTCOME_PENDING` 같은 spec §16 오류 코드 문자열).

## 빌드·설치

```sh
python3 -m venv .venv && .venv/bin/pip install "maturin>=1.5,<2"
.venv/bin/maturin build --release -m crates/sec-client-py/Cargo.toml -o dist
.venv/bin/pip install dist/qdrant_sec-*.whl
```

wheel은 abi3(Python ≥ 3.9) 하나로 빌드됩니다. 이 크레이트는 `cargo test --workspace`에서 Rust 테스트를
돌리지 않고(`test = false`), 동작은 아래 스모크 테스트로 확인합니다.

워크스페이스 빌드에는 Python이 필요 없습니다. pyo3의 `abi3-py39` 기능은 자체 FFI 선언을 쓰므로 Python 개발
헤더(`Python.h`)를 쓰지 않습니다. `extension-module` 기능 때문에 cdylib은 libpython에 링크되지 않습니다. 따라서
`cargo build/clippy/test --workspace`는 Python이 없는 환경에서도 이 크레이트를 빌드합니다. PATH에 Python
인터프리터가 하나도 없는 환경에서 `cargo build -p sec-client-py`가 성공하는 것을 확인했습니다(2026-12-13).
Python은 wheel 빌드(maturin)와 스모크 테스트에만 필요합니다.

## API

| 이름 | 감싸는 Rust API |
| --- | --- |
| `OwnerKeys.generate(signing_key_id, data_key_id, epoch, path)` / `OwnerKeys.load(path)` | `OwnerKeys::generate` + `save`(0600, 덮어쓰기 거부) / `OwnerKeys::load` |
| `OwnerKeys.signing_key_ref()`, `.data_key_id`, `.data_key_epoch`, `.sign_manifest(m)`, `.sign_record(...)` | owner 서명 키 참조·매니페스트/레코드 서명 |
| `OwnerKeys.ckks_search_request(manifest, ciphertext, limit, request_id=None, filter=None, with_public=False, revision=None, validity_ms=None)` | `OwnerKeys::ckks_search_request`(암호문 질의에 서명한 `SearchRequest`. 서비스가 한 번만 받는다) |
| `PayloadSealer(owner, manifest)`: `.seal(id, bytes)`, `.seal_many([(id, bytes)])`, `.open(id, envelope)` | `PayloadSealer`(client payload AEAD, 키 파일 옆 nonce budget) |
| `Client(base_url, token=None, authority_key=None, trust_on_first_use=False, no_proxy=False, ca_file=None, allow_insecure_http=False, owner_keys=None, *, record_freshness=None, head_freshness=None, timeout_ms=None, connect_timeout_ms=None, max_attempts=None, request_ttl_ms=None, max_response_bytes=None)` | `SecClientBuilder`(authority 공개키 고정 또는 TOFU). `ca_file`은 사설 CA 번들(PEM). loopback이 아닌 호스트로의 평문 `http://`는 `allow_insecure_http=True`일 때만 허용. `owner_keys`(owner 공개키 `SigningKeyRef` 목록)를 주면 client_ckks_storage 읽기에서 서비스가 준 매니페스트가 그중 하나로 서명되어야 한다(`SecClientBuilder::owner_key`) |
| `HeadFreshness(path)`(`.forget(id)`), `RecordFreshness(path)`·`.next_to(owner)`(`.next_version(manifest, id)`) | 클라이언트가 보관하는 freshness 기준점(`docs/SECURITY_MODEL.md` §4, §2.3). `Client`에 넘긴다 |
| `Client.capabilities()`, `.get_collection(id)`, `.create_collection(req)`, `.write_records(req)`, `.get_records(id, req)`, `.delete_records(req)`, `.search(id, req)`, `.search_batch(id, req)`, `.import_collection(req)`, `.ckks_public(context_digest)`, `.get_export(id, export_id)` | 같은 이름의 `SecClient` 메서드(서명 검증·재시도 포함). `get_records`는 client_ckks_storage 레코드의 owner 서명(v2, owner record version 포함)을 검증한다 |
| `Client.delete_collection(id, request_id=None)`, `.rotate_key(id, request_id=None)` | 같은 이름의 `SecClient` 메서드. 중단된 요청은 같은 `request_id`로 다시 부른다 |
| `Client.create_export(id, req)`, `.export_all(id, request_id=None, revision=None)`, `.paged_export(...)` → `PagedExport` | 검증된 export. `PagedExport`는 항목 목록을 내는 iterator이고 `finish()`가 돌아온 뒤에만 완전하다(`.manifest()`, `.next_page()`, `.abort()`) |
| `Client.meta(id, request_id=None, expected_revision=None, expect_current_revision=False, ttl_ms=None)` | `SecClient::meta` + `RequestMetaBuilder`(검증된 view의 tenant·policy digest, 새 nonce·만료). 반환값은 `RequestMeta` JSON(dict) |
| `Client.get_operation(request_id, collection_id=None)`, `.ack(request_id, ack_request)` | `SecClient::get_operation`(view 안의 영수증 검증), `SecClient::ack_operation` |
| `managed_manifest(authority_key, key_id, key_epoch, tenant_id, display_name, dimension, distance, public_fields=None, limits=None)`, `trusted_ckks_manifest(..., ckks_profile, ..., owner=None, plaintext_ingest=True, result_mask=True)`, `client_ckks_manifest(owner, context, ...)` | `ManifestBuilder`. 앞의 둘은 서비스가 서명할 매니페스트, 뒤는 owner가 서명한 매니페스트 |
| `managed_record(id, vector, protected=None, public=None)`, `trusted_record(id, vector, public=None)`, `ckks_record(owner, manifest, id, ciphertext, client_payload=None, public=None, owner_version=None)` | `sec_client::records` |
| `ClientCkksContext.load(key_dir)`·`.from_public(...)`·`.from_view(...)`, `LocalCkksEncryptor.start(...)`·`.from_client_context(...)`·`.from_public_material(...)`(`.encrypt_for(manifest, vectors)`), `sha256_file(path)` | 로컬 OpenFHE worker로 하는 클라이언트 측 CKKS 암호화. worker 실행 파일은 digest로 고정한다 |
| `PrivateCollection.create(client, owner, signed_manifest, state_dir)` / `.open(client, owner, id, state_dir)` | `sec_client::PrivateCollection`(체크포인트·저널을 `state_dir`에 보관, 열 때 중단된 작업 복구) |
| `PrivateCollection.bulk_build([(id, vector, payload_or_None), ...])`, `.search(query, k)`, `.recover()`, `.take_recovered()`, `.close()` | 영수증 검증·체크포인트 승격·ack 후에만 결과 반환. `recover()`와 `take_recovered()`(open이 수행한 복구 결과, 한 번만)는 `{"outcome": "clean"\|"aborted"\|"completed"\|"refreshed", "request_id", "hits"}` dict를 돌려주며, 완료된 검색의 결과(`hits`)를 버리지 않는다 |
| `PrivateCollection.manifest()`, `.check_head()`, `.abandon_unresolved()` | 고정한 매니페스트, 서비스 head와 checkpoint 비교, 끝낼 수 없는 operation 포기(`docs/RECOVERY.md` §7) |
| `private_params(capacity, dimension, max_payload_bytes=0, fixed_result_k=10)` | `PrivateParamsBuilder`(권장 기본값: 모든 grid corpus에서 recall 목표를 맞추는 예산, `docs/PRIVATE_INDEX.md` §13.2) |
| `default_limits()`, `private_index_advice(limits, params)` | `Limits::default`, `sec_client::private_index_advice`(Z < 4, stash 한도 < 64, write-back 한도 < 최악값, `ef_search` < layer-0 fetch 용량, 예산 < 권장값 경고) |
| `private_manifest(owner, tenant_id, display_name, dimension, distance, params, ids_hidden=True, client_payloads=False, limits=None, public_fields=None)` | `ManifestBuilder::private_ann`(`limits=None`이면 private 한도를 `params`에 맞게 넓힘: `fit_private_limits`) |
| `new_request_id(prefix)` | `sec_client::new_request_id` |

예외(`SecError`)의 메시지에는 입력 값이 들어가지 않습니다. JSON 변환 오류는 serde 메시지(값을 인용할 수
있음) 대신 오류 종류와 위치만 알립니다.

네트워크 호출은 GIL을 놓고(`Python::detach`) 프로세스 전역 tokio 런타임에서 실행됩니다.
`PrivateCollection`은 Rust 쪽과 같이 한 번에 한 작업만 수행합니다. `state_dir`은 `state.lock`(OS 파일 잠금과
프로세스 안 등록)으로 한 클라이언트만 엽니다. 같은 `state_dir`를 이미 연 클라이언트가 있으면(같은 프로세스든 다른
프로세스든) 두 번째 열기는 `UNAVAILABLE`로 실패합니다. 앞의 객체를 닫거나 버린 뒤 다시 여십시오.

## 테스트

```sh
# 저장소 루트에서. python3(≥ 3.9, venv 모듈), cargo, curl이 필요하다. maturin은 venv에 설치된다.
tools/dev/python-smoke.sh                       # WORKDIR 기본값 target/python-smoke
SEC_PY_PORT=18087 tools/dev/python-smoke.sh target/py-smoke   # 포트·작업 디렉터리 지정
# 오프라인 부분만(이미 설치한 wheel로): SEC_PY_SERVICE_URL 없이 실행
.venv/bin/python -I crates/sec-client-py/tests/test_smoke.py
```

`tools/dev/python-smoke.sh [WORKDIR]`가 wheel을 빌드·설치하고, dev 모드(in-memory 저장소) `qdrant-sec`
서비스를 띄운 뒤 [`tests/test_smoke.py`](tests/test_smoke.py)를 실행합니다(CI `core` 잡). 오프라인 부분은
키 생성/저장/로드, 파라미터·조언, owner 서명 매니페스트, 오류 코드 매핑을, 라이브 부분은 private
컬렉션 생성 → bulk build → 검색(자기 자신이 1위, 클라이언트 payload 복호화) → 체크포인트로 다시 열기 →
검색 → 서비스 head와 access revision 일치를, 그리고 `managed_payload`의 쓰기·복호 읽기·전체/쪽 export·import·키 회전·삭제를
기준점과 함께 확인합니다. `SEC_OPENFHE_WORKER`(worker 실행 파일)가 있으면 `trusted_ckks`(평문·암호문 ingest, 서명된 질의,
batch 검색)와 `client_ckks_storage`(로컬 암호화, 봉인된 payload)도 실행합니다. `SEC_PY_SERVICE_URL`이 없으면 라이브 부분은
건너뛰고, `SEC_REQUIRE_SERVICE=1`이면 실패합니다.
