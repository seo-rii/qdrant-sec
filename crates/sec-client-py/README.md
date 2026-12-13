# sec-client-py — qdrant-sec v2 Python 바인딩 (`qdrant_sec`)

spec §8의 Python 바인딩입니다. pyo3 + maturin으로 [`sec-client`](../sec-client/README.md)를 **감싸기만**
합니다. 서명·정규 인코딩·AEAD 엔벨로프·ORAM 상태/저널/체크포인트·복구는 모두 Rust SDK 코드가
그대로 수행하고, Python 쪽에는 재구현이 없습니다. 값은 와이어 JSON 형태(`dict`/`list`)로 주고받으며,
모든 오류는 `qdrant_sec.SecError(code, message)`로 올라옵니다(`code`는 `INVALID_ARGUMENT`,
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
| `Client(base_url, token=None, authority_key=None, trust_on_first_use=False, no_proxy=False)` | `SecClientBuilder`(authority 공개키 고정 또는 TOFU) |
| `Client.capabilities()`, `.get_collection(id)`, `.create_collection(req)`, `.write_records(req)`, `.search(id, req)` | 같은 이름의 `SecClient` 메서드(서명 검증·재시도 포함) |
| `PrivateCollection.create(client, owner, signed_manifest, state_dir)` / `.open(client, owner, id, state_dir)` | `sec_client::PrivateCollection`(체크포인트·저널을 `state_dir`에 보관, 열 때 중단된 작업 복구) |
| `PrivateCollection.bulk_build([(id, vector, payload_or_None), ...])`, `.search(query, k)`, `.recover()`, `.close()` | 영수증 검증·체크포인트 승격·ack 후에만 결과 반환 |
| `private_params(capacity, dimension, max_payload_bytes=0, fixed_result_k=10)` | `PrivateParamsBuilder`(권장 기본값: 모든 grid corpus에서 recall 목표를 맞추는 예산, `docs/PRIVATE_INDEX.md` §13.2) |
| `default_limits()`, `private_index_advice(limits, params)` | `Limits::default`, `sec_client::private_index_advice`(Z < 4, stash 한도 < 64, write-back 한도 < 최악값, `ef_search` < layer-0 fetch 용량, 예산 < 권장값 경고) |
| `private_manifest(owner, tenant_id, display_name, dimension, distance, params, ids_hidden=True, client_payloads=False, limits=None)` | `ManifestBuilder::private_ann`(`limits=None`이면 private 한도를 `params`에 맞게 넓힘: `fit_private_limits`) |
| `new_request_id(prefix)` | `sec_client::new_request_id` |

네트워크 호출은 GIL을 놓고(`Python::detach`) 프로세스 전역 tokio 런타임에서 실행됩니다.
`PrivateCollection`은 Rust 쪽과 같이 한 번에 한 작업만 수행합니다. `state_dir`에는 프로세스 간 잠금이
없으므로 같은 `state_dir`를 두 프로세스에서 동시에 열지 마십시오(서비스의 lease/revision 검사가 늦게 온
쪽을 거부하지만, 로컬 상태는 그 뒤 `recover()`가 필요할 수 있습니다).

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
검색 → 서비스 head와 access revision 일치를 확인합니다. `SEC_PY_SERVICE_URL`이 없으면 라이브 부분은
건너뛰고, `SEC_REQUIRE_SERVICE=1`이면 실패합니다.
