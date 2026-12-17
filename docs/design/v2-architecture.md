# qdrant-sec v2 구현 설계 (엔지니어링 계약)

이 문서는 `docs/spec/qdrant-sec-vnext-spec.md`(이하 "스펙")를 실제 코드로 옮기기 위한 구현 계약이다.
스펙의 절 번호를 `§`로 인용한다. 스펙과 충돌하면 스펙이 우선하며, 충돌을 발견한 사람은 이 문서를 고친다.

- 레거시 기준: `sec` 브랜치 `2ddd2ff97bd83584205f168836903cf8447fd20f` (스펙의 `29615f5`보다 28커밋 뒤, 같은 계보)
- Qdrant 기준: `v1.20.2` (`23065a0bf6857c3e5da45f6c8939cc746cc0580e`), 공개 REST API만 사용. upstream 소스 수정 0.
- 상태 저장소: PostgreSQL 18 (개발·CI에서 18.7 확인)
- 실제 CKKS: OpenFHE `v1.6.1` (`b59e1f291965f14fbee5172cd83a20f5b856204f`)

## 0. 공통 규칙

- Rust edition 2024, MSRV 1.94. `unsafe` 금지(`#![forbid(unsafe_code)]`), 단 `sec-ckks`의 `pre_exec`(rlimit) 한 곳만 예외로 허용하고 주석으로 근거를 남긴다.
- 모든 crate는 `crates/<name>`에 있고 root `Cargo.toml`의 `[workspace.dependencies]`만 사용한다. 새 의존성을 추가하면 root에 등록한다.
- 에러: 라이브러리는 `thiserror`, 공개 오류는 `sec_protocol::error::SecError { code: ErrorCode, message: &'static str 또는 공개 가능한 String }`.
  공개 메시지에 암호문·평문·키·bucket path·checkpoint 내용·하위 라이브러리 원문 오류를 넣지 않는다(§11).
- `Debug` 구현에서 키·평문을 출력하지 않는다(`SecretBytes`는 `Debug`에서 `<redacted>`).
- 비밀 키 재료는 `zeroize::Zeroizing`.
- 파일 I/O는 `fs-err`.
- 테스트: 각 crate는 자체 단위 테스트를 갖는다. Qdrant 서버나 OpenFHE 없이 `cargo test --workspace`가 통과해야 한다(§8).
  외부 의존 테스트는 환경 변수로 활성화하고, `SEC_REQUIRE_<X>=1`이 설정됐는데 대상이 없으면 **실패**한다(조용한 skip 금지).
  - `SEC_TEST_DATABASE_URL` (PostgreSQL), `SEC_REQUIRE_PG`
  - `SEC_TEST_QDRANT_URL` (Qdrant REST), `SEC_REQUIRE_QDRANT`
  - `SEC_OPENFHE_WORKER` (실제 worker 실행 파일 경로), `SEC_REQUIRE_OPENFHE`

## 1. 워크스페이스

```
Cargo.toml                    # workspace
crates/
  sec-protocol/               # §8: 버전·식별자·canonical encoding·DTO·capability schema·오류 코드, legacy 인코더
  sec-crypto/                 # AEAD·Ed25519·HKDF·envelope·Merkle·nonce 할당 계약·CKKS context 계약
  sec-policy/                 # 프로파일 capability 표, ValidatedCommand → ExecutionPlan
  sec-state/                  # StateStore trait + PostgreSQL 구현 + 메모리 구현 + 공통 conformance 시험
  sec-ckks/                   # worker 프로토콜·프로세스 풀·자원 제한·전체 스캔 top-k·fake worker
  sec-private-index/          # 클라이언트 HNSW·Path ORAM·결과 ORAM·Merkle 검증·checkpoint·journal
  sec-qdrant-adapter/         # Qdrant v1.20.2 공개 REST 클라이언트, projection generation, compat 지원 표
  sec-service/                # axum REST + tonic gRPC, 인증·권한·backpressure·health, bin `qdrant-sec`
  sec-client/                 # Rust SDK (기준 구현)
  sec-migrate/                # 레거시 envelope 검증·재암호화·import, bin `qdrant-sec-migrate`
  sec-client-py/              # Python 바인딩(pyo3 + maturin, 모듈 `qdrant_sec`): sec-client를 감싸기만 함
  sec-testkit/                # 시험 전용(publish = false): 환경 변수·Qdrant·PostgreSQL 접속(pg_dump 포함) 공용 도우미
workers/openfhe-ckks/         # C++ OpenFHE worker (CMake), 버전형 framed 프로토콜
proto/qdrant_sec/v1/sec.proto # gRPC
testdata/legacy/              # 레거시 test vector 원본 복사본(바이트 회귀 기준)
docs/                         # SPEC, SECURITY_MODEL, CRYPTO_PROFILES, RECOVERY, PRIVATE_INDEX, MIGRATION, TEST_TRACKING, adr/
deploy/lock.toml              # supply-chain lock: OpenFHE commit·빌드 옵션·재현 digest, Qdrant checksum·image digest,
                              #   PostgreSQL image digest, 컨테이너 base image·Rust toolchain
deploy/docker/, compose/, systemd/  # 배포 예시: Dockerfile(multi-stage, non-root), compose(PG18 + Qdrant + 서비스), systemd unit
deny.toml                     # cargo-deny 정책(advisory·license·중복 버전·출처)
tools/                        # build-openfhe-worker.sh, lock.py(lock 검사), check-layering.py(의존 방향 검사),
                              #   check-v2-vectors.py, gen-frame-fixtures.py, tests/(도구 시험)
tools/dev/                    # 개발용 PG/Qdrant 시작·중지(postgres.sh, qdrant.sh), selftest.sh, python-smoke.sh
```

의존 방향(위반 금지, §8):

```
sec-protocol  ← sec-crypto ← sec-policy
                           ← sec-state
                           ← sec-private-index
sec-protocol  ← sec-ckks             (worker 프로토콜만. sec-crypto에 의존하지 않는다)
sec-protocol  ← sec-qdrant-adapter   (Qdrant 내부 crate 의존 금지, reqwest + serde로 공개 API만)
sec-service   → protocol, crypto, policy, state, ckks, qdrant-adapter (private-index 의존 없음)
sec-client    → protocol, crypto, ckks, private-index (서버 crate 의존 금지)
sec-client-py → protocol, client
sec-migrate   → protocol, crypto, client
sec-testkit   → (워크스페이스 crate 의존 없음) — 다른 crate의 dev-dependency로만 쓴다
```

`sec-state`는 Qdrant 타입을, `sec-ckks`는 Qdrant DTO를, `sec-protocol`/`sec-crypto`는 네트워크·DB를 알지 못한다.
이 방향은 `tools/check-layering.py`가 `cargo metadata`로 검사한다(CI `core` 잡). 허용 목록 밖의 워크스페이스 의존,
`sec-testkit`의 일반(비-dev) 의존, 순수 crate(`sec-protocol`, `sec-crypto` 등)의 네트워크·DB client 의존은 실패한다.
`--print`는 현재 그래프를 출력한다.

## 2. sec-protocol

### 2.1 canonical encoding v2 (`sec_protocol::canonical`)

서명·digest·AAD 입력은 모두 이 인코딩을 사용한다. JSON 직렬화 결과를 서명하지 않는다.

```
message   := domain_tag field*
domain_tag:= u32be(len) || utf8(domain)          // domain은 "qdrant-sec/v2/<purpose>" 형식, NUL 없음
u8        := 1 byte
u32/u64   := big-endian 고정 폭
bool      := u8 (0x00 | 0x01), 다른 값은 decode 오류
bytes/str := u32be(len) || raw                   // str은 UTF-8, 길이 상한은 호출자가 검사
option<T> := 0x00 | 0x01 || T
list<T>   := u32be(count) || T*
uuid      := 16 raw bytes
digest32  := 32 raw bytes (길이 prefix 없음)
f32/f64   := IEEE754 big-endian bits; NaN·Inf 금지(인코더가 거부)
```

API:

```rust
pub struct CanonicalWriter { buf: Vec<u8> }
impl CanonicalWriter {
    pub fn new(domain: &'static str) -> Self;          // domain_tag 기록
    pub fn u8(&mut self, v: u8) -> &mut Self; pub fn u32(..); pub fn u64(..); pub fn bool(..);
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self; pub fn str(&mut self, v: &str) -> &mut Self;
    pub fn uuid(&mut self, v: &Uuid) -> &mut Self; pub fn digest(&mut self, v: &Digest32) -> &mut Self;
    pub fn opt<T>(&mut self, v: Option<T>, f: impl FnOnce(&mut Self, T)) -> &mut Self;
    pub fn list<T>(&mut self, items: impl ExactSizeIterator<Item = T>, f: impl FnMut(&mut Self, T)) -> &mut Self;
    pub fn f64(&mut self, v: f64) -> Result<&mut Self, ProtocolError>;
    pub fn finish(self) -> Vec<u8>;
}
pub struct CanonicalReader<'a> { .. }   // 같은 문법의 엄격한 decoder: 남는 바이트·과도한 길이·잘못된 bool 거부
pub trait CanonicalEncode { const DOMAIN: &'static str; fn encode_fields(&self, w: &mut CanonicalWriter); fn canonical_bytes(&self) -> Vec<u8>; }
```

모든 v2 domain 문자열은 `sec_protocol::domains` 모듈의 상수로만 정의하고, 중복이 없음을 시험한다.
v2 domain은 레거시 domain(`qdrant-sec/<purpose>/v1` 등)과 접두어가 달라 충돌하지 않는다(§20).

고정 test vector: `crates/sec-protocol/testdata/v2-vectors.json`에 각 메시지 타입의 canonical bytes(base64url, no pad)와 SHA-256을 기록하고, 시험이 정확히 같은 바이트를 재생성한다.

### 2.2 식별자 (`sec_protocol::ids`)

```rust
pub struct TenantId(String);        // ^[a-z0-9][a-z0-9_-]{0,62}$
pub struct CollectionId(Uuid);      // 표시 이름과 분리된 안정 UUID (§10)
pub struct IncarnationId(Uuid);
pub struct RequestId(String);       // ^[A-Za-z0-9._:-]{1,128}$ — 재시도 idempotency key
pub struct RequestNonce([u8; 16]);  // 요청 nonce (replay 방지), RequestId와 별도 (§11)
pub struct LogicalId(String);       // 1..=256 bytes UTF-8, 제어문자 금지
pub struct KeyId(String);           // ^[A-Za-z0-9._:/@-]{1,128}$
pub struct KeyEpoch(u64);
pub struct IndexName(String);       // "hnsw" | "result" 등 ^[a-z][a-z0-9_]{0,31}$
pub struct Digest32([u8; 32]);      // serde: base64url no-pad
pub struct Revision(u64);
pub struct FenceToken(u64);
pub struct SessionId(Uuid);
pub struct DisplayName(String);     // 사람이 보는 이름. 암호학적 identity로 쓰지 않는다.
```

모든 newtype은 `TryFrom<String>`/`FromStr`에서 검증하고 serde도 검증을 거친다(`#[serde(try_from = "String")]`).
바이너리 필드의 JSON 표현은 base64url no-pad 하나로 통일한다(`sec_protocol::b64`).

### 2.3 프로파일·연산·권한 (`sec_protocol::profile`, `::capability`)

```rust
#[serde(rename_all = "snake_case")]
pub enum Profile { ManagedPayload, TrustedCkks, ClientCkksStorage, PrivateAnnIdsVisible, PrivateAnnIdsHidden }

pub enum Operation {
    CreateCollection, GetManifest, DeleteCollection,
    WriteRecords, DeleteRecords, GetRecords,
    Search,                    // 직접 nearest (vector 또는 ciphertext query)
    SearchByStoredPoint, Recommend, Discover, Group, Mmr, Fusion, Matrix, Facet, OrderBy,
    PrivateBulkLoad, PrivateOpenSession, PrivateRead, PrivateCommit, PrivateAbort, PrivateRecover,
    GetOperation, AckOperation,
    CreateExport, Import,
    ManagedDecrypt, RotateKey,
}

pub enum Permission { Create, WriteData, Search, ReadCiphertext, ManagedDecrypt, RotateKey, Export, Restore, Delete }

pub enum Distance { Dot, Cosine }   // 초기 필수 metric (§12.2). Euclid/Manhattan은 enum에 없다.
pub enum ResultPrivacy { IdsVisible, IdsHidden }
pub enum PayloadProtection { None, ManagedAead, ClientAead }
pub enum Consistency { Authoritative, Eventual }
```

`sec_protocol::capability::CAPABILITIES: &[CapabilityRow]`가 유일한 지원 표다.
각 행은 `(Profile, Operation, Support, required Permission, notes)`이고 `Support`는
`Supported { consistency }` / `Unsupported { reason: &'static str }`다.
`docs/SPEC.md`의 capability 표는 `cargo run -p sec-protocol --example capability_table`로 생성하며,
시험이 문서와 코드 표가 일치하는지 확인한다(§4.5, §20 "capability 정의에서 API·문서·시험을 함께 생성").

초기 지원 표(§9):

| op \ profile | managed_payload | trusted_ckks | client_ckks_storage | private_ann_ids_visible | private_ann_ids_hidden |
|---|---|---|---|---|---|
| Create/GetManifest/Delete | O | O | O | O | O |
| WriteRecords/DeleteRecords | O (AEAD는 게이트웨이) | O (trusted 또는 client ciphertext ingest) | O (서명된 opaque) | X (bulk load만) | X |
| GetRecords | O | O(ciphertext) | O(ciphertext) | X | X |
| Search | O (Qdrant projection, eventual) | O (전체 스캔, authoritative) | X `opaque_storage_only` | X (private session으로만) | X |
| SearchByStoredPoint | X (초기 이후) | X (초기 이후, §9) | X | X | X |
| Recommend/Discover/Group/Mmr/Fusion/Matrix/Facet/OrderBy | X | X | X | X | X |
| PrivateBulkLoad/Open/Read/Commit/Abort/Recover | X | X | X | O | O |
| Get/AckOperation | O | O | O | O | O |
| CreateExport | O | O | O | O | O |
| Import | O | O | O | O | O |
| ManagedDecrypt | O | X | X | X | X |
| RotateKey | O (data-key 교체: 새 key epoch의 서명 매니페스트를 먼저 commit한 뒤 보호 field를 재암호화) | X (초기 이후) | X | X | X |

`RotateKey`는 wrapping key rewrap이 아니다. 새 쓰기는 항상 서명된 매니페스트의 `key_epoch`로 봉인되고(`Keyring::seal_epoch`), 더 새 epoch는 `rotate_key`가 `key_epoch`를 올린 새 매니페스트(새 `policy_digest`)를 head 전이와 함께 commit한 뒤에만 쓰인다. 그 뒤 기존 보호 field를 새 epoch로 다시 봉인한다. 각 envelope의 실제 epoch는 envelope binding에 있다.

### 2.4 매니페스트와 state head (§10)

```rust
pub struct SecurityManifest {
    pub schema_version: u32,             // = 2
    pub tenant_id: TenantId,
    pub collection_id: CollectionId,
    pub incarnation_id: IncarnationId,
    pub display_name: DisplayName,
    pub profile: Profile,
    pub dimension: u32,
    pub distance: Distance,
    pub context_digest: Option<Digest32>,     // CKKS context 또는 private index context
    pub key_id: KeyId,
    pub key_epoch: KeyEpoch,
    pub owner_signing_keys: Vec<SigningKeyRef>,  // { key_id, alg: Ed25519, public_key: [u8;32] }
    pub authority: AuthorityRef,                 // Owner | Service { key_id, public_key }
    pub limits: Limits,
    pub result_privacy: ResultPrivacy,
    pub payload_protection: PayloadProtection,
    pub public_fields: Vec<PublicField>,         // 명시적 allowlist: { path, kind: Keyword|Integer|Float|Bool }
    pub ckks: Option<CkksProfileRef>,            // { profile_name, context_digest, packing: OneVectorPerCiphertext, result_mask: bool }
    pub private_index: Option<PrivateIndexParams>,
}
pub struct Limits {
    pub max_record_bytes: u32, pub max_batch_records: u32, pub max_request_bytes: u32, pub max_response_bytes: u32,
    pub max_ciphertext_bytes: u32, pub max_public_context_bytes: u32, pub max_eval_key_bytes: u32,
    pub max_top_k: u32, pub ckks_scan_batch: u32,
    pub private_window_paths: u32, pub private_rounds: u32, pub private_writeback_bytes: u32,
    pub max_stash_blocks: u32,
}
pub struct PrivateIndexParams {
    pub hnsw: HnswParams { m, ef_construction, ef_search, max_layers, fixed_neighbor_slots, seed_commitment },
    pub hnsw_oram: OramParams { tree_height, bucket_size, block_size_bytes },
    pub result_oram: OramParams,
    pub capacity: u32,
    pub budget: SearchBudget { upper_rounds, base_rounds, paths_per_round, result_rounds, result_paths_per_round, fixed_result_k },
}
```

- `policy_digest = SHA256(canonical(domain POLICY, profile, dimension, distance, limits, result_privacy, payload_protection, public_fields, ckks, private_index, key_id, key_epoch, context_digest))`
- `manifest_digest = SHA256(canonical(domain MANIFEST, 모든 필드))`
- `SignedManifest { manifest, signature: Signature { key_id, alg, bytes } }` — client 프로파일은 owner 서명, managed/trusted는 service authority 서명.

```rust
pub struct StateHead {
    pub collection_id, incarnation_id,
    pub manifest_digest: Digest32,
    pub data_generation: u64,     // 논리 데이터 변경 세대
    pub access_revision: u64,     // ORAM 접근을 포함한 모든 커밋 순서 (매 커밋 +1)
    pub root_set: Vec<(IndexName, Digest32)>,   // IndexName 오름차순, 중복 금지
    pub client_checkpoint_commitment: Option<Digest32>,
    pub last_request_digest: Option<Digest32>,
}
pub struct SignedStateHead { pub head: StateHead, pub signature: Signature }
```

키 epoch·data_generation·access_revision은 서로 다른 숫자다(§10). 비-private 프로파일에서 레코드 쓰기는 두 값을 모두 +1,
private 검색 커밋은 access_revision만 +1, private bulk load는 둘 다 +1.
Qdrant alias·표시 이름·Qdrant point id는 identity로 쓰지 않는다.

### 2.5 요청 binding (§11)

모든 변경 요청은 `RequestEnvelope { tenant_id, collection_id, request_id, request_nonce, expected_revision: Option<u64>, policy_digest, expires_at_unix_ms, body }`를 갖고
`request_digest = SHA256(canonical(domain REQUEST, envelope 필드, body canonical))`이다.
private 요청은 `incarnation_id, session_id, lease_generation, fence, read_transcript_digest, new_root_set, checkpoint_commitment`를 추가로 binding한다.
**private commit**은 `RequestMeta`가 없으므로 request digest = `PrivateCommitBinding::canonical_digest()`(`wire::private_commit_request_digest`)로 정의한다. 이 값이 멱등 키, receipt의 `request_digest`, new head의 `last_request_digest`에 공통으로 쓰인다.
동일 `request_id` + 동일 digest 재시도 → 같은 결과/receipt, 동일 id + 다른 digest → `REPLAY_CONFLICT`.
이미 커밋된 요청의 정확한 재시도는 expiry 이후에도 receipt 반환(신규 실행의 expiry 검사와 조회를 구분).

### 2.6 오류 코드

```rust
pub enum ErrorCode {
  InvalidArgument, Unauthenticated, PermissionDenied, NotFound, AlreadyExists,
  UnsupportedCapability, PolicyMismatch, ContextMismatch, StaleRevision, LeaseFenced,
  ReplayConflict, BudgetExceeded, OutcomePending, SignatureInvalid, IntegrityViolation,
  RecoveryRequired, LimitExceeded, Unavailable, Internal,
}
```

REST: `{"error": {"code": "STALE_REVISION", "message": "..."}}` + HTTP 상태 매핑(400/401/403/404/409/412/422/429/503/500).
gRPC: `Status` code 매핑 + `x-sec-error-code` 메타데이터. 같은 `ErrorCode` → 같은 의미(§22 API).

## 3. sec-crypto

- AEAD: AES-256-GCM (`ring`), 96-bit nonce. 키 재료는 `Zeroizing<[u8;32]>`.
- 서명: Ed25519 (`ring`), 결정적 seed 생성 지원(test vector용).
- KDF: HKDF-SHA256(salt 없음), `info = canonical(domain KDF, purpose, collection_id, incarnation_id, key_id, key_epoch, extra bytes)`. purpose는 닫힌 enum(`OramBucket(index_name)`, `Checkpoint`, `ClientPayload`, `ManagedAead{writer_epoch}`, `Journal`, `OpSeed`)이며 index_name·writer_epoch는 purpose 인코딩에 포함된다(구현: `sec_crypto::kdf::KdfPurpose`).
- `SealedEnvelope` v2: `{ version: 2, profile, collection_id, incarnation_id, object: ObjectRef(Logical(LogicalId, field_path) | Bucket(IndexName, bucket_id)), key_id, key_epoch, writer_epoch, context_digest: Option, nonce, plaintext_len, ciphertext }`
  AAD = canonical(domain ENVELOPE_AAD, 위 필드에서 nonce·ciphertext 제외 + plaintext_len(u32)). AEAD tag 길이가 고정이므로 plaintext_len이 ciphertext 길이를 결정한다. Qdrant offset은 AAD에 넣지 않는다(§18).
  decode는 길이 상한을 decode 전후 모두 검사(§18).
- Merkle(§13.1): ORAM 트리의 각 bucket이 Merkle 노드다(힙 번호: root=0, children 2i+1, 2i+2).
  `node_hash = SHA256(canonical(domain ORAM_NODE, index_name, bucket_id u64, write_revision u64, SHA256(ciphertext), left_hash, right_hash))`, 잎의 자식 해시는 32바이트 0.
  `PathProof { buckets: Vec<(bucket_id, write_revision, ciphertext)>, frontier: Vec<(bucket_id, node_hash)> }` 검증 함수는 지정 root와의 일치만 반환한다.
- 서버 관리 AEAD의 nonce(§4.4, §17): `NonceAllocator` trait —
  `allocate(key_id, key_epoch, count) -> NonceLease { writer_epoch: u32, next: u64, end: u64 }`.
  nonce = `writer_epoch(u32be) || counter(u64be)` (12바이트). writer_epoch는 프로세스 시작·백업 복원마다 새로 durable 할당되며
  HKDF info에도 결합된다(서로 다른 writer는 서로 다른 하위키). 사용량은 (key_id, key_epoch)별 durable 합계로 제한한다(기본 2^32).
  구현은 `sec-state`가 제공한다. `sec-crypto`에는 trait과 메모리 구현만 둔다.
- 클라이언트 AEAD는 random 96-bit nonce + checkpoint에 저장되는 사용량 카운터(키 epoch당 2^32 미만, 초과 시 `BUDGET_EXCEEDED`).
- 레거시 호환(`sec_crypto::legacy`): 노트 01의 모든 test vector를 바이트 단위로 재생성하는 인코더와 검증기. 새 serving 경로에서는 사용하지 않고 `sec-migrate`만 사용한다(§20, §21).

## 4. sec-policy

```rust
pub struct ValidatedCommand { pub principal: Principal, pub tenant_id, pub collection_id: Option, pub request: RequestMeta, pub kind: CommandKind }
pub enum CommandKind { CreateCollection(SignedManifest), WriteRecords(Vec<RecordWrite>), DeleteRecords(Vec<LogicalId>), GetRecords(..), Search(SearchCommand), PrivateOpen(..), PrivateRead(..), PrivateCommit(..), ... }
pub fn plan(cmd: ValidatedCommand, manifest: Option<&SignedManifest>) -> Result<ExecutionPlan, SecError>;
pub enum ExecutionPlan { ... 실행 계층이 원시 DTO를 다시 해석하지 않도록 필요한 값만 담은 타입 }
```

- REST/gRPC DTO → `ValidatedCommand` 변환은 `sec-service`의 한 함수에서만 한다(§10).
- `plan`은 capability 표, permission, 매니페스트의 limits·public_fields allowlist·profile을 확인한다.
- 필터는 `PublicFilter`(and/or/not, match keyword/integer/bool, range integer/float)만 허용하고 모든 path가 `public_fields`에 정확히 있어야 한다.
  암호 field의 parent/child path를 쓰는 요청은 `POLICY_MISMATCH`(문자열 치환·blacklist 금지, §18).
- 알 수 없는 필드는 serde `deny_unknown_fields`로 거부(§10).

## 5. sec-state (§14)

`StateStore` trait (async, `Send + Sync`), 구현 2개: `PgStore`(tokio-postgres + deadpool), `MemStore`.
두 구현은 `sec_state::conformance::run_all(store)` 공통 시험을 통과해야 한다(PG 시험은 `SEC_TEST_DATABASE_URL`).

테이블(§14.1, 모든 row key에 `tenant_id, collection_id` 포함):
`collections, collection_heads, records(revision별 immutable version + tombstone), index_heads(포함: collection_heads.root_set),
bucket_versions(tenant, collection, index_name, bucket_id, write_revision, ciphertext, node_hash), sessions, read_windows,
operations, staged_uploads, nonce_writers, nonce_usage, outbox, projection_generations, exports, read_leases`.
마이그레이션 SQL은 `crates/sec-state/migrations/0001_init.sql` 하나로 시작하고 `schema_migrations` 테이블로 적용 여부 기록.

주요 연산:

- `create_collection(signed_manifest, genesis_head)`
- `write_records(op: WriteOp)` — 한 SERIALIZABLE tx: operations 조회(idempotency) → expected_revision CAS → record version insert → head +1 → operation committed + receipt → outbox `RebuildProjection{target_revision}`. serialization failure는 같은 요청 재시도(외부 암호 연산 재실행 없음, §14.2).
- `scan_records(collection, revision, cursor, limit)` — revision 이하 최신 version, tombstone 적용, keyset cursor는 `(revision, last_logical_id)`에 binding.
- `acquire_read_lease / renew / release` — lease가 참조하는 revision의 version은 GC 금지. 만료된 lease로 진행 중인 scan은 성공 결과를 내지 않는다.
- nonce: `register_writer(key_id, key_epoch) -> writer_epoch`(단조 증가, durable), `reserve_nonces(key_id, key_epoch, writer_epoch, count) -> Range`(합계 한도 검사).
- private(§13–§15):
  - `open_session(collection, owner, ttl, kind: Normal|Recovery{approval}|Genesis) -> Session { session_id, lease_generation, fence, baseline_revision, root_set }`
    — 이미 active session이 있으면 `LEASE_FENCED`, 만료됐지만 read가 있었던 session이 미해결이면 `RECOVERY_REQUIRED`.
  - `record_read_window(session, fence, seq, request_digest, index, ordered_leaves) -> WindowRecord` — 응답 전에 durable 기록; 같은 seq+digest 재시도는 같은 응답, 다른 digest는 `REPLAY_CONFLICT`, 예산 초과는 `BUDGET_EXCEEDED`.
  - `read_buckets(collection, index, baseline_revision, bucket_ids)` — baseline 이하 최신 version.
  - `stage_upload(op, chunk)` / `commit_private(op)` — head row lock + expected revision/root + fence + request digest + read 전사 shape 검사 → bucket version insert, head 전진, receipt, operation committed. 준비 데이터는 serving에 보이지 않는다.
  - `get_operation`, `ack_operation`.
- outbox: `claim_outbox(limit)`, `complete_outbox(id)`; projection: `set_active_generation(collection, generation, source_revision)`(CAS).
- export: `create_export(collection, revision)`, private의 경우 신규 session 차단·미해결 정리 후 revision 고정.

## 6. sec-ckks (§12)

- `WorkerProtocol v1`: 양방향 frame = `u32be(len) || payload`, payload = canonical encoding(`domain "qdrant-sec/v2/ckks-worker-frame"`) 의 tagged message. 최대 frame 크기는 설정값.
  요청: `Hello{protocol_version}`, `LoadContext{context_digest, params, public_key, eval_keys(relin, rotation/sum), secret_key: Option}`(trusted만 secret 포함),
  `Encrypt{context_digest, vectors: Vec<Vec<f64>>}`, `ScoreBatch{plan: EvalPlan{operation_id, query_digest, context_digest, revision, metric, expected_count, result_mask}, query_ct, record_cts}`,
  `ContextInfo{context_digest}`(ring dim, slots, levels, security level 검증 결과), `Shutdown`.
  응답: `Ok{..}`/`Err{code}` — 하위 라이브러리 원문 오류는 code로만.
  **임의 ciphertext 복호 명령은 없다**(§12.3). `ScoreBatch`는 plan이 binding된 결과 점수(f64)만 반환한다.
- `WorkerPool`: executable SHA-256 pin, `env_clear`, 고정 인자, stdin/stdout pipe, stderr는 bounded drain(내용 로그 금지, 바이트 수만),
  요청 timeout → kill + 재시작 + context cache 폐기, worker당 in-flight 1, 전체 큐 길이 제한, RLIMIT_AS/RLIMIT_CPU(pre_exec), 취소.
- `CkksBackend` trait: `OpenFheWorkerBackend`(실제), `FakeBackend`(시험 전용, plaintext를 "ciphertext"로 직렬화하고 출력에 FAKE 표식).
  실제/가짜 결과를 섞지 않는다(§22).
- `full_scan_top_k(scan: impl RecordSource, backend, plan, k)` — 고정 batch로 읽고 모든 batch의 점수에서 top-k(§12.4).
  정렬은 `f64::total_cmp` + tie-break(logical id 오름차순), NaN/Inf 점수는 오류. comparator에 epsilon 금지(§22).
  `f32` 변환은 최종 출력 경계에서 범위 검증.
- `sec_ckks::topk::select_top_k` 와 참고용 `best_first_graph_search`(비공개 실험): §4.1 반례 `[[1,2],[0],[0]]`, 점수 `[0,10,9]`, ef=3, top=2 → `[1,2]` 회귀 시험 + 무작위 그래프/배치 크기 property 시험(정렬 oracle 비교).
- `workers/openfhe-ckks`: C++17, OpenFHE v1.6.1, `CCParams<CryptoContextCKKSRNS>`(SecurityLevel HEStd_128_classic, 고정 multDepth/scaleModSize/batchSize), 프로파일별 실제 deserialize된 context를 검증해 ring dim·security level을 보고. `ScoreBatch`: `EvalInnerProduct` → (result_mask면 [1,0,...] plaintext 곱) → 복호 → slot 0.
  키 생성 CLI(`openfhe-ckks-worker keygen --profile ... --out dir`)와 context digest CLI 제공.

## 7. sec-private-index (§13, 클라이언트 전용)

- HNSW bulk build(결정적 seed), node block = `node_id u32 | level u8 | vector f32le×d | 레벨별 fixed_neighbor_slots × u32 (빈 칸 u32::MAX)` + zero padding to block_size.
- 결과 레코드 block = `logical_id(str) | payload_ciphertext(bytes)` + padding (ids_hidden에서는 논리 ID가 오직 이 안에만 존재).
- Path ORAM: 트리 높이 L, bucket 크기 Z, 잎 2^L. 슬롯 = `block_id u32(dummy=u32::MAX) | leaf u32 | data[block_size]`.
  bucket ciphertext = `SealedEnvelope(object = Bucket(index, bucket_id), AAD에 write_revision 포함)`; dummy와 real은 같은 경로·크기.
- 세션(§13.2): 서버는 baseline revision을 읽고, 클라이언트는 dirty-bucket overlay + stash에 누적. 같은 bucket 재읽기 시 overlay 우선(오래된 블록 부활·중복 금지).
  각 window 검증은 baseline root에 대해, writeback과 새 root는 최종 overlay에서 계산.
- 고정 예산 검색: round마다 정확히 `paths_per_round`개의 path를 읽는다(실제 접근 + dummy). upper/base round 수·result round 수 고정, early return 없음.
  최종 top-k는 **평가한 모든 후보**에서 선택(§4.1 불변식).
- 결과 fetch: 결과 ORAM에서 정확히 `fixed_result_k`개 접근(부족분 dummy).
- 상태: `ClientIndexState { position maps, stashes, roots, access_revision, nonce usage, rng seed state }`.
  checkpoint 파일 = AEAD 암호화된 상태, `commitment = SHA256(canonical(domain CHECKPOINT, ciphertext))`.
- journal(§13.3): 첫 read 전 intent, 각 window 전 (leaves, 재배치 randomness seed), commit 전 정확한 commit 요청 bytes + 새 checkpoint를 fsync.
  재시작 시 journal을 보고 같은 operation을 복구(동일 bytes 재전송). 새 randomness로 ciphertext 재생성 금지(§15).
- 검증: 응답의 collection·incarnation·index·baseline revision·bucket id·순서·개수·중복을 확인하고 Merkle proof가 신뢰 root(checkpoint의 root)와 일치할 때만 복호(§13.1).
  서버가 준 root를 그대로 서명하지 않는다.

## 8. sec-qdrant-adapter (§16)

- `QdrantClient`(reqwest, rustls): Qdrant v1.20.2 공개 REST만: collections create/delete/info, points upsert(wait=true)/delete/query/retrieve/count, payload index 생성.
- projection generation: Qdrant collection 이름 `secp_<tenant_tag>_<collection_uuid_simple>_g<generation>`. `tenant_tag`는 `SHA256(canonical(PROJECTION_NAME; tenant))`의 앞 16 hex다. collection id는 전역 유일하지만(PG 전역 index) 이름에도 tenant를 넣어 다른 tenant의 projection과 섞이지 않게 한다.
  generation은 immutable source revision에서 빌드 → count 검증 → 보안 DB에서 active pointer CAS → 이전 generation은 lease가 없을 때 `dropping`으로 claim(이후 lease 거부) → Qdrant 삭제 → `dropped`.
  point id = UUID(SHA256(domain PROJECTION_POINT/2, tenant, collection_id, incarnation_id, logical_id)[..16], RFC4122 v8 비트 설정).
  payload = 허용된 public field + `_sec_rev` + `_sec_lid`. ids_hidden에서는 projection을 만들지 않는다(코드로 거부).
  **설계와의 차이:** `_sec_lid`(평문 logical id)를 payload에 둔다. 검색·retrieve 결과를 logical id로 되돌리고 저장된 point가 그 id의 것인지(`point_id` 재계산) 확인하는 데 쓴다. 따라서 Qdrant 저장소·snapshot·운영자는 `managed_payload` collection의 모든 logical id를 본다. logical id에 민감한 값(이메일 등)을 쓰지 않거나, 민감하면 다른 프로파일을 쓴다. 대안(point id → logical id 역매핑을 PG에 두기)은 구현하지 않았다(`docs/SECURITY_MODEL.md` §2.1, §9).
- 검색 결과에 `consistency: eventual`, `applied_revision` 표시.
- compat 지원 표: `/compat/qdrant/collections/{name}/points/query`(nearest + public filter + limit + with_payload)와 `/points` retrieve만 managed_payload 보안 컬렉션에 매핑, 나머지는 `UNSUPPORTED_CAPABILITY`.
  보안 DB에 없는 일반 컬렉션의 중계(passthrough)는 설정 `compat.passthrough`(기본 꺼짐)로만 켠다. 켜면 일반 컬렉션 이름은 tenant별 namespace(`t<SHA256(canonical(COMPAT_NAMESPACE; tenant))의 앞 16 hex>_`)를 붙여 Qdrant에 전달한다. URL 경로와 본문의 컬렉션 참조(`init_from`, `collection_name` 등)를 모두 바꾸고, 목록은 호출자 namespace의 것만 접두어를 떼어 보여 준다. 따라서 다른 tenant의 일반 컬렉션은 보이지도, 접근되지도 않는다. `secp_` 접두어 컬렉션은 계속 거부한다.

## 9. sec-service (§11)

- axum REST `/sec/v1/...`(스펙 §11 표 + `records:delete`, `records:get`, `private/sessions/{id}/stage`, `private/sessions/{id}/abort`,
  `private/abandon`, `keys:rotate`, `GET exports/{id}`, `GET ckks/{digest}/public`, `GET operations/{rid}`, `POST operations/{rid}/ack`;
  별도 bulk 라우트는 없고 bulk load는 `OpenSession(kind = Genesis)` + stage + commit이다. 전체 표는 `docs/SPEC.md`), tonic gRPC `qdrant_sec.v1.SecService`(protox로 빌드, protoc 불필요).
  두 경로 모두 `commands::handle(ValidatedCommand) -> Result<CommandOutput, SecError>` 하나를 호출.
- 인증: `Authorization: Bearer <token>`; 설정에 `sha256(token)` → `{ tenant_id, permissions }`. private owner 서명은 인증을 대신하지 않는다(§11).
- backpressure: 전역 동시성 제한 + 요청 바이트 제한(decode 전) + CKKS 큐.
- `/healthz`, `/readyz`(DB·worker·Qdrant 상태).
- 감사 로그: principal·operation·결과·coarse timing만. query별 point id·path·root·ciphertext hash를 metrics label/trace에 넣지 않는다(§17).
- managed_payload: 게이트웨이가 첫 durable serialization(PG insert) 전에 보호 field를 managed AEAD로 암호화(§18).

## 10. sec-client

- `SecClient`(reqwest): 모든 REST op, 재시도 시 같은 request_id·같은 bytes.
- `OwnerKeys`(서명 키, AEAD 마스터, private index 마스터)는 클라이언트 밖으로 나가지 않는다.
- private: `PrivateIndexClient::bulk_build(..)`, `search(query, k) -> Vec<Hit>`(결과 공개 전 receipt 검증·checkpoint 승격·ACK), `recover()`.

## 11. 시험 매트릭스(§22 → 위치)

| 스펙 시험 | 위치 |
|---|---|
| protocol canonical bytes·서명 vector | `sec-protocol` tests, `sec-crypto` tests |
| unknown field·잘못된 tenant/collection/epoch/context 거부 | `sec-policy`, `sec-service` tests |
| REST/gRPC 동일 의미 | `sec-service/tests/grpc_parity.rs` |
| 실제 CKKS keygen·encrypt·eval·decrypt | `sec-ckks/tests/real_openfhe.rs` (`SEC_OPENFHE_WORKER`) |
| CKKS 오차 ≤ 1e-4 (정규화 cosine 고정 corpus) | 동상 |
| graph 반례 | `sec-ckks/src/topk.rs` tests, `sec-private-index` search tests |
| private recall@10 ≥ 0.95 평균, p10 ≥ 0.90 | `sec-private-index/tests/recall.rs` (`--ignored` 품질 job) + 소규모 상시 버전, 정확한 중복 corpus(`recall_at_10_with_exact_duplicates`) |
| 평가 grid(N × d × corpus, 지연·처리량·RSS·bytes/query·checkpoint·복구 시간) | `sec-private-index/tests/quality_grid.rs`, `sec-ckks/tests/quality_grid.rs` (`--ignored`, CI artifact `quality-grid`, 결과는 `docs/SPEC.md`) |
| ORAM 무결성(stale root·bucket·proof·순서·중복·서명) | `sec-private-index` tests, `sec-service/tests/private_e2e.rs` |
| ORAM privacy 회귀(transcript shape 일치) | `sec-private-index/tests/transcript.rs` |
| durability(강제 종료 지점) | `sec-private-index/tests/durability.rs`(FakeServer), `sec-client/tests/private_crash.rs`·`sec-service/tests/private_e2e.rs`(서비스 경유) + `sec-state` conformance |
| nonce 수명 | `sec-state` conformance |
| leakage sentinel(DB dump·Qdrant storage·로그) | `sec-service/tests/leakage.rs` |
| migration | `sec-migrate` tests (`e2e.rs`, `inventory_verify.rs`, `legacy_fixtures.rs`, `cli.rs`) |
| Python 바인딩 | `crates/sec-client-py/tests/test_smoke.py` (`tools/dev/python-smoke.sh`, CI `core` 잡) |
| supply-chain lock·frame fixture 재생성 | `tools/lock.py check`, `tools/gen-frame-fixtures.py` (CI `core` 잡) |

## 12. Private ORAM 프로토콜 상세 (sec-private-index ↔ sec-service ↔ sec-state)

레거시 v1(노트 02)은 bucket commitment 위에 별도 Merkle 트리를 만들고 한 step에 한 path를 읽는 등
배치 설계가 비어 있었다. v2는 다음을 새 domain으로 정의한다(레거시 바이트 호환은 `sec-crypto::legacy` 시험으로만 유지).

### 12.1 트리·bucket·block

- bucket id는 힙 번호(root=0, 자식 2p+1/2p+2), `path(leaf)` = root부터 `[(2^l − 1) + (leaf >> (h − l)) for l in 0..=h]`.
- slot 평문 = `u32be block_id (0xFFFF_FFFF = 빈 칸) | u32be leaf | data[B]`.
- bucket 평문 = `"QSB2" | u32be Z | u32be B | Z × slot`. 빈 slot은 block_id=0xFFFF_FFFF, leaf=0, data=0.
- bucket ciphertext = `nonce(12) || AES-256-GCM(bucket 평문) || tag(16)`, 크기 고정 `12 + 16 + 12 + Z·(8+B)`.
  AAD = envelope AAD와 같은 함수: `canonical(ENVELOPE_AAD; version=2, profile tag, collection_id, incarnation_id, object=Bucket{index, bucket_id, write_revision}, key_id, key_epoch, writer_epoch=0, context_digest=None, plaintext_len)` (`sec_crypto::envelope::BucketAad`).
  키 = `HKDF(owner private-index master, info = canonical(KDF; purpose=OramBucket(index), collection_id, incarnation_id, key_id, key_epoch))` (§3 규칙과 동일한 필드 순서).
- Merkle: 각 bucket이 노드. `node_hash(b) = SHA256(canonical(ORAM_NODE; index, bucket_id, write_revision, SHA256(ciphertext), left_hash, right_hash))`, 잎의 자식 해시 = 0×32.
  root = node_hash(0). 서버는 bucket version마다 `node_hash`를 저장한다(쓰기는 항상 root까지의 path 전체를 포함하므로 바뀐 조상은 모두 같은 commit에 있다).
- HNSW node block(블록 id = node id, 0..n): `u32be node_id | u8 top_level | f32le × d | level 0: fixed_neighbor_slots × u32be | level 1..max_layers-1: m × u32be` (빈 칸 0xFFFF_FFFF) + zero padding. 클라이언트는 `B >= 5 + 4d + 4·(fixed_neighbor_slots + (max_layers−1)·m)`를 검사.
- 결과 block(블록 id = node id): `u32be node_id | str logical_id (u32 len) | bytes client_payload_envelope (u32 len, 없으면 0)` + padding. ids_hidden에서 논리 ID는 여기에만 존재.

### 12.2 세션 transcript (고정 shape)

- Search 세션 window 순서는 고정: seq `0..R_h` 는 index `hnsw`, 각 정확히 `paths_per_round` leaves; seq `R_h..R_h+R_r` 는 index `result`, 각 정확히 `result_paths_per_round` leaves.
  (`R_h = upper_rounds + base_rounds`, `R_r = result_rounds`). leaves는 `[0, 2^h)` 범위, 중복 허용(순서 보존).
- 서버 응답 = 요청 leaves의 path 합집합 bucket(오름차순) + frontier 해시(합집합 노드의 자식 중 합집합에 없는 것, 오름차순).
- 클라이언트는 기대 합집합을 스스로 계산해 id 집합·순서·개수를 확인하고, bucket 내용과 frontier로 baseline root를 재계산해 checkpoint의 root와 비교한 뒤에만 복호.
- 한 세션에서 같은 bucket이 여러 window에 나오면: 처음 읽을 때만 baseline 내용을 stash로 옮기고, 이후에는 overlay(로컬 최신 상태)를 사용(블록 부활·중복 금지). 검증은 매번 baseline에 대해 수행.
- 접근(access): 실제 블록은 `pos[block]` leaf, 이미 stash에 있거나 이번 세션에 이미 접근한 블록·패딩은 균일 무작위 leaf. 접근 후 `pos[block]`은 새 균일 무작위 leaf.
- writeback: 세션 종료 시 모든 window의 path 합집합(인덱스별)을 정확히 다시 쓴다(write set = read set). 깊은 bucket부터 stash에서 `(block_id 오름차순)` 첫 적합 블록을 채우는 결정적 greedy eviction. 세션 후 stash 크기 > `max_stash_blocks` 이면 커밋하지 않고 `BUDGET_EXCEEDED`(데이터는 로컬 journal에 보존, 커밋 전이므로 서버 상태 불변 — 단 read 이후이므로 collection은 recovery 대상; 클라이언트는 같은 operation을 재시도할 수 없고 owner 재구축 필요. 통계적 overflow 확률과 실험값을 RECOVERY.md에 분리 기록).
- 모든 bucket write_revision = `new_access_revision = old + 1`.

### 12.3 검색 알고리즘 (고정 예산, 클라이언트)

- score = 내적(f64), cosine은 build·query 모두 L2 정규화(0벡터·NaN·Inf 거부). 큰 점수가 좋음. 정렬 키 `(score desc via total_cmp, node_id asc)`.
- 상위 계층(upper_rounds): 현재 노드 c, 계층 ℓ(=entry의 top level부터). 매 round c의 ℓ계층 이웃 중 아직 fetch하지 않은 것을 최대 P개 fetch. 더 좋은 이웃이 있으면 c 갱신, 미평가 이웃이 없고 개선이 없으면 ℓ−1. ℓ=0에 도달하면 남은 upper round는 base 단계 로직으로 사용.
- 하위 계층(base_rounds): ef_search beam search. fetch 후보 = 확장된 노드의 0계층 미fetch 이웃, 우선순위 = 부모 score. 매 round 우선순위 상위 P개 fetch. 표준 종료조건(최선 후보가 결과 집합 최악보다 나쁘고 결과 집합이 ef로 가득) 이후에는 dummy만 접근.
- round 0의 첫 fetch는 entry node. 모든 round는 정확히 P path(부족분 dummy).
- 최종 top-k는 **평가한 모든 노드**의 score에서 선택(§4.1 불변식; 세 점 반례 시험 포함).
- 결과 단계: 상위 k(≤ fixed_result_k) node id + 부족분 dummy를 `result_rounds × result_paths_per_round` 접근에 배치. 같은 window 내 같은 leaf 충돌은 허용(중복 leaf는 순서 보존).

### 12.4 journal·recovery (클라이언트 측, §13.3 §15)

- operation 시작 시 OS RNG로 32바이트 `op_seed`를 뽑고, intent `{request_id, query, k, op_seed, baseline_revision, baseline_roots}`를 암호화된 journal에 fsync 후 첫 read.
  dummy leaf·재배치·writeback nonce·새 checkpoint nonce는 모두 `ChaCha20Rng(HKDF(op_seed, purpose))`에서 생성 → 복구 시 같은 window·같은 ciphertext 재현.
- commit 전: 정확한 commit 요청 bytes + 새 checkpoint ciphertext를 journal에 fsync(prepared).
- receipt 검증(request digest, revision, root set, checkpoint commitment, 서버 authority 서명) → 새 checkpoint를 원자적으로 승격(rename) → ACK → 결과를 애플리케이션에 반환.
- 재시작 시: prepared가 있으면 같은 bytes로 commit 재전송 또는 `GET /operations` 조회. read만 있고 prepared가 없으면 recovery 세션(`SessionKind::Recovery`)을 열어 기록된 window를 같은 leaves로 다시 읽고(서버는 기록과 일치할 때만 허용, transcript 예산에 중복 계산하지 않음) 같은 operation을 완료.
- 서버의 recovery grant(서비스 authority 서명)는 원 session·기록된 window digest·원 prepared commit digest(아래: 현재 서비스 경로에서는 항상 `None`)·새 fence를 binding하고, 복구 commit binding의 `recovery_grant_digest`가 이를 참조. 원 prepared commit이 있으면 writeback_digest·new_root_set·checkpoint_commitment가 원본과 같아야 한다.
- **prepare 단계는 예약되어 있다.** `StateStore::prepare_commit`은 있지만 서비스에는 prepare 라우트가 없다. "prepared"는 클라이언트 journal의 상태이고, 서버 operation 행은 commit이 도착할 때 생긴다. 그래서 서버가 grant에 넣는 `original_commit_digest`는 recovery group에서 prepare가 등록된 경우에만 채워지며 현재 서비스 경로에서는 채워지지 않는다. 같은 writeback의 재전송은 클라이언트의 결정적 `op_seed`와 commit request digest 멱등성으로 보장한다.
- 세션 open은 owner가 서명하고(`PRIVATE_OPEN`: tenant, collection, incarnation, request_id, kind, ttl_ms, baseline_revision, expires_at_unix_ms) `request_id`별로 멱등이다. 서명된 open 하나는 세션 하나만 열며, 서버는 소비한 요청 digest를 만료까지 durable하게 기록한다. 응답이 유실되어도 같은 grant를 다시 받는다. Recovery는 원 operation의 `request_id`를 쓰며, 원 세션이 아직 lease 중이면 `LEASE_FENCED`다.
- window가 0개인 만료된 Search 세션도 recovery 원본이 될 수 있다(클라이언트는 window를 기록했지만 서버가 받지 못한 경우).
- owner는 `PRIVATE_ABANDON` 서명(request_id, baseline_revision, expires_at_unix_ms, 일회성)으로 미해결 세션을 포기할 수 있다(`POST /sec/v1/collections/{id}/private/abandon`). journal을 잃어 recovery할 수 없을 때의 탈출구다(`docs/RECOVERY.md` §7.1).

### 12.5 서버 commit 검증 (sec-service + sec-state, 한 트랜잭션)

1. session active·fence 일치·만료 전(또는 recovery 세션) 2. binding의 tenant/collection/incarnation/session/lease/fence 일치
3. `old_access_revision == head.access_revision`, `old_root_set == head.root_set`, `new_access_revision == old+1`, Search/Recovery는 `new_data_generation == head.data_generation`, Genesis는 `head`가 genesis이고 `new_data_generation = 1`
4. recorded windows의 수·순서·shape가 manifest budget과 정확히 일치(Genesis는 window 없음), `read_transcript_digest` 일치
5. writeback bucket 집합 == window path 합집합(인덱스별)·Genesis는 전체 bucket, 각 크기 고정, write_revision == new
6. `writeback_digest` 재계산 일치, 서버가 node hash를 재계산해 `new_root_set`과 일치
7. owner 서명(commit binding, new head) 검증, new head 필드 일치(`last_request_digest` = `private_commit_request_digest(binding)`, checkpoint commitment)
8. bucket version insert → head 전진 → operation committed + 서비스 서명 receipt → session closed.

## 13. CKKS worker 프로토콜 상세

- frame: `u32be len || payload`, payload = `canonical(CKKS_WORKER_FRAME; u8 msg_type, fields...)`. 최대 frame은 worker 인자 `--max-frame-bytes`.
- 요청/응답 (`u8 status`: 0 ok, 1 err + `u16 code`):
  1. `Hello{u32 protocol_version=1}` → `{u32 protocol_version, str build_id, str openfhe_version}`
  2. `ContextInfo{}` → `{digest32 context_digest, str profile_name, u32 ring_dim, u32 slots, u32 mult_depth, u32 scale_bits, u32 security_level_bits, bool has_secret_key}`
  3. `ExportPublic{}` → `{bytes crypto_context, bytes public_key}` (Rust가 digest 재계산)
  4. `Encrypt{list<list<f64>> vectors}` → `{list<bytes> ciphertexts}` (각 vector len ≤ slots, 유한값)
  5. `ScoreBatch{plan{str operation_id, digest32 query_digest, digest32 context_digest, u64 revision, u8 metric, u32 expected_count, bool result_mask}, bytes query_ct, list<bytes> record_cts}` → `{list<f64> scores}`
     — worker는 plan.context_digest == 로드한 context, `SHA256(query_ct) == query_digest`, `len(record_cts) == expected_count`를 확인. **임의 복호 명령 없음.**
  6. `Shutdown{}`
- `context_digest = SHA256(canonical(CKKS_CONTEXT; profile_name, SHA256(crypto_context bytes), SHA256(public_key bytes)))`.
- 비밀 키·평가 키는 worker가 시작할 때 `--key-dir`에서 읽는다. 서비스 프로세스는 CKKS 비밀 키를 보지 않는다. `--public-only` 모드는 secret을 로드하지 않고 `ScoreBatch`를 거부(클라이언트 측 암호화용).
- 프로파일(초기 후보, 실제 OpenFHE가 deserialize한 context로 검증): `ckks-v2-n16384-d2-s50`(slots 8192), `ckks-v2-n8192-d2-s50`(slots 4096). HEStd_128_classic, multDepth 2(곱 1 + mask 1), scaleModSize 50, firstModSize 60, FLEXIBLEAUTO.

## 14. 관리형 nonce와 백업 복원 (§17, §19 보강)

- 재시작: writer_epoch는 DB에 durable하게 단조 할당되고, nonce 범위는 예약 후에만 사용한다(프로세스 메모리 카운터만으로 한도를 주장하지 않음).
- DB 백업 복원은 writer 표와 사용량을 과거로 되돌린다. 따라서 (a) KDF info에 `incarnation_id`가 결합되어 있고, (b) 복원은 항상 **새 incarnation**을 만든 뒤에만 관리형 암호화를 재개한다.
  (c) 서비스는 DB 밖의 append-only 로컬 파일(`nonce_floor_path`, 예: 별도 볼륨)에 (key_id, key_epoch, writer_epoch)와 등록 의도·정지·해제를 기록하고, 새 writer epoch를 DB 최대값과 floor 최대값 둘 다의 위에서 할당한다. 복원(DB < floor), floor를 공유하지 않는 다른 writer(`foreign`), floor 분실(`unanchored`), 실행 중 rollback을 감지하면 그 키의 관리형 쓰기를 거부하고(`RECOVERY_REQUIRED`) 정지를 floor에 기록한다(fail closed, 재시작으로 풀리지 않음). 운영자는 `qdrant-sec admin reincarnate`(무작위 새 incarnation) 또는 `qdrant-sec admin nonce-anchor --acknowledge-suspension`으로 해제한다(`docs/RECOVERY.md` §8, §9). (d) 등록마다 64비트 무작위 counter base를 더해 floor가 볼 수 없는 복원에서도 nonce 충돌을 확률적으로 막는다. 호스트 간 공유 floor는 구현되지 않았다.
- 클라이언트 AEAD 사용량은 checkpoint에 결합된다. 오래된 checkpoint로 되돌린 클라이언트는 같은 incarnation으로 쓰지 못한다(서버 head의 checkpoint commitment가 다름).
