# Private index: 클라이언트 HNSW + Path ORAM

이 문서는 `private_ann_ids_visible` / `private_ann_ids_hidden` 프로파일의 private ANN을 **구현된 코드 기준으로** 설명한다.
설명의 근거는 다음 순서를 따른다.

1. 구현: `crates/sec-private-index`(클라이언트 전용), `crates/sec-state`(서버 상태), `crates/sec-crypto/src/merkle.rs`, `crates/sec-protocol/src/{manifest,wire}.rs`
2. 설계: `docs/design/v2-architecture.md` §7, §12 (이하 "설계 §N")
3. 제품 스펙: `docs/spec/qdrant-sec-vnext-spec.md` (이하 "스펙 §N")

서비스 라우트는 docs/SPEC.md를 참조한다. 이 문서는 `PrivateTransport` trait(`crates/sec-private-index/src/transport.rs`)의 의미만 다룬다.
충돌 복구 절차는 `docs/RECOVERY.md`에 있다.

---

## 1. 구성 요소

| 모듈 | 파일 | 역할 |
| --- | --- | --- |
| `geometry` | `crates/sec-private-index/src/geometry.rs` | 힙 번호 트리, path, 합집합(union), frontier, leaf 범위, deepest-first 순서 |
| `codec` | `crates/sec-private-index/src/codec.rs` | HNSW node block, 결과 block, `QSB2` bucket 평문의 인코더와 엄격한 디코더 |
| `bucket` | `crates/sec-private-index/src/bucket.rs` | bucket 봉인/개봉 (`sec_crypto::envelope::{seal_bucket, open_bucket}`, `BucketAad`) |
| `keys` | `crates/sec-private-index/src/keys.rs` | owner master에서 파생하는 키 |
| `rng` | `crates/sec-private-index/src/rng.rs` | `op_seed` → 용도별 `ChaCha20Rng` 스트림 |
| `hnsw` | `crates/sec-private-index/src/hnsw.rs` | 결정적 bulk HNSW 빌드, 벡터 정규화 |
| `search` | `crates/sec-private-index/src/search.rs` | 고정 예산 검색 planner (암호화 실행과 평문 실행이 같은 planner를 공유) |
| `oram` | `crates/sec-private-index/src/oram.rs` | Path ORAM 상태, 세션 overlay, 접근, batched eviction |
| `checkpoint` | `crates/sec-private-index/src/checkpoint.rs` | 암호화된 클라이언트 상태 파일과 commitment, 원자적 파일 교체 |
| `journal` | `crates/sec-private-index/src/journal.rs` | operation별 암호화 journal |
| `client` | `crates/sec-private-index/src/client.rs` | `PrivateIndexClient`: bulk load, 검색, 복구 |
| `testing` (feature) | `crates/sec-private-index/src/testing.rs` | 설계 §12.5 검사를 하는 메모리 `FakeServer`와 fault injection |

이 crate는 서버 crate에 의존하지 않는다(`crates/sec-private-index/Cargo.toml`). 키, 평문, position map, stash, checkpoint 내용은 transport로 나가지 않는다.
transport로 오가는 것은 `sec-protocol` wire DTO뿐이다(`transport.rs` 모듈 주석).

한 collection에는 ORAM 트리가 정확히 두 개 있다.

- `hnsw`: HNSW node block을 담는다. block id는 node id다.
- `result`: 결과 레코드(논리 ID와 선택적 client payload envelope)를 담는다. block id는 node id다.

두 이름은 `crates/sec-private-index/src/lib.rs`의 `HNSW_INDEX`/`RESULT_INDEX`와 `crates/sec-state/src/layout.rs`에 같게 정의되어 있다.
이름 오름차순(`hnsw` < `result`)이 root set 순서다.

---

## 2. 키와 결정성

### 2.1 키 파생

`DerivedKeys::derive` (`keys.rs`)는 owner의 private-index master(32바이트)에서 HKDF로 다음 키를 만든다.
KDF context는 `KdfContext{purpose, collection_id, incarnation_id, key_id, key_epoch}`다.

| purpose | 용도 |
| --- | --- |
| `OramBucket("hnsw")` | hnsw bucket AEAD 키 |
| `OramBucket("result")` | result bucket AEAD 키 |
| `Checkpoint` | checkpoint AEAD 키 |
| `Journal` | journal 키의 IKM. 실제 키는 operation마다 `HKDF(IKM, info = journal header)`로 만든다 |
| `OpSeed(purpose)` | operation별 난수 스트림 (§2.2) |

`incarnation_id`가 모든 키에 결합된다. 따라서 새 incarnation의 checkpoint, bucket, journal은 이전 incarnation 키로 열리지 않는다.
owner Ed25519 서명 키(`OwnerSecrets::signing_key`)는 commit binding과 새 state head에 서명한다.
`PrivateIndexClient::open`은 이 키가 매니페스트의 `owner_signing_keys`에 있는지 확인한다(`client.rs`).

### 2.2 `op_seed`와 ChaCha20 결정성

operation(bulk load 또는 검색)마다 OS CSPRNG에서 32바이트 `op_seed`를 뽑는다(`OpSeed::random`, `rng.rs`).
이 값은 첫 세션 요청 **전에** journal에 fsync된다.
operation의 모든 무작위 선택은 `ChaCha20Rng(HKDF(op_seed, KdfPurpose::OpSeed(purpose)))`에서 나온다.

| purpose 상수 (`rng::purpose`) | 생성하는 값 |
| --- | --- |
| `access/hnsw`, `access/result` | dummy leaf, 이미 접근한 block의 무작위 leaf, 접근 후 remap leaf |
| `writeback-nonces/hnsw`, `writeback-nonces/result` | writeback bucket AEAD nonce (bucket id 오름차순으로 소비) |
| `checkpoint-nonce` | 새 checkpoint AEAD nonce |
| `genesis-leaves/hnsw`, `genesis-leaves/result` | genesis 시 각 block의 초기 leaf |
| `hnsw-build` | HNSW 레벨 추첨 seed (`bulk_load`에 `build_seed`를 주지 않은 경우) |

샘플링은 `next_u64`와 `fill_bytes`만 쓴다(`uniform_leaf`, `unit_open`, `nonce`).
`rand`의 버전별 helper는 쓰지 않으므로 의존성 버전이 바뀌어도 replay 결과가 같다(`rng.rs` 모듈 주석).

이 결정성 덕분에 같은 journal에서 operation을 재실행하면 같은 window, 같은 writeback ciphertext, 같은 checkpoint 바이트가 나온다(설계 §12.4, 스펙 §13.3 5번).
`tests/durability.rs`가 이것을 검사한다. 모든 crash 시나리오에서 commit ciphertext digest가 중단 없는 같은 seed 실행과 같아야 한다.

journal 자체는 random nonce(`aead::seal_random`)로 봉인한다. journal 바이트는 replay 대상이 아니기 때문이다.

---

## 3. 트리 기하

정의는 `crates/sec-crypto/src/merkle.rs`에 있고, 클라이언트(`geometry.rs`)와 서버(`sec-state`)가 공유한다.

- 높이 `h` 트리는 leaf `2^h`개, bucket `2^(h+1) − 1`개다. 힙 번호를 쓴다: root = 0, `p`의 자식은 `2p+1`, `2p+2`.
- `path(leaf) = [(2^l − 1) + (leaf >> (h − l)) for l in 0..=h]`
- `union(leaves)`: path들의 합집합이다(오름차순). leaf 중복을 허용한다.
- `frontier(union)`: union bucket의 자식 중 union에 없는 것이다(오름차순).
- `leaf_range(b)`: bucket `b`를 지나는 leaf의 반개구간이다.
- `deepest_first(buckets)`: 레벨 내림차순, 같은 레벨에서는 id 오름차순이다.
- `OramGeometry::from_params`는 `1 <= tree_height <= 24`, `bucket_size >= 1`을 요구한다(`oram.rs`).
  매니페스트 검증은 `tree_height <= 24`, `bucket_size <= 16`, `16 <= block_size_bytes <= 65536`을 요구한다(`sec-protocol/src/manifest.rs`, `hard_limits`).

### Merkle

ORAM bucket 트리가 곧 Merkle 트리다(ADR-0004).

```text
node_hash(b) = SHA256(canonical(ORAM_NODE; str index, u64 bucket_id, u64 write_revision,
                                digest32 SHA256(ciphertext), digest32 left, digest32 right))
leaf 레벨 bucket의 자식 해시 = 0×32,   root = node_hash(0)
```

- `verify_window`: window 응답의 bucket id 목록이 요청 leaf들의 union과 순서까지 정확히 같아야 한다. frontier id 목록도 기대 frontier와 정확히 같아야 한다.
  그 위에서 root를 재계산하고 신뢰 root와 비교한다.
- `recompute_root_with_updates`: 새로 쓴 bucket과, 쓰지 않은 자식의 저장된 해시로 새 root와 각 bucket의 node hash를 계산한다. 쓰기 집합은 root를 포함하고 부모에 대해 닫혀 있어야 한다.
- `full_tree`: genesis처럼 모든 bucket을 쓸 때 쓴다.

---

## 4. Block·bucket codec과 고정 크기

모든 디코더는 엄격하다. 정확한 크기, 0 padding, trailing data 금지, id 범위, 유한 float를 검사한다(`codec.rs`).
디코딩 실패는 `IntegrityViolation`이다.

### 4.1 HNSW node block (`NodeBlock`, block id = node id)

```text
u32be node_id | u8 top_level | f32le × d
| level 0: fixed_neighbor_slots × u32be
| level 1..max_layers-1: m × u32be          (빈 칸 = 0xFFFF_FFFF)
| zero padding to B
```

- 최소 블록 크기: `B >= 5 + 4d + 4·(F + (L−1)·m)`이다. F = `fixed_neighbor_slots`, L = `max_layers`. `NodeLayout::new`가 검사한다.
- 디코더는 이웃 목록에 대해 다음을 확인한다.
  - 빈 칸 뒤에 값이 오면 안 된다(compact).
  - 범위 안(`< node_count`)이어야 하고, 자기 자신이 아니어야 하며, 중복이 없어야 한다.
  - `top_level`보다 높은 레벨에는 이웃이 없어야 한다.

### 4.2 결과 block (`ResultRecord`, block id = node id)

```text
u32be node_id | u32be len || logical_id (1..=256 바이트 UTF-8) | u32be len || client_payload_envelope (0 = 없음)
| zero padding to B_r
```

`ids_hidden`에서 논리 ID는 이 block 안에만 존재한다. 레코드가 `B_r`을 넘으면 bulk load가 `LIMIT_EXCEEDED`로 실패한다.
클라이언트는 `B_r >= 16`을 요구한다(`client.rs`의 `open`).

### 4.3 Bucket

```text
평문      = "QSB2" | u32be Z | u32be B | Z × (u32be block_id | u32be leaf | data[B])
빈 slot   = block_id 0xFFFF_FFFF, leaf 0, data 0
암호문    = nonce(12) || AES-256-GCM(평문) || tag(16)
크기      = 12 + 16 + 12 + Z·(8 + B)   (모든 bucket이 같은 크기; dummy와 real의 구분 없음)
AAD       = sec_crypto::envelope::BucketAad{profile, collection_id, incarnation_id, index,
                                            bucket_id, write_revision, key_id, key_epoch, plaintext_len}
```

AAD에 `write_revision`이 들어 있다. 그래서 서버가 응답에 적은 `write_revision`이 봉인 당시의 값과 다르면 복호가 실패한다.
반면 옛 bucket을 그 옛 revision 그대로 내면 AEAD로는 걸러지지 않는다. 이 교체는 복호 전에 Merkle 검증(node hash가 revision과 암호문 digest를 묶음)이 거부한다(§7.5).

예: `Z = 4`, `B = 512`이면 bucket 암호문은 2120바이트, `B_r = 64`이면 328바이트다.

---

## 5. HNSW 빌드 (`hnsw.rs`)

- 표준 HNSW(Malkov & Yashunin)를 쓴다.
  - 레벨은 seed RNG로 `floor(−ln(u)·mL)`, `mL = 1/ln(m)`로 뽑고 `max_layers − 1`에서 자른다.
  - 상위 계층은 greedy로 내려가고, 계층마다 `ef_construction` beam search를 한다.
  - 이웃은 neighbor-selection heuristic으로 고르고 양방향으로 연결한다.
  - 목록 용량을 넘으면 heuristic으로 줄인다. 용량은 level 0에서 `fixed_neighbor_slots`, 그 위에서 `m`이다.
- **정확한 중복 벡터** (`select_heuristic`, `Limits`, `Copies`): 표준 heuristic은 `dot(c, r) <= score(c)`로
  후보를 거르는데, 같은 벡터의 사본끼리는 `dot = 1 = score`라 사본 하나가 선택되면 다른 사본과 그 사본 쪽으로만
  이어지는 node가 모두 잘려 그래프가 끊어졌다(같은 값의 사본이 많으면 도달 불가 node 발생). 지금은
  - 같은 비트 패턴의 사본(0.0과 −0.0은 같게 봄)을 해시로 찾아, 각 node의 이웃에 **id가 바로 아래와 바로 위인
    사본**을 위한 칸(level 0에서 2칸, 그 위 1칸)을 따로 둔다. 사본들은 id 순서의 사슬로 연결된다.
  - 사본이 아닌 후보는 이미 고른 이웃과 값이 같으면 건너뛰고, 아니면 표준 조건으로 거른다.
  - 남은 칸은 걸러진 후보 중 아직 없는 값으로 채운다(`keepPrunedConnections`).
  - 삽입 시 level 0 beam에 직전 사본을 넣어 사본 사슬이 빌드 순서와 무관하게 이어지게 한다.
  - 시험: `hnsw.rs` `exact_duplicates_keep_the_graph_connected_and_searchable`(사본 10·50·667개짜리
    값 그룹에서 모든 node 도달 가능, 용량 준수, 무작위 질의 100개 중 95개 이상 top-1 정확),
    `tests/recall.rs` `recall_at_10_with_exact_duplicates`(200개 값 × 사본 5개, 점수 기준 recall 평균 0.98,
    이전 코드 0.87/p10 0.70).
  - 한계: 값 하나의 사본 수가 beam(`ef_search`)보다 훨씬 많으면, 사본이 beam을 채워 그 값 근처의 다른 값을
    찾는 질의의 recall이 떨어진다(m=4, n=2000, 서로 다른 값 400개에서 무작위 질의 top-1 83%). 이 경우
    `ef_search`와 예산을 늘리거나 중복을 미리 제거한다(논리 ID → payload 매핑으로 사본을 표현).
- entry point는 최상위 레벨에 처음 도달한 node다.
- 점수는 `f64` 내적이다(큰 값이 좋음). `cosine`은 build와 query 모두 L2 정규화한다.
  `prepare_vector`는 차원 불일치와 NaN/Inf 성분을 항상 거부한다. 0 벡터(정규화 불가)는 `cosine`에서만 거부하고, `dot`은 그대로 받는다.
- 동점은 모두 node id로 깨므로 그래프는 `(params, vectors, seed)`의 순수 함수다.
- `HnswGraph::build`는 `m >= 2`, `fixed_neighbor_slots >= m`, `1 <= max_layers <= 255`를 요구한다.
  매니페스트 검증(`PrivateIndexParams::validate`)은 `m >= 2`, `ef_construction >= m`, `ef_search >= 1`, `max_layers >= 1`, `fixed_neighbor_slots >= m`을 요구한다. `max_layers <= 255` 상한은 빌드와 codec에서만 검사한다.

---

## 6. Genesis (bulk load)

`PrivateIndexClient::bulk_load(records, build_seed)` (`client.rs`)는 다음 순서로 진행한다.

1. 입력을 검증한다.
   - 1 ≤ n ≤ `capacity`
   - 논리 ID에 중복이 없어야 한다.
   - 차원과 정규화가 맞아야 한다.
   - 기존 checkpoint가 없어야 한다(있으면 `ALREADY_EXISTS`).
2. `op_seed`와 intent(`JournalOp::Genesis`)를 journal에 쓴다.
3. `SessionKind::Genesis` 세션을 연다.
4. HNSW를 빌드하고 node block과 결과 block을 인코딩한다.
5. 각 트리에 `OramState::genesis`를 적용한다.
   - 모든 block에 균일 무작위 leaf를 준다.
   - 트리 전체에 deepest-first eviction(§7.4)을 한다.
   - 남은 block은 stash에 둔다. 남은 수가 `max_stash_blocks`를 넘으면 `BUDGET_EXCEEDED`다.
6. 모든 bucket을 write revision 1로 봉인한다. root는 `full_tree`로 계산한다.
7. 새 checkpoint를 만든다. `access_revision = 1`, `data_generation = 1`이다.
   commit binding을 만들고 서명한 뒤 journal에 `prepared`로 fsync한다.
8. writeback을 보낸다. bucket 수가 `stage_chunk_buckets`를 넘으면 `stage_buckets`로 index별 chunk를 먼저 올린다.
   그 뒤 `commit`을 보내고, receipt 검증, checkpoint 승격, ACK 순으로 끝낸다(§8).

Genesis 세션은 window를 읽지 않는다. 그래서 5번의 stash overflow가 나도 서버에 read가 공개되지 않는다.
journal은 intent 상태로 남고 `recover()`가 abort한다. 이후 새 `op_seed`로 다시 `bulk_load`할 수 있다.

---

## 7. 검색

### 7.1 세션 transcript 형태 (고정)

매니페스트 `SearchBudget`이 정하는 값은 다음과 같다(`sec-protocol/src/manifest.rs`).

- `R_h = upper_rounds + base_rounds` (`hnsw_rounds()`)
- `P = paths_per_round`
- `R_r = result_rounds`
- `P_r = result_paths_per_round`

Search 세션의 window 순서는 고정이다(`sec-state/src/layout.rs`의 `window_shape`).

| seq | index | leaves 수 |
| --- | --- | --- |
| `0 .. R_h` | `hnsw` | 정확히 `P` |
| `R_h .. R_h + R_r` | `result` | 정확히 `P_r` |

leaf는 `[0, 2^h)` 범위다. 중복을 허용하고 순서를 보존한다.
`R_h + R_r`를 넘는 window는 서버가 `BUDGET_EXCEEDED`로 거부한다.
early return은 없다. beam search가 일찍 끝나도 남은 round는 dummy path만 읽는다.

### 7.2 검색 planner (`search.rs`)

`SearchPlanner`는 round마다 최대 `P`개의 **실제** node id를 정한다. 나머지는 ORAM 계층이 dummy로 채운다.
정렬은 어디서나 `(score 내림차순 via f64::total_cmp, node id 오름차순)`이고 epsilon 비교는 없다.

- **round 0:** entry node 하나를 fetch한다.
- **상위 계층(upper):** 현재 노드 `c`, 계층 `ℓ`(entry의 top level부터)로 진행한다.
  - `c`의 `ℓ` 계층 이웃 중 아직 fetch하지 않은 것이 있으면 최대 `P`개를 fetch한다.
  - 모두 fetch했으면 더 좋은 이웃으로 이동하고, 없으면 `ℓ − 1`로 내려간다.
  - `ℓ = 0`에 도달하면 base 단계로 바뀐다. 남은 upper round는 base 로직으로 쓴다.
  - upper round를 다 써도 base 단계로 바뀐다(그때의 `c`에서 시작).
- **base 계층:** `ef = max(ef_search, k)`로 beam search를 한다.
  - 후보를 확장하면 아직 방문하지 않은 level-0 이웃을 우선순위(= 부모 score) 큐에 넣는다.
    이미 평가된 노드는 다시 fetch하지 않고 바로 평가 집합에 넣는다.
  - 매 round 큐의 상위 `P`개를 fetch한다.
  - 표준 종료 조건이 성립하면 확장을 멈춘다. 조건은 "최선 후보가 결과 집합의 최악보다 나쁘고, 결과 집합이 `ef`개로 가득 참"이다.
    이후 round는 실제 fetch가 0개다.
  - **`ef_search`와 예산:** transcript는 고정이므로 종료 뒤의 round도 똑같이 P개 path를 읽는다(전부 dummy). `ef`가
    layer-0 fetch 용량(`base_rounds × P`)보다 작으면 beam이 예산보다 먼저 끝나 남은 round가 낭비되고, 반대로 `ef`가
    큰데 예산이 작으면 넓은 beam이 중간에 잘린다. 확장 순서는 `ef`와 무관하게 best-first이므로, `ef_search =
    base_rounds × P`로 두면 예산 안에서 같은 순서로 끝까지 확장한다(recall은 어떤 작은 `ef`보다도 낮지 않다).
    권장 파라미터(`sec_private_index::tuning`, §13.2)가 이렇게 정하고, `private_index_advice`는 `ef_search`가 이보다
    작으면 경고한다.
- **최종 top-k (스펙 §4.1 수정):** 결과 집합이 아니라 **평가한 모든 노드**(`nodes`, upper 단계 노드 포함)에서 고른다.
  `search.rs`의 `three_point_counterexample` 시험이 스펙 §4.1의 반례를 고정한다.
  그래프 `[[1,2],[0],[0]]`, 점수 `[0,10,9]`, `ef = 3`, `k = 2`에서 `P = 1, 2, 3` 모두 `[1, 2]`가 나와야 한다.

`run_plain`/`run_with`는 같은 planner를 평문 그래프에 돌린다.
`tests/behaviour.rs`는 같은 그래프 seed에서 암호화 클라이언트와 평문 planner를 비교한다.
round별 방문 집합, 평가 집합, top 결과, 점수가 같아야 한다(스펙 §22 "private 동작 일치").

### 7.3 결과 단계

top-k node id를 큐에 넣고 `R_r`개 result window에 window당 최대 `P_r`개씩 배치한다. 부족분은 dummy다.
같은 window 안의 leaf 충돌은 허용한다.

- 매니페스트 검증은 `R_r × P_r >= fixed_result_k`를 요구한다.
- 클라이언트는 `1 <= k <= fixed_result_k`이고 `k <= max_top_k`일 것을 요구한다(위반 시 `INVALID_ARGUMENT`).
- 서버가 보는 result 접근 수는 `k`와 무관하게 항상 `R_r × P_r` path다.

### 7.4 ORAM 세션 의미 (`oram.rs`)

`OramSession`은 checkpoint의 `OramState{pos, stash}` 사본 위에서 동작한다.

1. **plan(real, width):**
   - 실제 block은 block이 어디에 있든(bucket, stash, 이번 세션에 이미 읽은 경로) 항상 `pos[block]` leaf를 쓴다.
     `pos[block]`은 마지막 접근 때 균일하게 뽑혀 그 뒤 공개된 적이 없으므로 앞서 공개된 모든 leaf와 독립이고,
     dummy와 같은 분포다. 한 window에 같은 block을 두 번 요청하면 내부 오류다.
   - 부족분은 균일 무작위 dummy leaf로 채워 정확히 `width`개를 만든다.
   - 예전 규칙(stash에 있거나 이번 세션에 접근한 block은 균일 leaf로 대체)은 각 칸의 주변 분포는 균일했지만 칸들을
     함께 보면 real 칸이 같은 세션의 앞선 leaf를 다시 여는 비율이 dummy의 약 0.2배여서, 반복 횟수로 real fetch 수를
     추정할 수 있었다(`docs/SECURITY_MODEL.md` §6.1, `tests/transcript.rs`의
     `real_and_dummy_slots_are_jointly_indistinguishable`). 이제 접근은 항상 position을 공개하고 remap한다(deferred
     eviction을 쓰는 Path ORAM의 표준 규칙). 같은 세션에서 다시 접근한 block의 경로는 이미 drain되어 bucket을 다시
     복호하지 않는다.
2. **drain / overlay:** 세션 동안 서버는 고정 baseline revision을 제공한다.
   - bucket을 세션에서 **처음** 읽을 때만 그 baseline 내용을 복호해 stash로 옮긴다(`absorb_bucket`).
   - 이후 같은 bucket이 다른 window에 나오면 복호하지 않는다(`needs_bucket == false`).
   - 로컬에서는 그 bucket이 eviction 전까지 비어 있다. 그래서 baseline block이 부활하거나 중복되지 않는다(스펙 §13.2).
   - Merkle 검증은 window마다 baseline root에 대해 수행한다.
3. **absorb 검사:**
   - slot 수가 Z 이하여야 한다.
   - slot의 leaf가 `pos[block_id]`와 같아야 하고, bucket이 그 leaf의 path 위에 있어야 한다.
   - block 크기가 맞아야 하고, stash에 같은 block이 없어야 한다.
   - 위반은 `IntegrityViolation`이다.
4. **finish_access:** 실제 block은 이제 stash에 있어야 한다. 각 block을 새 균일 leaf로 remap한다.
5. **finish (batched eviction):** eviction은 세션 끝에 한 번만 한다.
   - 쓰기 집합 = 세션의 모든 window leaf의 path 합집합이다(인덱스별, write set = read set).
   - 이 집합을 `deepest_first` 순서로 돌면서 각 bucket을 채운다.
     후보는 그 bucket의 `leaf_range` 안에 leaf가 있는 stash block이고, **block id 오름차순**으로 최대 Z개를 넣는다.
   - 그리디이고 결정적이다. 읽지 않은 bucket이 쓰기 집합에 있으면 내부 오류다.

### 7.5 응답 검증 (`client.rs`의 `window`)

window 하나는 다음 순서로 처리한다. 어떤 검사가 실패하면 그 window의 bucket은 **하나도 복호하지 않는다**.

1. leaves를 journal에 기록하고 fsync한 뒤 요청을 보낸다.
   replay 중이면 journal의 기존 window와 같은 leaves인지 확인한다. 다르면 `RECOVERY_REQUIRED` "replay diverged from the journal"이고 `abandon_unresolved`로 포기한다(RECOVERY §7).
2. 응답 echo를 확인한다.
   - `collection_id`, `incarnation_id`, `session_id`, `seq`, `index`, `baseline_revision`이 맞아야 한다.
   - `window_digest`는 `window_digest(collection, origin_session, seq, index, leaves)`와 같아야 한다.
     `origin_session`은 operation을 시작한 세션이다. §15의 차이 항목을 참고한다.
3. `verify_elided_window`로 bucket id 집합과 순서, frontier를 확인하고 root를 재계산한다.
   비교 대상은 checkpoint의 신뢰 root다. 서버가 준 root는 쓰지 않는다.
   - **bucket 생략:** 서버는 같은 transcript(원 세션과 그 Recovery 세션들)의 앞선 window(seq가 더 작고 index가 같은
     것)가 이미 보낸 bucket을 다시 보내지 않는다(`sec-state`의 `build_window_response`, `logic::session_transcript`).
     생략 집합은 공개된 leaf만의 결정적 함수다. 응답의 bucket은 정확히 "요청 경로 합집합 − 이 세션이 이미 받은
     bucket"(id 오름차순)이어야 한다. 받은 bucket마다 `(write_revision, sha256(ciphertext))`를 보관하고
     (`OramSession::record_served`), 생략된 bucket은 그 값으로 node hash를 다시 만들어 root까지 재계산한다. 따라서
     빠지거나 더해지거나 바뀐 bucket은 모두 root 불일치로 드러난다.
4. 모든 bucket이 고정 암호문 크기를 가져야 하고, `write_revision <= baseline_revision`이어야 한다.
5. 이 세션에서 아직 drain하지 않은 bucket만 복호한다. `decode_bucket`과 `absorb_bucket`을 거친다.
6. frontier 해시(baseline node hash)를 보관한다. 새 root 계산에 쓴다.

`tests/integrity.rs`가 13가지 window 변조를 시험한다. 모두 `IntegrityViolation`으로 거부되고, 변조된 window에서는 아무것도 복호되지 않는다.
승격된 상태, commitment, 서버 head도 바뀌지 않는다.

### 7.6 Writeback, 새 root, commit

검색이 끝나면 다음 순서로 commit을 준비한다.

1. 두 트리에 `finish`(§7.4)를 실행한다.
2. stash 크기는 검사하지 않는다. 검색 뒤 `max_stash_blocks`는 soft bound다(§9).
3. 쓰기 집합의 모든 bucket을 `new_access_revision = old + 1`로 봉인한다.
   nonce는 seed 스트림에서 bucket id 오름차순으로 뽑고, 사용량을 checkpoint의 `ClientNonceBudget`에 반영한다.
4. 새 root는 **클라이언트가** 새 bucket 내용과 검증된 frontier 해시로 계산한다(`recompute_root_with_updates`).
5. writeback 합계가 `private_writeback_bytes`를 넘으면 `LIMIT_EXCEEDED`다.
6. 새 checkpoint를 봉인한다(§10). `PrivateCommitBinding`에 서명하고, 새 `StateHead`에도 서명한다.
   새 head의 `last_request_digest`는 binding digest이고, `client_checkpoint_commitment`는 새 checkpoint의 commitment다.
   binding에 들어가는 필드는 다음과 같다.
   - tenant, collection, incarnation, request_id, session, kind, lease_generation, fence
   - old/new access revision, old/new root set, new data generation
   - `read_transcript_digest`, `writeback_digest`, `checkpoint_commitment`, `recovery_grant_digest`
7. 정확한 commit 요청, 새 checkpoint 바이트, 검색 결과(hits)를 journal의 `prepared`에 fsync한다. 그 다음에 전송한다.
   journal JSON이 AEAD 한 메시지의 상한(64 MiB)을 넘으면 32 MiB chunk로 나눠 봉인한다(`journal.rs` 모듈 주석,
   header version 2. chunk AAD에 index와 마지막 표시가 들어가 순서 변경·누락·잘림을 거부한다).

검색 commit은 `access_revision`만 +1 한다. `data_generation`은 유지된다(설계 §2.4).

---

## 8. Receipt, 승격, ACK

`finish_after_receipt` (`client.rs`)는 다음 순서를 지킨다.

1. receipt를 검증한다(`check_receipt`).
   - 서비스 authority 서명이 맞아야 한다.
   - tenant, collection, incarnation, request_id가 맞아야 한다.
   - `request_digest == binding digest`, `operation`이 맞아야 하고, `status == Committed`여야 한다.
   - data generation, access revision, root set, `checkpoint_commitment`가 맞아야 한다.
2. receipt를 journal에 fsync한다.
3. checkpoint를 원자적으로 승격한다(`write_atomic`: temp 파일 쓰기, fsync, rename, 디렉터리 fsync). 그 뒤 journal에 `promoted`를 기록한다.
4. `ack(request_id, {request_digest, checkpoint_commitment})`를 보낸다.
5. journal 파일을 삭제한다(디렉터리 fsync 포함).
6. 그 다음에야 결과를 애플리케이션에 반환한다(스펙 §13.3 6번).

---

## 9. Stash 한도

- `Limits::max_stash_blocks`는 매니페스트에 고정되며 트리마다 적용된다.
- **genesis에서만 강제한다.** 배치 뒤 남은 block이 상한을 넘으면 `BUDGET_EXCEEDED`이고, genesis는 read가 없으므로
  서버에 아무것도 공개되지 않는다(§6).
- **검색 뒤에는 soft bound다.** read가 이미 서버에 공개된 뒤에 거부하면 같은 `op_seed`의 결정적 replay도 같은
  overflow를 만나 컬렉션이 `recovery_required`에 영구히 갇힌다. 그래서 검색은 stash가 상한을 넘어도 commit한다.
  - checkpoint는 stash를 `max_stash_blocks`까지 padding한다. 상한을 넘은 stash만 padding 없이 실제 개수로 저장된다
    (stash ≤ 상한일 때의 형식과 바이트 단위로 같다, `checkpoint.rs`). 이때 로컬 checkpoint 길이가 stash 크기를
    드러낸다. 서버는 commitment만 보므로 서버 transcript는 변하지 않는다.
  - `PrivateIndexClient::stash_over_bound()`가 상태를 알려 준다. 넘친 block은 이후 검색의 eviction으로 줄어든다.
  - 시험: `tests/stash.rs` `stash_overflow_after_reads_commits_and_survives_a_reopen`(Z=1, 상한 1, 200회 중 다수 초과 →
    모두 commit, audit 통과, 디스크에서 다시 열어 20회 더).
- 상한 초과 확률은 통계적이다. 아래는 실험값이고 보장이 아니다(`tests/stash.rs`).

| 실험 | 설정 | 관측 최대 stash |
| --- | --- | --- |
| 클라이언트 검색 2000회 | n=48, Z=2, `max_stash = 16`, `P = 2`, `R_h = 4` | 3 |
| 직접 ORAM 접근 (약 79k 접근) | h=7, Z=2, 꽉 찬 트리(leaf당 block 1) | 5 |
| 직접 ORAM 접근 (약 79k 접근) | h=7, Z=3 | 1 |

### writeback 상한 (liveness 위험)

`private_writeback_bytes` 초과(`LIMIT_EXCEEDED`)는 여전히 read 이후에 판정된다. 같은 operation의 replay도 같은
writeback을 만들므로 완료할 수 없다. `abandon_unresolved()`가 이 operation을 포기하고, 공개된 leaf를 상한 안에 드는
refresh 여러 개로 재무작위화한다(`docs/RECOVERY.md` §7.1, §7.2, `tests/abandon.rs`). 상한이 경로 하나도 담지 못하면
재구축이 필요하다. 매니페스트를
만들 때 `sec_client::private_writeback_worst_case`로 최악값을 계산하고 상한을 그 이상으로 둔다.
`sec_client::private_index_advice`(Python: `qdrant_sec.private_index_advice`)가 Z < 4, `max_stash_blocks` < 64,
writeback 상한 < 최악값을 경고한다(§13.3).

---

## 10. Checkpoint 형식과 commitment (`checkpoint.rs`)

```text
header (= AAD) = canonical(CHECKPOINT_AAD; u8 1, u32 version=1, uuid collection_id, uuid incarnation_id,
                          digest32 manifest_digest, str key_id, u64 key_epoch, u64 access_revision)
file           = u32be(len(header)) || header || nonce(12) || AES-256-GCM(plaintext) || tag(16)
key            = HKDF(owner private-index master, purpose = Checkpoint)
nonce          = op_seed 스트림 "checkpoint-nonce"
commitment     = SHA256(canonical(CHECKPOINT; bytes file))
```

평문(`QCP2`)의 내용은 다음 순서다.

1. `version`, `manifest_digest`, `access_revision`, `data_generation`
2. root set (`hnsw`, `result` 순)
3. `node_count`, `entry_node`, `entry_level`
4. 트리마다: geometry, `pos` 목록, stash(실제 항목 뒤에 빈 항목으로 `max_stash_blocks`까지 padding)
5. 세 `ClientNonceBudget`의 `(used, limit)`: hnsw bucket 키, result bucket 키, checkpoint 키

`open`의 검사는 다음과 같다.

- header가 이 매니페스트의 collection, incarnation, manifest digest, key와 맞아야 한다. 다르면 `CONTEXT_MISMATCH`다.
- 전체 크기에 상한이 있다.
- 평문 안의 revision이 header revision과 같아야 한다.
- root set 이름이 정확히 `[hnsw, result]`여야 한다.
- `pos`가 범위 안에 있어야 하고, stash 항목이 `pos`와 일치해야 하며, padding이 0이어야 한다.

서버는 checkpoint 본문을 받지 않는다. commit binding과 head에 들어가는 commitment만 저장한다(스펙 §14.1, `sec-state/migrations/0001_init.sql` 주석).
파일 위치는 `ClientConfig::state_dir/checkpoint.qcp`, journal은 `state_dir/journal.qj`다(`client.rs` 상수).
클라이언트 AEAD 사용량이 checkpoint에 결합되어 있으므로, 오래된 checkpoint로 되돌리면 사용량도 되돌아간다.
이 경우는 서버 head의 commitment와 revision 비교로 감지된다(`docs/RECOVERY.md` §5).

- **사용량 사전 검사:** 검색은 세션을 열기 **전에** 두 bucket 키의 남은 봉인 횟수가 최악 writeback
  (`min(2^(h+1)−1, R·P·(h+1))` bucket, index별)을 감당하는지 확인한다(`check_seal_budget`). 모자라면
  `BUDGET_EXCEEDED`이고 journal도 서버 요청도 없다. 그래서 read 뒤 봉인 단계에서 실패해 collection이
  `recovery_required`로 갇히지 않는다(`tests/durability.rs`의 `exhausted_seal_budget_is_refused_before_any_read`).
  남은 검색 수는 `searches_remaining()`으로 본다.
- **`state_dir` 소유:** `state_dir`은 클라이언트 하나가 쓴다. `open`이 `state.lock`에 OS advisory lock을 잡고 프로세스
  안 등록과 함께 두 번째 클라이언트를 `UNAVAILABLE`로 거부한다. 원자적 쓰기의 temp 이름은 고유하고
  (`{이름}.{pid}.{난수}.tmp`) 실패하면 지운다(`docs/RECOVERY.md` §2).
- **로컬 I/O 오류:** `INTERNAL` "local state storage failed ({역할}: {종류})". 역할과 `ErrorKind` 이름만 담고 OS
  메시지·경로는 담지 않는다.

---

## 11. 서버 측 상태 (`crates/sec-state`)

서버는 키, position map, stash, checkpoint 본문을 갖지 않는다(`sec-state/src/lib.rs` 모듈 주석).
PostgreSQL 스키마는 `crates/sec-state/migrations/0001_init.sql`에 있다. `MemStore`는 같은 conformance 시험(`sec-state/src/conformance`)을 통과한다.

| 테이블 | private에서의 역할 |
| --- | --- |
| `collection_heads` | head (`access_revision`, `data_generation`, `root_set`, `checkpoint_commitment`, `last_request_digest`, 서명), `lease_generation`, `fence`, `frozen_by_export`, `acked_access_revision`. 모든 head 전이는 이 행을 `FOR UPDATE`로 잠근다 |
| `bucket_versions` | `(index_name, bucket_id, write_revision)`별 불변 버전, 암호문, `node_hash` |
| `sessions` | kind(`genesis`/`search`/`recovery` + `original_session_id`), owner key, lease generation, fence, baseline, 만료, 상태(`open`/`committed`/`aborted`/`expired`/`recovered`), prepared request |
| `read_windows` | 응답 **전에** 기록되는 window(seq, index, 순서 보존 leaves, digest, fence, baseline, `replay` 표시) |
| `staged_buckets`, `staged_chunks` | commit 전 writeback. serving에 보이지 않는다. chunk digest로 멱등성을 지킨다 |
| `operations` | `prepared`/`committed`/`aborted`, receipt, prepared binding, ACK와 ACK checkpoint |

### 11.1 세션과 fence

- `sessions_one_open` unique index가 collection당 열린 세션을 하나로 제한한다(스펙 §13.2).
- 세션을 열 때마다 `lease_generation`과 `fence`가 +1 된다(`logic.rs`의 `plan_open`). fence는 collection 안에서 unique하다.
- 다른 세션이 열려 있으면 열기가 `LEASE_FENCED`로 실패한다.
- 미해결 세션이 있거나 상태가 `recovery_required`이면 Search/Genesis 세션 열기가 `RECOVERY_REQUIRED`로 실패한다.
- 헤드 상태와 kind가 맞지 않으면 `STALE_REVISION`이다. Genesis는 head가 genesis일 때만, Search는 genesis가 아닐 때만 열 수 있다.
- 모든 window, stage, commit 요청은 `check_live`를 거친다. 세션이 open이고, 만료 전이고, fence가 현재 값이어야 한다. 아니면 `LEASE_FENCED`다.
- **만료**는 두 경로로 일어난다. 각 연산 앞에서 lazy하게 처리되고, `expire_sessions(now)`로 일괄 처리된다. 만료 효과(`expiry_effect`)는 다음과 같다.

| 세션 | 만료 시 |
| --- | --- |
| Search/Genesis, window 없음 | prepared operation → `aborted`, staged 삭제 |
| Search, window 있음 | collection → `recovery_required`; 세션은 "unresolved root"가 됨; staged 삭제 (prepared operation은 유지) |
| Recovery | collection은 `recovery_required` 유지; 이 세션의 prepared → `aborted`; 원래 세션은 계속 unresolved |

### 11.2 Window

`plan_window`가 window 요청을 처리한다.

- 같은 seq에 같은 digest가 다시 오면 저장된 window를 그대로 반환한다(`repeated`). 다른 digest면 `REPLAY_CONFLICT`다.
- seq는 순서대로 와야 하고, index와 leaf 수는 `window_shape`과 같아야 하며, leaf는 범위 안이어야 한다. 예산을 넘으면 `BUDGET_EXCEEDED`다.
- Genesis 세션은 window를 읽을 수 없다(`BUDGET_EXCEEDED`).
- Recovery 세션에서 원래 기록된 seq를 다시 읽으면 leaves가 원본과 같아야 한다. 이 window는 `replay = true`로 저장되고 예산에 다시 계산되지 않는다.
- 응답(`load_window`)은 baseline 이하의 최신 bucket 버전들과 frontier 해시(`node_hashes`)로 만든다. 없는 bucket은 무결성 오류다.
  같은 transcript의 앞선 window가 이미 보낸 bucket은 생략한다(§7.5 3단계). frontier는 생략과 무관하게 그대로 보낸다.
- 세션 lease는 window나 stage chunk를 받아들일 때마다 그 세션의 TTL만큼 다시 시작한다(`logic::progress_lease`,
  `docs/RECOVERY.md` §4.1). 따라서 read 전체가 TTL보다 길어도 진행하는 동안은 만료되지 않는다. grant에 서명된
  `expires_at_unix_ms`는 open 때의 값으로 남으므로 갱신 뒤의 멱등 재-open도 같은 grant(같은 grant digest)를 받는다.

### 11.3 Stage

`plan_stage`가 stage 요청을 처리한다.

- 세션이 live여야 한다.
- 같은 `(index, chunk_seq)`에 같은 digest가 오면 멱등 처리하고, 다른 digest면 `REPLAY_CONFLICT`다.
- 각 bucket은 id가 범위 안이어야 하고, `write_revision`이 baseline + 1이어야 하며, 고정 크기여야 한다.
- 지금까지의 read path 합집합 밖의 bucket은 `INTEGRITY_VIOLATION`이다. Genesis는 모든 bucket을 허용한다.
- 같은 bucket을 두 번 올리면 거부한다.

### 11.4 Commit 검사 (설계 §12.5 ↔ `logic.rs`의 `plan_commit`)

| 설계 §12.5 | 구현 |
| --- | --- |
| 1 세션 active·fence·만료 전 | `check_live` |
| 2 binding identity | `check_binding_session`: tenant/collection 불일치는 `INVALID_ARGUMENT`, incarnation 불일치는 `CONTEXT_MISMATCH`, session/lease/fence 불일치는 `LEASE_FENCED`, kind 불일치는 `INVALID_ARGUMENT`. 세션에 prepared digest가 있으면 같아야 한다(`REPLAY_CONFLICT`) |
| 7 서명 (구현은 먼저 수행) | 세션의 `owner_key_id` 키로 binding 서명과 new head 서명을 검증한다 |
| 3 revision·root | `old == head`(아니면 `STALE_REVISION`), `new_access_revision == old + 1`. Genesis는 head가 (0,0)이고 `new_data_generation == 1`이어야 한다. Search/Recovery는 `new_data_generation == head.data_generation`이어야 한다 |
| 4 transcript | 세션 transcript의 window 수, seq, index, leaf 수가 budget과 정확히 같아야 한다(Genesis는 0). `read_transcript_digest`가 일치해야 한다. Recovery는 grant digest가 필수다. group에 prepared binding이 있으면 `writeback_digest`, `new_root_set`, `checkpoint_commitment`, `read_transcript_digest`가 원본과 같아야 한다(`REPLAY_CONFLICT`) |
| 5 writeback 집합 | staged + inline bucket. 고정 크기, revision = new, 중복 없음. 인덱스별 id 집합이 read path 합집합과 같아야 한다(Genesis는 전체). 합계가 `private_writeback_bytes`(Genesis 제외) 이하여야 한다 |
| 6 digest·root 재계산 | `writeback_digest`를 재계산한다. 서버가 저장된 node hash로 root를 재계산해 `new_root_set`과 비교한다 |
| 7 new head | `last_request_digest = request digest`, `checkpoint_commitment`가 binding과 같아야 한다 |
| 8 반영 | bucket 버전 insert, head 교체, `recovery_required → active`. group의 prepared op는 `aborted`, unresolved 원본 세션은 `recovered`, operation은 `committed`(서명된 receipt), 세션은 `committed`, staged 삭제 |

conformance 시험 `commit_validations_leave_no_partial_state`가 23가지 변조 commit을 확인한다. 각각 head, operation 행, 보이는 bucket이 바뀌지 않고 세션이 열린 채로 남아야 한다.

- **멱등성:** 같은 `request_id`에 같은 digest가 오면 저장된 receipt를 반환한다. 이 확인은 만료 처리보다 먼저 하므로 만료 뒤에도 동작한다. 다른 digest면 `REPLAY_CONFLICT`다.
- **PostgreSQL 트랜잭션:** `SERIALIZABLE`에 head 행 잠금을 쓰고, serialization 실패 시 제한된 횟수만 재시도한다(`StoreConfig::max_tx_retries`, 기본 16).
  재시도는 이미 준비된 데이터만 다시 쓴다. 트랜잭션 안에서 암호 연산을 하지 않는다.

### 11.5 ACK와 GC

- `ack_operation`은 committed operation에만 허용된다. `prepared`이면 `OUTCOME_PENDING`, `aborted`이면 `INVALID_ARGUMENT`다.
- ACK의 checkpoint commitment는 receipt의 commitment와 같아야 한다(`INTEGRITY_VIOLATION`). ACK는 같은 값으로만 반복할 수 있다.
- private ACK는 `acked_access_revision`을 올린다.
- `gc_bucket_versions`는 수평선 이하에서 대체된 bucket 버전만 지운다.
  수평선 = `min(head, acked_access_revision, live lease의 revision, open 또는 unresolved 세션의 baseline)`.
  즉, 복구에 필요한 baseline 버전은 ACK와 복구 전까지 보존된다(스펙 §14.1).

---

## 12. 서버가 알게 되는 것

서버(서비스 프로세스, DB, DB 덤프 열람자)가 관찰할 수 있는 정보는 다음과 같다.

- **매니페스트에 고정된 값:**
  - dimension, distance, `capacity`
  - 트리 높이, Z, B, B_r
  - HNSW 파라미터(`m`, `ef_*`, `max_layers`, `fixed_neighbor_slots`)
  - 검색 budget, stash 상한, writeback 상한
- **검색마다 보이는 것:**
  - 세션 열기와 commit/ACK의 시각
  - window 수와 window당 leaf 수(고정)
  - leaf 값 자체(Path ORAM에 따라 균일 무작위), bucket 암호문(고정 크기)
  - writeback bucket 집합(= 읽은 path 합집합)
  - 새 root, `checkpoint_commitment`, access revision이 1 오르는 것
- **고정되지 않은 것:**
  - window 응답의 union bucket 수와 frontier 크기는 무작위 leaf에 따라 달라진다. query 내용에는 의존하지 않는다.
  - JSON으로 직렬화된 leaf 숫자의 자릿수가 달라 메시지 길이가 조금씩 다르다.
  - `tests/transcript.rs`의 검사 항목은 네 가지다.
    - bucket 수와 frontier 수가 leaf의 함수일 뿐이다.
    - write set이 read bucket 합집합과 같다.
    - leaf 분포가 chi-square 검정에서 균일하다.
    - genesis shape가 데이터에 의존하지 않는다.
- **세션 밖에서 생기는 전사:** early return은 없다. 그러나 오류, 취소, 재시도, 복구는 별도로 공개되는 전사를 만든다(스펙 §13.1).
  - recovery 세션의 replay window
  - 첫 read 전 abort
  - integrity 실패 후 중단
  - 재전송 횟수
- **서버가 얻지 못하는 것:**
  - 논리 ID: `ids_hidden`에서는 결과 ORAM 안에만 있다.
  - 벡터 평문, 그래프 구조, position map, stash, `k`(결과 접근 수는 항상 `R_r × P_r`)
  - 실제/dummy 접근의 구분
- **프로파일:** 이 crate는 `ids_visible`과 `ids_hidden`을 같게 처리한다(`profile.is_private()`).
  `ids_hidden`에서 Qdrant projection을 금지하는 것은 `sec-qdrant-adapter`(`projection.rs`: `POLICY_MISMATCH`)와 `sec-policy`가 강제한다.
- **숨기지 않는 것:** 접속 시각, 클라이언트 연결, 외부 애플리케이션의 후속 행동, 성공/실패 여부(스펙 §9).

---

## 13. 파라미터 지침

### 13.1 검증 제약 (`PrivateIndexParams::validate`, `manifest.rs`)

- `1 <= capacity <= 2^h · Z`: 두 트리 모두에 적용된다.
- `paths_per_round`와 `result_paths_per_round`는 1 이상, `private_window_paths` 이하여야 한다.
- `base_rounds >= 1`, `result_rounds >= 1` (`upper_rounds`는 0 허용)
- `total_windows() <= private_rounds`
- `1 <= fixed_result_k <= max_top_k`
- `R_r · P_r >= fixed_result_k`
- `B >= 5 + 4d + 4·(F + (L−1)·m)`: 클라이언트(`NodeLayout::new`)가 검사한다.

### 13.2 예산과 recall (측정값)

**원인 분석 (2026-12-13).** 이전 grid 파라미터(`m`=16, `ef_c`=100, `ef_s`=128, `L`=4, `F`=32, `P`=16, `upper`=4, 층 0
예산 = N의 25%)에서 N=1k uniform recall@10이 0.66–0.80(p10 0.3–0.5)였고 d ≥ 768 칸 대부분이 목표에 못 미쳤다.
같은 그래프에서 brute force(정답), 교과서 HNSW 검색(평문, `ef`=128, 예산 없음), 같은 planner(예산 없음), 같은
planner(grid 예산)를 grid와 같은 corpus·질의 생성기로 비교했다(질의 100개, 평문 실험 하네스, 결정적).

| N=1k | 교과서 HNSW `ef`=128: recall / 평가 node | planner, 예산 없음 | planner, grid 예산(≤ 305 fetch) |
| --- | --- | --- | --- |
| d=128 uniform | 0.997 / 981 | 0.997 / 941 | 0.784 / 287 |
| d=128 clustered | 0.999 / 487 | 0.999 / 453 | 0.936 / 283 |
| d=768 uniform | 0.988 / 996 | 0.989 / 959 | 0.683 / 287 |
| d=768 clustered | 0.997 / 512 | 0.997 / 480 | 0.912 / 284 |
| d=768 near_tie | 0.997 / 411 | 0.997 / 381 | 0.909 / 274 |

- **알고리즘 결함은 없다.** 예산이 없으면 planner는 교과서 HNSW와 같은 recall을 낸다. 그래프 빌드, 거리(f64 내적,
  cosine L2 정규화), entry point·레벨, 이웃 선택, 저장 벡터(f32 그대로, 양자화 없음) 모두 원인이 아니다.
- **원인은 예산 절단이다.** `ef`=128 beam이 끝나려면 300–1000개 node를 평가해야 하는데 grid 예산은 약 290개였다.
  절단된 넓은 beam은 같은 수를 평가한 좁은 beam보다 낫지 않다. `ef`를 예산에 맞게 줄여도 recall은 평가 수로 정해진다
  (N=1k d=768 uniform: `ef`=16은 406개 평가에 0.77, `ef`=32는 598개에 0.86).
- **recall은 거의 평가한 node 수로만 정해진다.** 같은 평가 수에서 `m`(8–48), `ef_construction`(100–400), upper
  round 수(0–8), `P`(16–128)는 recall을 0.03 이상 바꾸지 못했다(`ef_construction` 200이 N=10k d=128에서 +0.02).
- **필요한 평가 수는 데이터에 달렸다.** uniform corpus(질의 절반이 무작위 방향)는 근접 이웃 구조가 없어 거의 선형
  탐색이 필요하다. 목표(평균 ≥ 0.95, p10 ≥ 0.90, 질의 100개)를 처음 만족한 평가 비율(평가 node / N):

| d | N=1k uniform | N=10k uniform | N=10k 비균일 (d=128: 4종, d ≥ 768: clustered) |
| --- | --- | --- | --- |
| 128 | 0.73 | 0.40 | ≤ 0.20 |
| 768 | 0.93 | 0.80 | ≤ 0.20 |
| 1536 | 0.86 | 0.90 | ≤ 0.20 |

**권장 파라미터** (`sec_private_index::tuning::recommended`; `PrivateParamsBuilder` 기본값과 grid가 같이 쓴다):
`m`=16, `ef_construction`=200, `F`=32, `L = clamp(ceil(log_16 N), 2, 8)`, `P`=64(프로토콜 hard 상한), `upper`=2,
`base = ceil(f·N/64) + 1`, `ef_search = base × P`(§7.2: beam이 예산 전부를 쓴다). 층 0 fetch 비율 `f`
(`worst_case_fetch_fraction`)는 위 측정에 여유 0.1을 더한 값이다: d ≤ 128에서 N ≤ 1k는 0.85, N=10k는 0.5(사이는
log N에 선형), d ≥ 512는 1.0(그래프 전체 순회), 128 < d < 512는 log d에 선형. N > 10k는 d ≤ 128 직선을 연장하고
0.25에서 멈춘다(측정하지 않은 범위). 모든 값은 공개 매니페스트 파라미터이므로 transcript shape는 매니페스트만의
함수로 남는다.

- 기본 한도(`Limits::default()`: window당 16 path, 256 window, writeback 64 MiB)는 이 예산보다 작다. `ManifestBuilder::
  private_ann`은 `limits()`를 따로 주지 않았으면 private 한도를 파라미터에 맞게 넓힌다(`fit_private_limits`: window
  path 수, window 수, writeback 최악값, read window 응답 최악값). 한도를 직접 주면 그대로 서명하므로
  `PrivateParamsBuilder::within_limits(&limits)`로 그 안에서 예산을 잡는다.
- 구조가 있는 데이터(군집, 실제 임베딩)는 훨씬 작은 예산으로 충분하다. 자기 데이터로 recall을 측정한 뒤
  `PrivateParamsBuilder::fetch_fraction(0.2)` 등으로 줄인다. `private_index_advice`는 예산이 권장값보다 작거나
  `ef_search`가 층 0 fetch 용량보다 작으면 경고한다.

**예산–비용 trade-off** (평문 실험 하네스, 질의 100개, `P`=64, `upper`=4, `ef_c`=200; 첫 열은 층 0 fetch 용량
`base × P / N`; 전송량은 같은 기하에서 균일 leaf로 계산한 read + writeback 기대값이며 grid 실측과 ±3% 안에서 맞는다;
목표 = 평균 ≥ 0.95 그리고 p10 ≥ 0.90):

| N, d | 층 0 fetch / N | uniform recall 평균 / p10 | clustered | 전송 MB/질의 |
| --- | --- | --- | --- | --- |
| 1k, 128 | 0.5 / 0.7 / 0.9 / 1.0 | 0.92/0.8 · 0.98/0.9 · 1.00/1.0 · 1.00/1.0 | 0.99/1.0 · 1.00 · 1.00 · 1.00 | 14 · 17 · 21 · 22 |
| 1k, 768 | 0.5 / 0.75 / 0.9 / 1.0 | 0.83/0.5 · 0.94/0.8 · 0.99/1.0 · 1.00/1.0 | 0.5에서 0.99/1.0 (`P`=16) | 55 · 70 · 82 · 85 |
| 10k, 128 | 0.2 / 0.4 / 0.6 / 0.8 | 0.86/0.6 · 0.97/0.9 · 0.99/1.0 · 1.00/1.0 | 0.99/1.0 · 1.00 · 1.00 · 1.00 | 89 · 155 · 217 · 277 |
| 10k, 768 | 0.2 / 0.4 / 0.6 / 0.8 / 1.0 | 0.61/0.3 · 0.77/0.5 · 0.88/0.7 · 0.95/0.9 · 1.00/1.0 | 0.99/1.0 · 1.00 · 1.00 · 1.00 · 1.00 | 352 · 612 · 858 · 1094 · 1334 |
| 10k, 1536 | 0.2 / 0.5 / 0.7 / 0.9 / 1.0 | 0.55/0.2 · 0.77/0.6 · 0.89/0.8 · 0.97/0.9 · 1.00/1.0 | 0.99/1.0 · 1.00 · 1.00 · 1.00 · 1.00 | 668 · 1402 · 1861 · 2303 · 2529 |

grid 전·후 비교는 §13.5와 `docs/SPEC.md` "측정 결과"에 있다.

`tests/recall.rs`의 기존 상시 시험(32차원 Gaussian cluster, 명시 파라미터)은 그대로다:

| n | HNSW (`m`/`ef_c`/`ef_s`/`L`/`F`) | budget (`upper`/`base`/`P`/`R_r`/`P_r`) | 패딩 path 예산 / n | 실제 fetch / n | recall@10 평균 | p10 | 시험 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1000 | 8/64/48/4/16 | 4/30/8/2/5 | 27.2% | 24.1% | 0.957 | 0.90 | 상시 (`>= 0.90`, `>= 0.70` 단언) |
| 4096 | 16/200/128/4/32 | 4/40/16/2/5 | 17.2% | 16.0% | 0.980 | 0.90 | `#[ignore]`, release `--ignored` (`>= 0.95`, `>= 0.90` 단언) |

### 13.3 전송·writeback 규모 (공식으로 계산한 추정, 측정값 아님)

권장 파라미터의 실측 전송량은 §13.2 trade-off 표와 `docs/SPEC.md` 측정 결과에 있다. 아래는 `tests/recall.rs` 구성의 추정이다.

bucket 크기 `C = 40 + Z(8+B)`, m개의 균일 path 합집합의 기대 크기 `Σ_l 2^l(1 − (1 − 2^−l)^m)`로 계산했다.

| 구성 | read/search | writeback/search (기대) | writeback 최악 |
| --- | --- | --- | --- |
| n=1000 (h=10) | 약 4.7 MB | 약 1.8 MB | 약 4.4 MB |
| n=4096 (h=12) | 약 13.6 MB | 약 5.6 MB | 약 17.4 MB |

**`private_writeback_bytes`는 최악값 이상으로 정해야 한다.**
최악값 = `min(2^(h+1)−1, R_h·P·(h+1))·C_h + min(2^(h_r+1)−1, R_r·P_r·(h_r+1))·C_r`이다.
writeback 상한 초과는 read 이후에 판정되어 operation을 완료할 수 없게 만든다(§9). 매니페스트 검증(서버)은 이 관계를
검사하지 않는다. 클라이언트 쪽 계산은 `sec_client::private_writeback_worst_case(params)`이고,
`private_index_advice(limits, params)`가 상한이 이보다 작으면 경고한다(`crates/sec-client/src/manifest.rs`).

### 13.4 Z와 `max_stash_blocks`

- Z가 작으면 bucket이 작아 전송량이 줄지만 stash 압력이 커진다. 측정한 Z=2/3에서 관측 최대값은 상한보다 훨씬 작았다(§9).
- `max_stash_blocks`는 checkpoint 크기를 정한다. 트리마다 `max_stash · (8 + B)` 바이트가 padding으로 항상 포함된다.
  검색 중 초과는 더 이상 정지가 아니지만(§9) checkpoint 크기로 드러나므로 **넉넉하게** 잡는다. 권장 최소값은
  `RECOMMENDED_MIN_STASH_BLOCKS = 64`이고 Z는 4 이상을 권장한다(`private_index_advice`). 시험 구성은 recall 시험에서
  96, 소규모에서 16–48이다.
- 한 세션이 접근하는 실제 block 수(`R_h·P` 이하)보다 작은 상한은 피한다.
  overflow 확률에 대한 분석적 상한은 이 구현에서 계산하지 않았다. 위 수치는 관측값이다.
- 권장 예산은 검색마다 그래프의 상당 부분(d ≥ 512에서는 전부)을 실제로 접근한다. grid(N=1k·10k, 질의 21개,
  `max_stash` 96)에서 stash는 매 칸 끝에 상한 안이었다(`audit`).

### 13.5 평가 grid (스펙 §22)

`crates/sec-private-index/tests/quality_grid.rs`(`#[ignore]`, release)가 `N ∈ {1k, 10k, 100k} × d ∈ {128, 768, 1536}
× corpus ∈ {uniform, clustered, duplicate, near_tie, outlier}`의 모든 칸을 passed/failed/aborted(사유 포함)로 기록한다.
칸마다 자식 프로세스(`ulimit -v` 메모리 상한, 시간 상한)로 실행하고, recall@10 평균·p10(점수 기준, 동점 허용),
지연 p50/p95/p99, 처리량, 질의당 전송 바이트(transcript), peak RSS, build 시간, checkpoint 크기·로드 시간, 복구
시간(commit 직전 fault 뒤 `recover`)을 `target/quality-grid/private-index.{json,md}`에 쓴다. DB WAL 바이트는 FakeServer
기준이라 기록하지 않는다(null). 실행·결과와 지원 규모 선언은 `docs/SPEC.md` "평가 grid와 지원 규모"에 있다.

- 칸의 파라미터는 `tuning::recommended(N, d, …, P ≤ 64, window ≤ 4096)`(§13.2)이다. `SEC_GRID_BUDGET_PERCENT`를 주면
  층 0 예산을 N의 그 비율로 바꾼다.
- **bucket 생략 효과(2026-12-13, release, 질의당 바이트 = 받은 window bucket + writeback):** 같은 실행에서
  생략 없이 보냈을 바이트도 함께 기록한다(`bytes_per_query`, `unelided_bytes_per_query`).

  | 칸 | 생략 후 | 생략 없음 | 비 |
  | --- | --- | --- | --- |
  | N=1k d=128 (5 corpus) | 약 6.4 MB | 약 17.8 MB | 0.36 |
  | N=1k d=768 (5 corpus) | 약 27.1 MB | 약 82.2 MB | 0.33 |
  | N=1k d=1536 (5 corpus) | 약 51.8 MB | 약 157 MB | 0.33 |
  | N=10k d=128 clustered | 75.0 MB | 185.0 MB | 0.41 |

  N=1k 15칸은 recall이 모두 통과했다(uniform d=128 0.995/1.0, 나머지 1.0/1.0). N=10k d=128 clustered는 1.0/1.0, p50
  1735 ms다. N=10k d=768·1536은 이번에 다시 재지 않았다. 생략은 window 응답만 줄이고 writeback(경로 합집합 전체)은
  그대로이므로, d ≥ 512의 권장 예산이 그래프 전체를 순회하는 비용은 남는다.
- 결과(2026-12-13): N=1k·10k의 d ∈ {128, 768, 1536} × 5 corpus 30칸이 모두 통과했다(이전 파라미터에서는 N=1k 4/15,
  N=10k 5/15 통과, d=1536 중단). 대가로 질의당 전송량과 지연이 늘었다: N=1k는 1.9–2.2배, N=10k d=128은 1.6배,
  N=10k d=768은 2.9배(463 → 1342 MB, 2.6 → 5.7초).
- **peak RSS:** 시험 프로세스는 클라이언트와 FakeServer를 함께 담는다. 이전에 보고된 N=10k d=768의 5.3 GiB는
  클라이언트가 아니라 FakeServer가 commit마다 모든 bucket 버전과 stage 사본을 버리지 않은 탓이었다(질의 2개 1.7 GiB,
  10개 3.3 GiB, 20개 5.3 GiB로 질의 수에 비례). FakeServer가 이제 서비스처럼 읽을 수 없는 버전과 끝난 세션의 stage를
  정리하므로(`collect_garbage`, bucket당 최대 2버전) 같은 칸이 질의 20개에서 1.6–1.9 GiB, N=10k d=128은 1.4 GiB → 0.45 GiB다.
  남은 값은 트리 크기(N=10k d=768에서 암호문 약 210 MB)의 약 8배로, FakeServer의 현재·이전 버전과 genesis·검색 중
  클라이언트의 평문 overlay, 봉인된 writeback, stage chunk가 겹친 값이다. 클라이언트는 genesis에서 봉인 뒤 평문 트리와
  그래프를 바로 놓는다.

---

## 14. 시험 위치

| 항목 | 위치 |
| --- | --- |
| §4.1 반례, 종료 후 round 무접근, 정렬 | `crates/sec-private-index/src/search.rs` tests |
| ORAM invariant, genesis 결정성, 중복/잘못된 위치 거부 | `crates/sec-private-index/src/oram.rs` tests |
| codec round-trip, 고정 크기, 디코더 무 panic | `crates/sec-private-index/tests/codec_props.rs` |
| 암호화/평문 동작 일치 | `crates/sec-private-index/tests/behaviour.rs` |
| recall | `crates/sec-private-index/tests/recall.rs` |
| transcript shape, bucket 생략, real/dummy 결합 구별 불가 | `crates/sec-private-index/tests/transcript.rs` |
| abandon·refresh(writeback 상한, journal 유실, leaf 재사용) | `crates/sec-private-index/tests/abandon.rs`, `crates/sec-client/tests/private_crash.rs` (`journal_lost`, `writeback_limit_abandon_*`) |
| 무결성 (window·grant·receipt 변조) | `crates/sec-private-index/tests/integrity.rs` |
| crash/복구, lease 갱신, 사용량 사전 검사, `state_dir` lock, I/O 오류 종류 | `crates/sec-private-index/tests/durability.rs` (FakeServer) |
| stash (soft bound 포함) | `crates/sec-private-index/tests/stash.rs` |
| 정확한 중복 벡터 | `crates/sec-private-index/src/hnsw.rs` tests, `tests/recall.rs` `recall_at_10_with_exact_duplicates` |
| journal chunk 봉인 | `crates/sec-private-index/src/journal.rs` tests |
| 권장 파라미터, `ef_search`가 예산을 다 쓰는지 | `crates/sec-private-index/src/tuning.rs` tests, `crates/sec-client/src/manifest.rs` `default_private_params_carry_the_recommended_budget` |
| FakeServer 버전·stage GC | `crates/sec-private-index/tests/behaviour.rs` (`max_versions_per_bucket() <= 2`) |
| 평가 grid | `crates/sec-private-index/tests/quality_grid.rs` (`--ignored`) |
| 서버 세션·window·stage·commit·recovery·ACK·GC | `crates/sec-state/src/conformance/cases.rs` (Mem + PG) |

클라이언트 시험은 `FakeServer`에 대해, 서버 시험은 `sec-state` conformance fixture에 대해 실행된다.
`sec-service`를 거치는 클라이언트↔`sec-state` 종단 시험은 `crates/sec-client/tests/private_crash.rs`(MemStore·PostgreSQL,
HTTP 응답 유실·요청 거부·클라이언트 재시작)와 `crates/sec-service/tests/private_e2e.rs`(세션 만료 → recovery 완료 등)다.

---

## 15. 스펙·설계와의 차이

| 항목 | 스펙/설계 | 구현 | 이유 / 영향 |
| --- | --- | --- | --- |
| HNSW `seed_commitment` | 설계 §2.4 `HnswParams`에 포함 | 없음 (`manifest.rs`의 `HnswParams`). build seed는 클라이언트 입력 또는 `op_seed`에서 파생 | 그래프는 ORAM에 저장되므로 seed를 다시 쓸 일이 없다. 매니페스트로 빌드 재현성을 증명할 수는 없다 |
| 결과 fetch 수 | 설계 §7 "정확히 `fixed_result_k`개 접근" | 항상 `R_r × P_r` path (`>= fixed_result_k`) | 고정 shape라는 점은 같다. 접근 수는 `fixed_result_k`보다 클 수 있다 |
| stash 초과 처리 | 스펙 §13.2 "안전한 상태로 정리한 뒤 오류" | genesis에서만 오류. 검색 뒤 초과는 commit하고 checkpoint에 padding 없이 저장(soft bound, §9) | read 이후 거부는 결정적 replay와 양립하지 않아 컬렉션을 가뒀다. 대가로 로컬 checkpoint 크기가 stash 크기를 드러낸다 |
| window digest의 세션 binding | 설계에 명시 없음 | 클라이언트와 `sec-state`(`plan_window`) 모두 recovery 세션에서도 **원래 세션 id**로 window digest를 계산한다 | recovery가 원래 세션의 window를 같은 digest로 재현한다(클라이언트 `SessionCtx::origin`과 같음) |
| recovery commit의 operation 종류 | — | 클라이언트와 `sec-state` 모두 Recovery 세션 receipt를 `PrivateRecover`로 기록·검사한다 | 서버를 거친 종단 시험(`sec-client/tests/private_crash.rs`)이 확인한다 |
| recovery commit의 request_id | — | 클라이언트는 원래 `request_id`를 유지하고 binding만 다시 묶는다(`rebind`). 서버는 `prepare_commit`을 쓰지 않으므로(예약) 원본 prepared 행이 없다 | 같은 request id로 재바인딩된 recovery commit이 충돌하지 않는다. 대신 서버는 recovery commit이 원래 writeback과 같은지 묶지 않는다(RECOVERY.md §6) |
| 세션 open 인증 | 스펙 §13: owner가 operation을 시작 | open 요청은 owner 서명(`PRIVATE_OPEN`: tenant·collection·incarnation·request id·kind·ttl·baseline revision·만료)을 가진다. 서버(`sec-policy`)는 서명·`baseline == head`·만료 창을 검사하고, `sec-state`는 서명된 open을 세션 하나에만 쓴다 | token만 가진 principal이 세션을 열어(가로챈 owner open의 재전송 포함) 컬렉션을 `RECOVERY_REQUIRED`로 만들 수 없다 |
| stage chunk 크기 | — | 클라이언트는 bucket 수(`stage_chunk_buckets`)와 암호문 바이트(`stage_chunk_bytes`) 두 한도로 chunk를 나눈다. 서비스의 요청 본문 한도(base64 4/3 + JSON)에 맞추려면 `stage_chunk_bytes`를 `max_request_bytes`의 약 60% 이하로 둔다. genesis는 `private_writeback_bytes` 검사에서 제외된다(`sec-policy`, `sec-state` 같음) | FakeServer도 `set_max_request_bytes`로 같은 본문 한도를 흉내낸다 |
| commit request digest | 설계 §2.5 | `PrivateCommitBinding::canonical_digest()`가 멱등 키, receipt `request_digest`, head `last_request_digest`에 공통으로 쓰인다 | 설계 §2.5에 반영됨 |
| recall 목표 단언 | 스펙 §22 recall 목표 | 상시 시험(n=1000)은 0.90/0.70만 단언한다. 목표 단언은 `#[ignore]` 시험뿐이고, CI `integration` 잡의 `cargo test --workspace --release -- --ignored`가 실행한다 | 평가 grid(§13.5)는 칸별 결과를 기록만 하고 실패 칸이 있어도 CI를 실패시키지 않는다(모든 칸이 aborted일 때만 실패) |
| 지원 규모 | 스펙 §22 "통과한 실측 범위 안에서 선언" | grid 결과에서 통과한 칸만 지원 규모로 선언한다(`docs/SPEC.md`) | 권장 파라미터로 N ≤ 10k, d ≤ 1536의 30칸이 통과한다. bucket 생략으로 window 응답은 1/3 안팎으로 줄었지만(§13.5), d ≥ 512에서는 여전히 그래프 전체를 순회하고 writeback은 그대로다(생략 전 N=10k d=768 질의당 1.3 GB) |

### 미해결 위험

세션 열기 멱등성·Recovery 개시 시점·owner abandon은 `docs/RECOVERY.md` §4.2, §7에 있다.

1. **동기 파일 I/O:** async 함수 안에서 파일 I/O를 동기로 수행한다(`checkpoint.rs`의 `write_atomic`).
2. **다중 장치:** checkpoint 동기화가 없다. 다른 장치나 오래된 checkpoint는 `STALE_REVISION`으로 거부된다(스펙 §13.2의 단일 checkpoint owner와 일치).

recovery 상호운용(window digest, receipt operation, request id)과 세션 열기 멱등성은 `sec-service`를 거친 종단 시험(`sec-client/tests/private_crash.rs`, `sec-service/tests/private_e2e.rs`)이 확인한다.
