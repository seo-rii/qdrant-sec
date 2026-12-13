# ADR-0004: ORAM 트리 자체를 Merkle 트리로 쓰고 세션 transcript를 고정한다

- 상태: 채택 (2026-12-12), 갱신 (2026-12-13: 검색 중 stash 초과는 soft bound)
- 관련: 스펙 §13, §14.1, §22, ADR-0011

## 맥락

레거시는 bucket commitment 위에 별도 이진 Merkle 트리를 두고 한 step에 한 path를 읽었으며, 서버는 round당 `path_batch_size`를 요구해 실제 배치 설계가 비어 있었다(`docs/legacy/02-private-index.md`). HNSW stash에는 상한이 없었다.

## 결정

- Path ORAM의 bucket 트리(힙 번호)가 곧 Merkle 트리다. 노드 해시는 `SHA256(canonical(ORAM_NODE; index, bucket id, write revision, SHA256(ciphertext), 왼쪽 자식, 오른쪽 자식))`이다(`crates/sec-crypto/src/merkle.rs`). 읽기 응답은 path 합집합 bucket과 frontier 해시만으로 root를 검증할 수 있다.
- Search 세션의 window 수·window당 path 수·순서(index)는 매니페스트 budget으로 고정되고, writeback 집합은 읽은 path 합집합과 정확히 같다. 서버가 이를 강제한다.
- 서버는 저장된 node hash로 새 root를 독립 계산해 클라이언트 서명 root와 비교한다.
- 클라이언트 stash 상한은 `max_stash_blocks`다. genesis(bulk load)에서 넘으면 오류다. 검색 뒤 넘으면 commit하고 checkpoint에 stash를 패딩 없이 저장한다(soft bound, `crates/sec-private-index/src/checkpoint.rs`, `client.rs`). 상한 이내면 checkpoint는 stash를 상한까지 패딩한다.

## 결과

- 중간 접근은 세션 끝에서 한 번 eviction한다(batched eviction). stash 상한 초과 확률은 통계적이며 실험값과 분리해 `docs/RECOVERY.md` §7.2에 기록한다.
- 검색 중 초과를 오류로 하면 read가 이미 서버에 공개된 뒤라 결정적 재실행이 같은 overflow를 만나 컬렉션이 `recovery_required`에 갇힌다. soft bound의 대가로 로컬 checkpoint 크기가 stash 크기를 드러낸다(`docs/SECURITY_MODEL.md` §6.5, §9).
- 재전송·오류·복구가 만드는 추가 transcript는 별도 누출 범위로 문서화한다(`docs/SECURITY_MODEL.md` §6).
- recall은 고정 예산이 평가하는 node 수로 정해지므로 예산은 N·d로 정한다(ADR-0011).
