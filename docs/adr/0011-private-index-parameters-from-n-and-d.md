# ADR-0011: private index 검색 예산을 N과 d에서 유도한다

- 상태: 채택 (2026-12-13)
- 관련: 스펙 §13, §22, ADR-0004, `docs/PRIVATE_INDEX.md` §13.2, `docs/SPEC.md` 평가 grid

## 맥락

private ANN 검색의 transcript는 매니페스트의 고정 예산(round·path 수)으로만 정해진다(ADR-0004). 첫 평가 grid(N=1k, d ∈ {128, 768, 1536}, corpus 5종)에서 15칸 중 4칸만 recall 기준(mean ≥ 0.95, p10 ≥ 0.90)을 통과했다.
원인 분석(같은 corpus·질의에서 brute force, 예산 없는 교과서 HNSW, 예산 없는 planner, grid 예산 planner 비교)의 결론은 다음과 같다.

- 그래프 빌드·거리·진입점·이웃 선택·저장 벡터에는 결함이 없었다. 예산이 없으면 planner는 교과서 HNSW와 같은 recall을 낸다.
- recall은 layer-0에서 평가한 node 수에 거의 전적으로 의존한다. 같은 평가 수에서 `m`(8–48), `ef_construction`(100–400), 상위 round 수, round당 path 수를 바꿔도 recall 변화는 0.03 미만이었다.
- `ef = 128` 검색은 300–1000개 node를 평가해야 하는데 예산은 약 290개만 허용했다. 잘린 넓은 검색은 끝까지 간 좁은 검색보다 낫지 않다.
- 균일 분포 corpus는 거의 전체 스캔이 필요하다(d ≥ 512에서 N의 80–93%). 구조가 있는 corpus는 N=10k에서 N의 20% 이하로 충분하다.
- round당 path 수는 프로토콜 상한 64(`hard_limits::MAX_PATHS_PER_ROUND`)라 한 window로 트리 전체를 읽을 수 없다.

## 결정

- 권장 파라미터를 capacity N과 차원 d의 함수로 정한다(`crates/sec-private-index/src/tuning.rs` `recommended`).
  - 그래프: `m = 16`, `ef_construction = 200`, `fixed_neighbor_slots = 2m = 32`, `max_layers = clamp(ceil(log₁₆ N), 2, 8)`.
  - 예산: `paths_per_round = 64`, `upper_rounds = 2`, `base_rounds = ceil(f·N / 64) + 1`, `ef_search = base_rounds × 64`(beam이 예산을 다 쓰도록. 더 작은 `ef_search`는 같은 transcript 안에서 일찍 멈출 뿐 recall을 올리지 않는다).
  - `f = worst_case_fetch_fraction(N, d)`: d ≤ 128이면 N ≤ 1k에서 0.85, N = 10k에서 0.5(그 사이 log-linear), d ≥ 512이면 1.0, 그 사이 d는 log-linear. N > 10k는 측정하지 않은 외삽이며 하한 0.25다.
- 모든 값은 공개 매니페스트 파라미터다. planner와 canonical encoding은 바뀌지 않으므로 transcript 형태는 여전히 매니페스트만의 함수다.
- SDK가 이를 기본값으로 쓴다: `sec-client`의 `PrivateParamsBuilder` 기본값은 `tuning`에서 오고, `fetch_fraction(f)`·`within_limits(&Limits)`로 조정한다. `ManifestBuilder::private_ann`은 `.limits()`를 명시하지 않으면 private 한도를 파라미터에 맞게 넓힌다(`fit_private_limits`). 명시한 한도는 그대로 서명한다. `private_index_advice`는 `ef_search`가 fetch 용량보다 작거나 예산이 권장보다 작으면 경고한다. `sec-migrate`도 plan이 한도를 명시하면 `within_limits`를 쓴다.

## 결과

- 평가 grid의 N ∈ {1k, 10k} × d ∈ {128, 768, 1536} × corpus 5종 30칸이 모두 통과했다(가장 빠듯한 칸: N=10k d=128 uniform, mean 0.980 / p10 0.90). 지원 규모 선언은 측정한 칸으로 한정한다(`docs/SPEC.md` 지원 규모 선언). N=100k는 측정하지 않았다.
- 대가는 질의당 전송량이다. 이전 예산보다 1.6–2.9배 크고, N=10k에서 질의당 약 189 MB(d=128)–2.5 GB(d=1536)다(FakeServer, 네트워크 없음).
- 데이터가 구조적이라는 것을 아는 사용자는 `fetch_fraction`을 낮춰 비용을 줄일 수 있지만, 그 경우 recall은 다시 측정해야 한다(`docs/PRIVATE_INDEX.md` §13.2 표).
- 시험: `tuning.rs` 단위 시험(측정 기준점 고정), `crates/sec-client/src/manifest.rs` `default_private_params_carry_the_recommended_budget`, `crates/sec-private-index/tests/quality_grid.rs`(`SEC_GRID_BUDGET_PERCENT`로 예산을 덮어쓸 수 있다).
