# qdrant-sec 최신 Qdrant 기반 재구현 스펙

작성일: 2026년 11월 18일  
문서 버전: 1.0  
대상: seo-rii/qdrant-sec의 현재 기능을 검토하고 후속 구현을 설계하는 개발자

**권고는 최신 Qdrant를 이용하는 별도 구현을 시작하되, 기존 암호 프로토콜과 회귀 테스트를 추출해 이전하는 것이다.** Qdrant 내부에 누적된 암호화·ORAM·분산 복구 로직을 최신 소스에 그대로 다시 작성하는 방식은 유지보수 문제를 반복한다. 기본 배치는 수정하지 않은 Qdrant와 독립적인 qdrant-sec 서비스를 결합하고, 보안 데이터의 상태와 트랜잭션은 qdrant-sec가 소유한다.

이 문서의 현재 구현 평가는 고정된 소스 커밋에 대한 사실이다. 후속 구현의 패키지·API·저장 구조·출시 조건은 제안하는 규범이다. 성능 수치와 일정은 측정 없이 약속하지 않는다. 기존 보안 모델보다 약한 새 기능으로 기존 컬렉션을 자동 이전하지 않는다.

# 1 검토 기준과 검증 범위

| 구분 | 고정한 기준 |
| --- | --- |
| 현재 포크 | `seo-rii/qdrant-sec`의 `sec` 브랜치 |
| 현재 포크 커밋 | `29615f5b16892d93463e27f258e8ffd1dcbec073` |
| 최초 CKKS 변경의 부모 | `eabee371fda447974a94d29fbaa675a6a596cc7b` |
| 부모와 일치하는 upstream 태그 | `v1.17.1` |
| 재구현의 Qdrant 기준 | `v1.20.2` |
| Qdrant 실제 커밋 | `23065a0bf6857c3e5da45f6c8939cc746cc0580e` |
| Qdrant 릴리스 공개 | 2026년 11월 16일 |
| 실제 CKKS 통합의 초기 후보 | OpenFHE `v1.6.1`. 호환성과 보안 매개변수 검증을 통과한 빌드만 사용 |

Git 이력·차이·소스와 GitHub CI 실행 기록을 확인했다. 검토 환경에 Rust 도구 체인이 없어 포크 전체를 로컬에서 컴파일하지 않았다. 검색 오류의 작은 제어 흐름을 옮긴 Python 코드는 실제 실행했다. 해당 부분의 원본 Rust 결과는 명시적으로 **예상 결과**로 표기한다.

정확히 현재 포크 커밋에서 실행된 [qdrant-sec CI](https://github.com/seo-rii/qdrant-sec/actions/runs/42158902378)는 암호 경계 테스트, private ORAM cluster E2E, 이전 바이너리 업그레이드 호환성의 세 작업이 성공했다. 이는 실제 CI 기록이며, 이 문서 작성 중 동일한 전체 시험을 재실행했다는 의미는 아니다.

근거: [포크 Cargo 설정][F-CARGO], [최초 CKKS 커밋][F-FIRST], [최신 Qdrant 릴리스][U-RELEASE], [OpenFHE 릴리스][HE-RELEASE].

# 2 현재 구현의 규모와 복잡성

`v1.17.1`의 공통 기준 커밋과 현재 포크를 비교하면 **492개 파일, 477,985줄 추가, 7,540줄 삭제**다. 새 파일은 123개, 기존 파일 수정은 369개다.

| 추가 줄의 분류 | 줄 수 | 비중 |
| --- | ---: | ---: |
| 명시적인 테스트·벤치마크·예제 | 54,613 | 11.4% |
| Rust 파일 내부 테스트 모듈 | 188,286 | 39.4% |
| 나머지 Rust 소스 | 213,567 | 44.7% |
| 생성 API 코드 | 7,570 | 1.6% |
| 문서 | 12,369 | 2.6% |
| 설정·프로토콜 등 | 1,580 | 0.3% |

추가 줄의 약 50.8%가 테스트·예제다. 이를 전부 불필요한 구현량으로 해석해서는 안 된다. 나머지 Rust 수치에도 주석·공백·일부 테스트 보조 함수가 포함되어 있어 엄밀한 프로덕션 SLOC는 아니다.

복잡성의 중심은 검색 거리 함수보다 서비스 계층과 분산 상태 관리에 있다. `lib/segment`의 추가 줄은 5,060줄이지만 `src`는 153,520줄, `lib/storage`는 97,395줄, `lib/collection`은 88,312줄이다. 특히 아래 책임이 Qdrant 계층 전반에 걸쳐 있다.

- 암호 규칙과 키 재료의 검증, 서명·AAD·컨텍스트 바인딩
- 일반 REST·gRPC 검색 API의 암호화 경로별 변환
- 클라이언트 private HNSW와 ORAM 상태
- collection 전체 ORAM과 Qdrant shard 배치 사이의 조정
- owner journal, lease, 활성화, 복구, 이전 바이너리 호환성
- snapshot·replication·resharding·삭제 경로의 예외와 차단

`src/common/crypto.rs`는 전체 26,386줄 중 테스트 모듈 전 영역이 10,292줄이다. `private_oram_owner_journal.rs`는 전체 14,379줄 중 테스트 전 영역이 12,379줄이다. 파일을 나누는 것만으로 상태 소유권과 의존성이 정리되지는 않는다.

변경량 재현 명령은 다음과 같다. 위 수치는 이 명령과 추가 줄 분류 스크립트의 실제 측정값이다.

```sh
git diff eabee371fda447974a94d29fbaa675a6a596cc7b \
  29615f5b16892d93463e27f258e8ffd1dcbec073 --shortstat
```

근거: [전체 비교][F-COMPARE], [crypto 구현과 테스트 경계][F-CRYPTO], [owner journal][F-JOURNAL].

# 3 현재 보안 모델을 구분하는 기준

현재 코드는 이미 여러 보안 모델을 구분한다. 새 구현도 이 구분을 유지해야 한다.

| 현재 기능 | 서버 또는 신뢰 구성요소가 보는 정보 | 실제 검색 방식 | 후속 구현에서의 위치 |
| --- | --- | --- | --- |
| 서버 관리 payload AEAD | 현재 Qdrant 프로세스가 평문과 복호 키를 볼 수 있음 | 암호화되지 않은 별도 필드의 검색 | 후속 구조의 신뢰하는 게이트웨이 |
| `vector/openfhe-ckks@v1` | Qdrant·bridge가 평문 점수를 봄. 수집 또는 명시적 설정에 따라 평문 벡터도 봄 | CKKS bridge의 점수를 받아 서버가 정렬 | `trusted_ckks` |
| `vector/client-ckks@v1` | 서명된 암호문과 공개 메타데이터 | `opaque_storage_only`. 서버 검색 불가 | `client_ckks_storage` |
| `vector/private-hnsw-oram@v1` | 암호화된 버킷과 공개 정책·물리 접근 전사 | 클라이언트가 AEAD 블록을 열고 HNSW 탐색·거리 계산 | `private_ann` |
| `payload/private-result-oram@v1` | 결과 레코드의 암호문과 패딩된 물리 접근 | 클라이언트가 결과를 가져옴 | 결과 식별자까지 숨기는 `private_ann`의 필수 구성요소 |
| metadata blind index | 동일한 토큰의 동등성·빈도와 필터 이용 정보 | 클라이언트가 만든 토큰의 정확 일치 | 별도 누출 정책을 가진 선택 기능 |

**private HNSW는 CKKS로 암호화된 점수를 Qdrant가 비교하는 구현이 아니다.** 클라이언트가 복호화와 거리 계산을 수행한다. 반대로 CKKS 암호문을 사용한다는 사실만으로 서버가 점수·랭킹·접근 패턴을 모르게 되는 것도 아니다.

현재 `strict` 설정은 서버 키와 OpenFHE bridge를 거부한다. 이 보호를 단순화 과정에서 제거하지 않는다. 다만 “완전한 zero trust”라는 포괄적 표현 대신 숨기는 정보와 남는 누출, 신뢰하는 클라이언트와 외부 상태 기준점을 명시한다.

근거: [현재 프로파일 구분][F-MODES], [평문 점수 계약][F-SCORES].

# 4 코드 검토에서 확인한 개선 항목

## 4.1 마지막 점수 배치의 후보 누락

`CkksCiphertextHnswGraph::search`는 마지막 배치 전체를 점수 계산한 뒤, 누적 결과 개수가 `top`에 도달하면 그 배치의 처리를 중단한다. 앞선 배치의 낮은 점수가 남아 있는 상태에서, 이미 계산한 더 좋은 후속 후보를 버릴 수 있다.

| 항목 | 값 |
| --- | --- |
| 유효한 그래프 | `[[1, 2], [0], [0]]` |
| 각 점의 점수 | `[0, 10, 9]` |
| 설정 | 큰 점수가 좋음, `ef=3`, `top=2`, threshold 없음 |
| 정확한 상위 두 점 | `[1, 2]` |
| 원본 Rust 예상 결과 | `[1, 0]` |
| 실제 실행한 Python 제어 흐름 재현 | `[1, 0]` |

새 구현의 필수 불변식은 “이미 점수를 계산한 모든 후보 중 올바른 top-k를 선택한다”이다. 이 반례와 무작위 그래프에 대한 독립적인 정렬 oracle 시험을 이전 전 회귀 테스트로 고정한다. 근거: [원본 검색 루프][F-GRAPH].

## 4.2 실제 CKKS 연산 검증을 독립적으로 확보

저장소의 프로덕션 `CkksVectorBackend`는 외부 프로세스를 호출하는 `CommandOpenFheBackend`다. 실제 OpenFHE C++ bridge 구현·빌드와 평가키 운영은 이 저장소에서 확인되지 않는다. 외부 저장소나 배포물이 따로 존재할 수 있으므로 이를 곧바로 CKKS 미구현으로 단정하지 않는다.

현재 shell fake bridge 테스트는 프로세스 풀·입출력 제한·검증 계약을 시험하는 데 유효하다. 실제 CKKS의 오차·노이즈·키 호환성·비용을 입증하지는 않는다. 새 구현은 실제 bridge의 소스 revision, 빌드 옵션, 이미지 digest, 키 역할과 수치 시험을 하나의 재현 가능한 공급망으로 묶는다. 근거: [backend][F-BACKEND], [fake bridge 테스트][F-MOCK].

## 4.3 CKKS 후보 그래프의 성격과 품질

현재 similarity graph 생성은 각 점에서 이전 모든 점에 대한 점수를 요구하므로 총 평가량이 이차적으로 증가한다. 탐색도 upstream의 다층 HNSW와 동일하지 않다. optimizer가 만드는 결정적 연결 그래프는 별도 종류로 표시되고 현재 serving 경로가 residual로 처리하므로, 이를 곧바로 검색 오류라고 평가하지 않는다.

후속 구현에서는 검증 전까지 이를 일반적인 HNSW와 동일한 성능으로 설명하지 않는다. 최초 `trusted_ckks` 검색은 ANN 후보 제한 없이 전체 데이터셋을 평가하는 스캔으로 정의하고, ANN은 독립적인 품질·누출·비용 기준을 통과한 선택 전략으로 추가한다. 근거: [graph 생성과 검색][F-GRAPH], [optimizer graph 구분][F-GRAPH-GUARD].

## 4.4 nonce 한도와 키 수명

서버 AEAD의 사용 횟수 budget은 프로세스 전역 메모리에 있다. 같은 프로세스 안의 요청 간 공유는 보장하지만 재시작·복구·여러 프로세스를 포괄하는 키 수명 한도는 아니다. 일부 private client budget도 객체 수명과 연결된다. 실제 nonce 충돌을 관찰한 것은 아니며, 한도 집계의 지속성 범위가 문제다.

새 구현은 키 epoch별 사용량과 nonce 할당을 내구성 있는 상태로 관리한다. 재시작이나 백업 복구가 이미 사용한 키·nonce 범위를 재사용하게 해서는 안 된다. 근거: [AEAD budget][F-NONCE].

## 4.5 현재 동작 문서와 검증 기록의 분리

`docs/ckks.md` 끝부분의 “V2 enrollment 경로가 없다”는 설명은 현재 코드와 맞지 않는다. 현재 `/enroll` route, genesis state 생성, consensus proposal과 owner 등록 경로가 있다. 별도 enrollment 문서도 구현 완료 문장과 미구현 문장이 함께 남아 있다.

후속 문서는 현재 계약, 설계 결정, 과거 감사 이력을 분리한다. 현재 capability 표의 각 행은 route·테스트·프로파일에 연결한다. 근거: [현재 등록 API][F-ENROLL], [현재 proposal][F-ENROLL-DISPATCH], [모순이 남은 문서][F-ENROLL-DOC].

## 4.6 사용되지 않는 추상화와 실행되지 않는 품질 시험

`CryptoRegistry`·`CryptoSuite`·`CompiledCollectionCryptoPlan`의 확인된 사용은 정의·재수출·테스트에 집중되어 있고 실제 프로덕션 소비 경로를 확인하지 못했다. 새 구조는 이름뿐인 플러그인 계층을 확장하기보다 실제 API 처리와 저장 경로가 공통의 검증된 plan을 사용하도록 한다.

2,048점 private HNSW recall 시험은 `#[ignore]`이며, 확인한 workflow에는 해당 시험이나 `--ignored`의 명시적 실행이 없다. 품질 시험을 출시 조건으로 삼으려면 실행 작업과 결과 보관까지 연결해야 한다. 근거: [control plane][F-CONTROL], [recall 시험][F-RECALL], [CI 정의][F-CI].

# 5 최신 Qdrant로 옮기는 이유와 한계

Qdrant `v1.20.2`를 기준으로 새 호환 계층을 만드는 것은 타당하다. 다만 최신 소스도 아래 가정을 유지한다.

- `ScoreType`은 `f32`이고 `ScoredPointOffset`이 그 값을 비교한다.
- `RawScorer`와 `QueryScorer`는 평문 수치 점수를 반환한다.
- HNSW 후보 큐와 탐색 종료 조건은 점수를 직접 비교한다.
- 저장소·인덱스는 명시적인 enum과 factory에 연결되어 있다.
- raw bytes 경로는 기존 storage 형식 사이의 이동을 위한 것이며 범용 암호문 플러그인 형식이 아니다.

따라서 CKKS metric 하나나 `VectorStorage` 구현 하나를 추가하는 것만으로 강한 비공개 검색을 얻을 수 없다. `ScoreType` 전체를 암호문으로 일반화하면 정렬·큐·query 조합·telemetry·API까지 변경이 번진다.

수명주기에도 중요한 제약이 있다. Qdrant는 segment에 값을 넣기 전에 update operation을 WAL에 쓴다. 보호할 평문을 저장소 backend에서만 암호화하면 이미 WAL에 남을 수 있다. optimizer는 내부 point offset을 바꾸며, snapshot은 각 구성요소가 선언한 파일을 수집한다. 외부 sidecar 파일을 추가하는 것만으로 이 세 경계가 해결되지는 않는다.

근거: [점수 타입][U-SCORE], [RawScorer][U-RAW], [HNSW 분기][U-HNSW], [WAL 순서][U-WAL], [optimizer][U-OPT], [snapshot][U-SNAPSHOT].

# 6 구조 선택

| 선택지 | 장점 | 남는 비용 | 판단 |
| --- | --- | --- | --- |
| 기존 대규모 포크를 최신 버전에 직접 rebase | 기능·저장 계약을 최대한 보존 | 광범위한 충돌과 수명주기 검증 | 유지보수용 단기 대응에는 가능 |
| 최신 Qdrant 내부에서 모든 기능 재작성 | 낡은 코드 구조를 바꿀 수 있음 | 같은 기능 조합과 분산 경계가 다시 생김 | 기본안으로 채택하지 않음 |
| 독립 core와 제한된 native adapter | 단일 제품 배치 유지 가능 | upstream 내부 hook과 storage lifecycle을 계속 관리 | 단일 바이너리가 필수일 때의 대안 |
| 독립 qdrant-sec 서비스와 Qdrant 공개 API | upstream 변경 파급을 가장 작게 제한 | 서비스·트랜잭션 저장소 운영이 추가됨 | 이 스펙의 기본안 |

**기본안은 upstream 코드 변경 0개를 목표로 하는 composition 구조다.** Qdrant는 일반 벡터 검색과 허용된 메타데이터 검색을 담당한다. CKKS·ORAM의 보안 상태는 별도 서비스가 담당한다.

이 선택은 Qdrant를 버린다는 뜻은 아니지만, strict private ANN이 Qdrant의 기존 HNSW·샤딩을 그대로 이용한다는 뜻도 아니다. strict 검색이 제품의 전부라면 Qdrant가 제공하는 실질적인 이점은 제한적이다. 그 경우에도 Qdrant 결합을 선택 사항으로 유지하는 편이 추후 변경에 유리하다.

단일 실행 파일·기존 Qdrant 내부 API 확장이 반드시 필요하다면 24장의 제한된 fork 대안으로 전환한다. 이 조건은 보안 프로토콜 자체의 경계를 바꾸지 않는다.

# 7 목표 구조와 상태 소유권

```mermaid
flowchart TD
    A["애플리케이션"] --> B["qdrant-sec SDK"]
    B --> C["보안 API와 정책 검사"]
    C --> D["CKKS 관리형 실행"]
    D --> E["고정 버전 OpenFHE worker"]
    C --> F["Private ORAM 세션"]
    F --> G["암호화 상태 트랜잭션 저장소"]
    D --> G
    C --> H["Qdrant 어댑터"]
    H --> I["Qdrant v1.20.2"]
    G --> J["허용된 공개 정보 outbox"]
    J --> H
```

SDK는 private 모드의 키·복호·거리 계산·position map·stash·복구 checkpoint를 소유한다. private API 서버와 데이터베이스는 이를 평문으로 받지 않는다. trusted CKKS worker의 복호 권한은 별도 프로파일에서 명시적으로 허용한다.

| 데이터 | authoritative owner | 다른 구성요소의 역할 |
| --- | --- | --- |
| 일반 Qdrant 컬렉션의 점·벡터 | Qdrant | 어댑터는 기존 API 계약으로 중계 |
| 보안 컬렉션의 암호문·서명 정책·revision | qdrant-sec 저장소 | Qdrant는 원본이 아님 |
| ORAM 버킷·현재 root·lease·commit receipt | qdrant-sec 트랜잭션 저장소 | 데이터베이스의 crash consistency와 클라이언트의 암호 검증을 함께 사용 |
| private 키·position map·stash | 클라이언트 SDK | 서버에는 checkpoint commitment만 저장 |
| 허용된 공개 검색 projection | Qdrant | 삭제·재생성이 가능한 파생 데이터 |
| 최신 root의 신뢰 기준 | 클라이언트 또는 소유자가 관리하는 외부 기준점 | 서버의 오래된 서명을 그대로 최신 상태로 신뢰하지 않음 |

보안 컬렉션의 갱신을 “Qdrant upsert 성공”만으로 완료 처리하지 않는다. Qdrant와 보안 저장소를 동시에 원본으로 만들지 않는다.

# 8 패키지와 의존성

| 패키지 | 책임 | 의존 제한 |
| --- | --- | --- |
| `sec-protocol` | 버전·identifier·canonical encoding·wire DTO·capability schema | Qdrant·HTTP 서버·DB 의존 금지 |
| `sec-crypto` | AEAD·서명·KDF·검증된 envelope·CKKS context 계약 | 네트워크·Qdrant 의존 금지 |
| `sec-policy` | 프로파일별 허용 연산과 검증된 실행 plan | protocol과 검증 인터페이스에만 의존 |
| `sec-state` | root·lease·nonce·receipt·버킷·outbox 트랜잭션 | Qdrant 내부 타입 의존 금지 |
| `sec-ckks` | worker 프로토콜·자원 제한·실제 CKKS 평가 연결 | Qdrant DTO 의존 금지 |
| `sec-private-index` | 클라이언트 HNSW·Path ORAM·결과 ORAM·checkpoint | 서버 저장 경로와 분리 |
| `sec-qdrant-adapter` | 공개 API 변환·capability·호환 시험 | Qdrant의 내부 Rust crate에 의존하지 않음 |
| `sec-service` | 인증·route·작업 실행·backpressure·health | 실제 orchestration을 조립 |
| `sec-client` | Rust SDK와 공통 복구·암호 구현 | 프로토콜과 private index 재사용 |
| `sec-migrate` | 구버전 export·검증·재암호화·import | 구버전 reader를 새 serving 경로와 격리 |

처음부터 암호 알고리즘마다 동적으로 로드하는 범용 plugin 시스템을 만들지 않는다. 실제 사용하는 구현을 닫힌 enum과 타입으로 연결한다. Rust SDK를 기준 구현으로 만들고 Python에는 그 핵심 암호·상태 로직을 재사용하는 바인딩을 제공한다. 언어별로 서명 canonicalization과 ORAM 복구를 따로 구현하지 않는다.

core 테스트는 Qdrant 서버를 빌드하지 않고 실행되어야 한다. 반대로 Qdrant 호환 시험은 외부 서버 프로세스를 대상으로 수행한다.


# 9 프로파일과 기능 범위

컬렉션 생성 시 하나의 검색 보안 프로파일을 고정한다. 서로 다른 보안 모델의 벡터를 하나의 컬렉션에 섞는 기능은 초기 버전에 포함하지 않는다. 필요한 애플리케이션은 컬렉션을 분리하고, 명시적인 클라이언트 조합을 사용한다.

| 프로파일 | 비밀 키 위치 | 최초 지원 연산 | 공개 정보와 제약 |
| --- | --- | --- | --- |
| `managed_payload` | 신뢰하는 게이트웨이 또는 KMS | 문자열 payload AEAD·명시적 ID 읽기/쓰기 | 벡터와 선택된 필터 필드는 공개 가능. 게이트웨이 비신뢰를 주장하지 않음 |
| `trusted_ckks` | 복호 authority가 있는 신뢰 worker | dense 직접 nearest 전체 스캔·batch | 점수·후보·결과 ID·접근 패턴이 서버에 보임 |
| `client_ckks_storage` | 클라이언트 | 서명된 opaque CKKS ingest·retrieve·export | 서버 scoring 불가. ID와 공개 envelope 메타데이터는 보임 |
| `private_ann_ids_visible` | 클라이언트 | bulk-built private HNSW와 패딩된 ORAM 세션 | 결과 ID가 서버에 공개될 수 있다는 별도 계약 |
| `private_ann_ids_hidden` | 클라이언트 | private HNSW와 결과 ORAM의 결합 | 논리 점 ID·결과 ID를 Qdrant에 projection하지 않음 |

`private_ann_ids_hidden`에서는 컬렉션 크기 범주, 설정된 차원·capacity·패딩 예산, 컬렉션 접근 시각·클라이언트 연결, 성공·실패 등의 공개 누출을 명시한다. ORAM만으로 접속 시각, 외부 애플리케이션의 후속 행동, 클라이언트 내부 side channel까지 숨긴다고 약속하지 않는다. 실제 네트워크 transcript의 크기·round 수를 고정하는 범위는 아래 프로토콜로 검증한다.

클라이언트 payload AEAD는 호환되는 프로파일의 payload 보호 방식으로 별도 지정한다. 서버 관리 payload를 private 프로파일에 섞을 수 없다. blind index는 값의 동등성과 빈도를 노출하므로 strict 필터의 자동 대체재가 아니다.

| 기존 기능 | 초기 후속 버전 | 후속 출시 조건 |
| --- | --- | --- |
| client AEAD·서명·metadata binding | 이전 | 고정 test vector·오용 방지 시험 |
| 서버 AEAD·복호 권한 | 이전 | 관리형 프로파일에서만 활성화 |
| trusted CKKS 직접 nearest | 전체 스캔으로 이전 | 실제 OpenFHE 시험 통과 |
| CKKS stored-point query | 초기 버전 이후 | 동일 context·revision 검증 |
| CKKS recommend·discover·group·MMR·fusion·matrix | 초기 버전에서 명시적으로 거부 | 기능별 수치 계약·권한·누출·예산 검증 |
| private HNSW bulk build·검색 | 초기 private 출시 범위 | 결과 ORAM·checkpoint 복구 포함 |
| private V2 fixed-capacity append | 별도 후속 출시 | 한 checkpoint owner, 신규 상태 기계·crash 시험 |
| private 다중 writer·update·delete·capacity resize | 별도 설계 필요 | 기존에도 제한적인 영역. 지원을 추정하지 않음 |
| private distributed owner·resharding | 기존 서비스에서 유지 | 새 HA·이전 계약이 검증될 때만 전환 |
| encrypted sparse·multivector·quantization | 거부 | 별도 암호·품질 설계가 생긴 뒤 확대 |

이 표의 “초기 이후” 기능을 사용하는 기존 컬렉션은 기존 서비스에 남긴다. 기능이 줄어든 후속 릴리스를 자동으로 완전 호환 업그레이드로 표시하지 않는다.

# 10 타입과 정책 계약

고정 정책인 `SecurityManifest`와 가변 상태인 `SignedStateHead`를 분리한다. 두 객체는 소유자 서명 또는 해당 프로파일의 관리 authority로 인증하고, state head가 manifest digest를 참조한다. 다음 표의 데이터 세대·접근 revision은 state head에 속하며, 나머지는 고정 manifest의 필드 또는 키 정책이다.

| 필드 | 의미 |
| --- | --- |
| `schema_version` | wire·canonical encoding 버전 |
| `collection_id` | 표시 이름과 분리된 안정적인 UUID |
| `incarnation_id` | 복제·재구축·이전으로 생기는 새 상태 계보 |
| `profile` | 9장의 닫힌 프로파일 |
| `policy_digest` | 허용 연산·노출 정책·한도의 canonical digest |
| `dimension`, `distance` | 논리 차원·거리 의미 |
| `context_digest` | CKKS 또는 private index의 호환 context |
| `key_id`, `key_epoch` | 암호 키의 식별과 회전 세대 |
| `data_generation` | 논리 데이터셋 세대 |
| `access_revision` | ORAM 접근을 포함한 커밋 순서 |
| `owner_signing_keys` | 소유자 서명 검증 정책 |
| `limits` | 바이트·batch·round·capacity·stash 한도 |
| `result_privacy` | 결과 ID 공개 여부 |

`SignedStateHead`에는 `manifest_digest`, `data_generation`, `access_revision`, 전체 `root_set`, `client_checkpoint_commitment`, 마지막 `request_digest`와 서명을 둔다. 일반 ORAM 검색은 head만 갱신한다. 키 회전이나 capacity·context·정책 변경은 새로운 manifest와 승인된 전환 절차로 처리한다.

키 epoch, 데이터 세대, 접근 revision을 하나의 숫자로 합치지 않는다. 검색 한 번이 key rotation 또는 데이터 변경을 의미하지 않기 때문이다. Qdrant alias·컬렉션 표시 이름·segment offset은 암호학적 identity로 쓰지 않는다.

HTTP·gRPC 입력은 공통 `ValidatedCommand`로 한 번 정규화한다. 정책 검사는 operation과 profile의 capability 표를 이용해 `ExecutionPlan`을 만든다. 실행 계층은 원시 DTO를 다시 해석하지 않는다. 권한 경계와 저장 경계의 필요한 재검증은 유지하되, 같은 정책을 endpoint마다 독립적으로 구현하지 않는다.

알 수 없는 필드·provider·알고리즘·옵션은 오류로 처리한다. 공개된 SDK schema와 서버 validator가 같은 버전 정의를 사용한다. 새 암호 프로파일을 등록하지 않고 configuration의 자유로운 JSON 옵션만으로 새로운 조합을 만들 수 없다.

# 11 API 계약

API는 제품 고유의 `/sec/v1` namespace와 protobuf package를 사용한다. 기존 Qdrant 호환 route는 지원 표가 있는 어댑터로만 제공한다. 일반 Qdrant route를 알 수 없는 보안 컬렉션에 그대로 통과시키지 않는다.

| 연산 | 역할 |
| --- | --- |
| `GET /sec/v1/capabilities` | profile·metric·wire version·한도·지원 API 조회 |
| `POST /sec/v1/collections` | 보안 manifest와 저장 공간 생성 |
| `GET /sec/v1/collections/{id}/manifest` | 인증된 정책·현재 공개 상태 조회 |
| `POST /sec/v1/collections/{id}/records:write` | envelope와 명시적 논리 ID를 profile에 맞게 검증 |
| `POST /sec/v1/collections/{id}/search` | trusted CKKS 직접 nearest 등 허용 검색 |
| `POST /sec/v1/collections/{id}/private/sessions` | private session과 fencing token 취득 |
| `POST .../private/sessions/{id}/read` | 고정된 window의 ORAM 경로 읽기 |
| `POST .../private/sessions/{id}/commit` | 서명된 버킷·root·checkpoint commitment 원자 반영 |
| `GET /sec/v1/operations/{request_id}` | 커밋·abort·미해결 상태와 durable receipt 조회 |
| `POST /sec/v1/operations/{request_id}/ack` | 클라이언트 checkpoint 승격 완료 기록 |
| `POST /sec/v1/collections/{id}/exports` | revision을 고정한 암호화 export 생성 |
| `POST /sec/v1/imports` | 신규 incarnation으로 검증·복원 |

REST 예시는 경로 표기이며 기존 포크에 이미 존재하는 명령이 아니다. protobuf와 REST는 동일 command handler, 권한 검사와 오류 의미를 사용한다.

일반 요청에는 `tenant_id`, `collection_id`, `request_id`, `expected_revision`, `policy_digest`를 binding한다. 서명된 private 요청에는 `incarnation_id`, lease generation, fencing token, read transcript digest, 새 root 집합, checkpoint commitment가 추가된다. 요청 nonce와 재시도 idempotency key는 용도가 다르므로 별도 필드로 정의한다.

동일 request ID와 동일 canonical digest의 재시도는 같은 결과를 반환한다. 동일 ID에 다른 본문을 붙이면 충돌이다. 이미 커밋된 요청의 정확한 재시도는 원래 요청의 expiry가 지난 뒤에도 기존 receipt를 반환한다. 신규 실행의 expiry 검사와 이미 완료된 작업의 조회를 구분한다.

오류는 `UNSUPPORTED_CAPABILITY`, `POLICY_MISMATCH`, `CONTEXT_MISMATCH`, `STALE_REVISION`, `LEASE_FENCED`, `REPLAY_CONFLICT`, `BUDGET_EXCEEDED`, `OUTCOME_PENDING`처럼 안정적인 코드로 제공한다. 암호문·평문·키·bucket path·checkpoint 내용·하위 라이브러리의 원문 오류를 공개 메시지에 넣지 않는다.

권한은 최소한 생성·데이터 쓰기·검색·암호문 읽기·관리형 복호·키 회전·export·restore·삭제를 구분한다. private ownership 서명은 사용자 인증이나 테넌트 권한을 대신하지 않는다.

# 12 CKKS 실행 스펙

## 12.1 실제 backend와 키 역할

기존 bridge가 별도 배포물이라면 먼저 그 소스와 빌드 provenance를 연결한다. 존재하지 않는다면 worker를 별도 패키지로 구현한다. 초기 후보 OpenFHE `v1.6.1`의 소스 commit·빌드 옵션·공급망 digest를 lock manifest에 기록한다. 버전 문자열만 비교하지 않는다.

| 재료 | 보유 주체와 용도 |
| --- | --- |
| 파라미터·public context | 클라이언트와 evaluator가 동일 digest로 검증 |
| public encryption key | 승인된 암호화 주체 |
| relinearization·rotation·sum evaluation keys | 필요한 연산만 허용한 evaluator |
| secret decryption key | `trusted_ckks`의 명시적 trusted decryptor. private 프로파일에는 전달하지 않음 |
| owner signing key | 승인된 ingest·query의 인증. CKKS 비밀 키와 분리 |
| envelope AEAD key | metadata·binding 보호. CKKS 키와 분리 |

`trusted_ckks`의 evaluator와 decryptor는 하나의 신뢰 worker 내부 모듈로 시작할 수 있다. 복호 권한 없이 유한한 평문 score가 저절로 나온다는 계약을 만들지 않는다. 분리를 주장할 때는 별도 principal·권한·호출 정책까지 구현한다.

## 12.2 최초 metric과 수치 의미

초기 필수 metric은 Dot와 정규화 Cosine이다. Cosine 입력은 승인된 클라이언트나 trusted ingest가 정규화하고, 0벡터·NaN·무한대·범위 초과를 거부한다. ciphertext-only 입력에서 정규화 여부를 서버가 직접 검증할 수 없는 한계를 계약에 명시한다.

Euclidean을 추가할 때는 제곱 거리와 최종 distance 표시를 구분한다. Manhattan은 절댓값 근사와 depth·오차 검증이 필요하므로 기존 bridge의 문자열 옵션을 그대로 “지원”으로 선언하지 않는다.

CKKS의 ring dimension, modulus chain, scaling method, packing layout, rotation schedule, 소비 level, 결과 mask를 실제 회로와 함께 profile로 고정한다. 기존 `ckks-128-n16384-d4-scale50`은 이전 후보일 뿐 안전성의 독립적인 증거가 아니다. OpenFHE의 보안 설정과 실제 deserialize된 context를 검증하고, 공개된 `security_level_bits` 값의 자기 보고만 신뢰하지 않는다.

최대 논리 차원은 context의 slot 수와 packing에 의해 결정한다. 지원 차원을 schema에 명시하고 padding·부분 batch·슬롯 경계의 test vector를 제공한다. 직렬화된 ciphertext, public material, evaluation key의 바이트 상한은 profile별 실제 측정에 따라 고정한다.

## 12.3 query와 복호 authority의 결합

decryptor는 임의 ciphertext를 복호하는 endpoint를 제공하지 않는다. 승인된 operation ID, query 서명, context, database revision, 기대 결과 개수와 연산 graph에 binding된 결과만 처리한다. 서명은 발신자 인증이며 ciphertext가 원하는 수학적 조건을 만족한다는 증명은 아니다.

반복·적응적 질의, shared decryption, secret key 재사용 한도는 별도 정책으로 정한다. CKKS가 일반적인 chosen-ciphertext 공격에 안전하거나 결과 공개가 항상 무해하다고 가정하지 않는다. OpenFHE 공식 문서는 복호 결과 공유의 위험과 `EvalSum`·`EvalInnerProduct`의 비결과 슬롯 노출을 설명한다. 결과 슬롯을 mask하는 회로의 추가 level과 정밀도 손실까지 시험한다. [OpenFHE 보안 문서][HE-SEC]

클라이언트가 암호화된 점수 전체를 받아 복호·top-k를 수행하는 `client_rank` 검색은 가능한 별도 설계다. 현재 opaque storage와 동일한 기능이 아니며 초기 이전 범위에 자동 포함하지 않는다. 이를 추가하면 클라이언트에 대한 데이터베이스 정보 공개, 많은 점수의 전송, 계산 결과의 진위·완전성 검증을 별도로 정의한다.

## 12.4 검색과 worker 자원

최초 trusted CKKS 검색은 authoritative 데이터셋 revision에 대한 전체 스캔이다. 고정 크기 batch로 읽고 평가하며, 모든 배치의 점수에서 top-k를 계산한다. `f64`를 내부 수치 기준으로 유지하고 기존 API의 `f32` 변환은 마지막 출력 경계에서 검증한다.

`records`는 revision별 immutable version과 삭제 tombstone을 보관한다. 검색 시작 시 scan lease로 목표 revision을 고정하고, 모든 batch에서 각 논리 ID의 그 revision 이하 최신 version과 tombstone 가시성을 적용한다. keyset cursor도 revision에 binding한다. scan·export lease가 참조하는 version은 GC하지 않는다. lease가 만료되면 해당 검색을 종료하고 성공 결과를 내지 않는다. batch별 `READ COMMITTED` 최신값 조회만으로 일관성을 주장하지 않는다.

worker 연결은 길이 제한이 있는 버전형 프로토콜로 정의한다. worker당 in-flight 요청 수, 전체 큐 길이, CPU·RSS·시간 한도, 취소·재시작·context cache 폐기를 명시한다. fork의 executable pinning, 출력 제한, 환경 변수 제거, 네트워크·파일 접근 제한을 가능한 한 유지한다. private 프로파일은 이 worker를 만들거나 호출할 수 없다.

CKKS는 근사 산술이므로 정확한 평문 점수와 항상 같은 순위를 보장하지 않는다. 점수 오차와 ANN 후보 누락을 서로 다른 지표로 측정한다. [CKKS 원 논문][HE-CKKS]

# 13 private ANN 프로토콜

## 13.1 클라이언트 책임

클라이언트는 HNSW 논리 그래프, AEAD 복호 키, position map, stash, 결과 ORAM 상태와 최신 checkpoint를 관리한다. 서버는 logical ID와 plaintext embedding을 얻지 않은 상태에서 요청된 물리 버킷을 반환한다.

클라이언트는 모든 응답의 collection·incarnation·index·기준 revision·bucket ID와 요청 경로의 순서·개수·중복 횟수를 검증한다. 각 ciphertext commitment에 대한 Merkle proof가 소유자가 신뢰하는 signed root와 일치한 뒤에만 복호화하거나 position map·stash를 변경한다. 새 root는 검증된 상태와 실제 writeback으로 클라이언트가 계산한다. 서버가 제시한 임의 root를 그대로 서명하지 않는다. read transcript digest는 실제 ordered window와 일치해야 한다.

`ids_hidden` 모드는 결과 payload도 결과 ORAM으로 가져온다. 마지막 단계에서 top-k ID를 Qdrant에 보내 일반 retrieve를 호출하면 결과 ID가 드러나므로 금지한다. 이 모드에서는 per-point 공개 메타데이터 projection도 만들지 않는다.

고정 예산은 정상 완료 실행의 query round 수, round당 path 수, 버킷·메시지 크기, 결과 fetch 수와 writeback 형식을 포함한다. dummy 접근은 실제 접근과 같은 암호화·인증·패딩 경로를 사용한다. early return·에러·취소·전송 재시도·복구가 만드는 추가 transcript는 별도 공개 누출 범위로 평가한다. 고정 예산만으로 재전송 횟수나 전 세계 네트워크 timing privacy를 숨긴다고 설명하지 않는다.

## 13.2 읽기 검색도 상태를 바꾼다

Path ORAM은 접근 후 재배치와 재암호화를 수행한다. 따라서 논리 데이터셋을 bulk build 후 고정해도 query가 버킷·root·access revision·position map·stash를 변경한다. 초기 private 릴리스부터 이 상태의 커밋과 복구가 필요하다. [Path ORAM][ORAM]

첫 private 릴리스는 하나의 collection index 집합에 대해 **하나의 active session과 하나의 논리 checkpoint owner**를 허용한다. 이 제한은 삽입뿐 아니라 모든 검색에 적용된다. 여러 클라이언트 애플리케이션을 지원하려면 소유자 측 coordinator가 접근을 직렬화한다. 서버 gateway에 private 키를 넘겨 동시성을 해결하지 않는다.

capacity·stash 상한·논리 block 크기·tree height·HNSW 파라미터·결과 ORAM policy를 signed manifest로 고정한다. stash 초과 시 데이터를 버리지 않고 해당 연산을 안전한 상태로 정리한 뒤 오류를 반환한다. 통계적 overflow 보장과 실험값을 구분한다.

세션 동안 서버는 고정 baseline revision을 읽으므로, 클라이언트는 접근별 변경을 dirty-bucket overlay와 stash에 누적한다. 겹치는 경로를 다시 읽을 때 baseline의 오래된 블록을 부활시키거나 중복 삽입하지 않고 앞선 접근의 최신 로컬 상태를 적용한다. root 검증은 서버가 반환한 baseline proof에 대해 수행하고, 그 뒤 검증된 로컬 overlay를 병합한다. 최종 writeback과 새 root는 최종 overlay에서 계산하며 같은 bucket의 여러 출현은 서명된 순서의 마지막 상태로 일관되게 정규화한다.

## 13.3 commit 불변식

1. 하나의 commit은 HNSW와 결과 ORAM의 전체 root 집합을 함께 전진시킨다.
2. 서명은 collection·incarnation·old revision/root·new revision/root·request digest·lease/fence·checkpoint commitment를 binding한다.
3. 이전 lease의 worker는 새 fence 이후 commit할 수 없다.
4. client는 commit 제출 전에 새 checkpoint와 정확한 writeback 요청을 내구성 있게 기록한다.
5. 응답이 유실되어도 동일 요청의 재시도가 다른 ciphertext를 생성하지 않는다.
6. client가 검증된 receipt를 받은 뒤 checkpoint를 승격하기 전에는 검색 결과를 애플리케이션에 공개하지 않는다.
7. timeout·worker 종료·receipt 미조회만으로 abort를 단정하지 않는다.
8. 이미 커밋된 root를 네트워크 재시도나 관리 편의 때문에 뒤로 되돌리지 않는다.

클라이언트는 첫 private read 전에 operation intent를 내구성 있게 기록하고, 각 window를 보내기 전에 복구 가능한 경로·순서·재배치 randomness 또는 이를 재현할 보호된 상태를 encrypted local journal에 남긴다. 서버에 공개된 read 이후에는 old checkpoint로 다른 query를 시작하지 않는다. 같은 operation을 복구해 정해진 padding·remap·writeback을 마쳐야 한다. 완료할 수 없으면 그 index를 차단하고 owner-controlled 재구축·복원으로 전환한다.

# 14 트랜잭션 저장소와 복구

## 14.1 초기 저장 엔진

초기 상태 저장 엔진은 **PostgreSQL 18 계열**로 고정하고 검증한 patch와 이미지 digest를 배포 manifest에 기록한다. ORAM bucket ciphertext도 최초에는 같은 데이터베이스에 저장한다. 별도 object storage는 실제 저장량·쓰기 비용 측정이 필요성을 입증한 다음 도입한다.

이는 qdrant-sec가 Qdrant Raft를 수정해 또 다른 분산 트랜잭션 프로토콜을 운영하는 부담을 줄이는 선택이다. PostgreSQL 운영·백업 비용이 새로 생긴다. PostgreSQL의 트랜잭션이 악의적인 저장소의 rollback이나 서명 위조를 해결한다는 뜻은 아니다.

| 논리 테이블 | 저장하는 내용 |
| --- | --- |
| `collections` | manifest·profile·incarnation·정책 digest |
| `records` | revision별 immutable envelope version과 tombstone. ids-hidden에는 논리 point ID 행을 두지 않음 |
| `index_heads` | collection 전체 revision과 HNSW/result root 집합 |
| `bucket_versions` | 물리 bucket ID·revision·bounded ciphertext·commitment |
| `sessions` | owner·lease generation·fencing token·만료·기준 revision |
| `read_windows` | session·fence·window sequence·request digest·ordered leaves·baseline revision |
| `operations` | request digest·준비/커밋/abort 상태·receipt·client ACK |
| `nonce_allocations` | 해당 관리형 키 계보의 내구성 있는 할당·사용량 |
| `outbox` | 허용된 공개 projection 작업과 source revision |
| `exports` | 고정 revision의 암호화 export manifest와 상태 |
| `read_leases` | CKKS scan·export·private session이 참조하는 revision과 version 보존 범위 |

row key는 `tenant_id`와 `collection_id`를 포함한다. DB 연결 역할과 application ACL을 함께 제한한다. private 키·position map·stash·checkpoint 본문은 DB에 넣지 않는다. DB에는 client checkpoint의 cryptographic commitment만 저장한다.

private 세션의 baseline bucket version은 Open부터 outcome 복구와 client ACK까지 pin한다. 서버는 read 응답을 보내기 전에 session·incarnation·fence·window sequence·request digest·중복을 보존한 ordered leaves·baseline revision을 내구성 있게 기록한다. 동일 window와 동일 digest의 재시도는 같은 논리 응답을 반환하며 transcript 예산에 새로운 window로 중복 계산하지 않는다. 같은 sequence에 다른 digest는 거부한다. 물리 경로는 ORAM 서버가 관찰하는 정보이지만 client의 논리 ID나 평문으로 바꾸어 저장하지 않는다.

## 14.2 commit 순서

1. **Open:** 짧은 DB transaction으로 현 revision을 확인하고 monotonic fence를 발급한다.
2. **Read:** client의 durable intent와 window journal 이후, lease와 transcript sequence를 검사하면서 해당 기준 revision의 고정 window를 읽는다. client는 Merkle proof를 검증한다. 클라이언트 네트워크 왕복 동안 DB transaction을 열어두지 않는다.
3. **Prepare client:** 클라이언트가 새 checkpoint와 정확한 signed writeback 요청·ciphertext를 로컬 journal에 기록하고 fsync한다.
4. **Stage:** 서버가 bounded 업로드를 준비 상태로 보관하고 검증한다. 준비 상태는 serving head에 보이지 않는다.
5. **Commit:** collection head를 잠근 짧은 transaction에서 expected revision/root·fence·request digest를 확인한다. bucket version, 전체 새 root, checkpoint commitment, receipt와 허용된 outbox를 원자 반영한다.
6. **Confirm:** 클라이언트가 receipt의 요청 digest·revision·root·checkpoint commitment를 검증하고 로컬 checkpoint를 원자적으로 승격한다.
7. **ACK:** 클라이언트가 승격 완료를 기록한다. 이후에 결과를 반환하고 안전한 보존 정책에 따라 이전 버전·준비 데이터를 회수한다.

row lock과 조건부 update의 조합으로 head 전이를 직렬화하고, 여러 행에 걸친 판단은 `SERIALIZABLE` transaction과 명시적인 재시도 정책으로 처리한다. DB serialization 실패 시 외부 암호화를 다시 실행하지 않고 이미 준비한 같은 요청의 커밋 여부를 먼저 확인한다. [PostgreSQL 격리 수준][PG-TX]

# 15 응답 유실과 클라이언트 상태의 일치

`operations`의 의미는 다음과 같이 고정한다.

| 상태 | 클라이언트 동작 |
| --- | --- |
| `prepared` | 기록한 동일 요청으로 계속 진행하거나 명시적 abort 결정을 요청 |
| `committed` | durable receipt를 검증해 준비된 checkpoint를 승격 |
| `aborted` | 첫 private read 전이면 abort 증거와 head를 확인해 폐기 가능. read 이후이면 별도 privacy recovery가 끝나기 전 새 query 금지 |
| `pending` 또는 일시적 조회 실패 | outcome을 보류. 오래된 checkpoint로 새 검색 시작 금지 |
| request ID는 같고 digest가 다름 | 충돌. 재실행·덮어쓰기 금지 |

receipt가 아직 없다는 사실이나 lease expiry만으로는 commit하지 않았음을 증명할 수 없다. authority는 새 일반 session을 열기 전에 만료된 lease의 미해결 작업과 read 이후의 privacy recovery를 정리한다. 이를 끝내지 못한 index는 차단한다. DB transaction의 rollback만으로 ORAM transcript privacy가 복원되지는 않는다.

복구 중 원래 fence가 유효하면 동일 canonical request를 처리한다. 새로운 fence가 이미 필요한 상황이면 원본 서명 요청을 새 쓰기로 재해석하지 않는다. 소유자와 현재 authority가 원본 request·ciphertext digest, 현 head, 새 recovery fence를 binding한 별도 복구 승인을 만들어 같은 operation만 마무리한다. 이미 committed인 요청은 기존 receipt를 조회하고, 새 암호 연산이나 다른 query를 실행하지 않는다.

client ACK 전 receipt와 복구에 필요한 bucket version은 TTL로 삭제하지 않는다. 최초 구현에서는 ACK 후에도 compact receipt와 request digest를 collection incarnation 수명 동안 보존한다. 이후 GC를 추가하려면 client가 durable하게 보관하는 watermark와 복구 가능성의 증명이 필요하다.

클라이언트는 prepared 요청과 checkpoint를 함께 복구한다. 새 randomness로 ciphertext를 다시 만들거나 같은 request ID에 다른 writeback을 붙이지 않는다. checkpoint 자체를 잃었으면 소유자 백업으로 복구하거나 새 incarnation으로 재구축한다. 서버의 오래된 root로 돌아가는 방식으로 해결하지 않는다.

클라이언트가 기억하는 최신 revision 또는 외부 소유자 기준점은 server rollback·fork 감지에 필요하다. 새 클라이언트가 모든 과거 상태를 잃은 상태에서 서버가 제공하는 오래된 유효 서명만 보고 최신성을 판단할 수 있다고 주장하지 않는다. 최초 버전은 한 checkpoint owner를 신뢰 기준으로 삼으며, 다중 owner의 합의는 별도 기능이다.

# 16 Qdrant 연결과 일관성

일반 Qdrant 컬렉션은 Qdrant를 원본으로 사용한다. 보안 컬렉션은 보안 DB를 원본으로 사용하고 Qdrant에는 허용된 공개 projection만 보낸다. 두 종류의 authority를 같은 point update에 혼합하지 않는다.

outbox row는 보안 transaction에 포함한다. 초기 projection은 immutable generation별 독립 Qdrant collection으로 생성하고, 활성 generation의 authoritative pointer를 보안 DB에 둔다. adapter는 명시적인 generation collection을 질의한다. 늦게 도착한 이전 worker의 쓰기는 이전 generation만 대상으로 하며 새 활성 collection에 적용할 수 없다. 같은 generation의 재시도는 같은 고정 source revision으로 idempotent하게 수행한다. 완성·검증 전에는 generation을 활성화하지 않는다.

일반 Qdrant upsert에 application revision CAS가 있다고 가정하지 않는다. in-place 증분 projection을 추가하려면 별도의 fencing·재조정 계약이 필요하다. 이전 generation은 진행 중인 query가 모두 해제된 후 회수한다.

Qdrant projection의 `watermark >= requested_revision`만으로 snapshot 일관성이 성립하지 않는다. 이후 변경이 섞이거나 후보가 누락될 수 있다. 초기 버전에서는 다음과 같이 제한한다.

- 보안상 중요한 권한과 정책 판단은 authoritative DB에서 수행한다.
- trusted CKKS의 전체 스캔·공개 필드 필터는 같은 authoritative revision을 기준으로 수행한다.
- Qdrant의 파생 후보 검색은 명시적인 eventual 모드로만 사용하고 결과에 적용 revision과 일관성 모드를 표시한다.
- 정확한 revision별 후보 집합이 필요하면 독립 projection generation을 완성해 원자 전환한다. 단순 재검증만으로 누락 후보가 복구된다고 주장하지 않는다.
- `private_ann_ids_hidden`에서는 per-record projection과 query-dependent Qdrant 호출을 금지한다.

Qdrant 서버는 내부 네트워크의 어댑터 전용 자격 증명으로 접근한다. 보안 컬렉션을 우회할 수 있는 직접 API 노출을 하지 않는다. upstream 인증·권한 기능을 대체했다고 가정하지 않고 어댑터의 테넌트 경계도 시험한다.

# 17 키 수명과 로그 정책

키 회전은 envelope wrapping key 회전과 실제 데이터 암호 키 교체를 구분한다. wrapping key만 바꾸는 rewrap이 CKKS context나 ORAM 데이터 키까지 바뀐 것처럼 처리해서는 안 된다.

AEAD의 허용 사용량은 키 epoch와 전체 writer 범위에서 집계한다. random nonce 방식은 durable usage budget을 유지하고, counter 기반 nonce를 선택하면 충돌 없는 namespace와 영구 할당 범위가 있어야 한다. 백업 복원과 재시작은 새 writer epoch 또는 안전한 미사용 할당 범위를 확보한 후 암호화를 시작한다. writer epoch는 KDF 하위키 context 또는 고유 nonce namespace에 실제로 결합한다. 숫자만 바꾸고 같은 키·nonce를 쓰는 것은 회전이 아니다. private client의 사용량도 checkpoint에 연결한다.

평문과 비밀 키는 request log·trace span·panic·worker stderr·임시 파일·일반 metrics label에 기록하지 않는다. 감사 이벤트는 principal·operation 종류·결과·허용된 coarse timing 중심으로 작성한다. strict 모드에서는 query별 point ID·path·root·ciphertext hash를 일반 telemetry label로 내보내지 않는다.

0건의 sentinel 발견은 필요한 회귀 조건이지만 보안 증명의 전부는 아니다. 관리형 프로파일에서 trusted process memory에 평문이 존재하는 사실도 계약에 포함한다. 소유자 키 유실과 가용성 공격을 암호화만으로 복구하거나 방지할 수 있다고 약속하지 않는다.

# 18 저장과 전송의 경계

보호 대상의 암호화는 첫 durable serialization 이전에 완료한다. 보안 DB에는 보호 대상 값의 암호문과 해당 profile이 명시적으로 공개를 허용한 벡터·메타데이터를 canonical record로 저장한다. 보호 대상 평문은 저장하지 않는다. Qdrant projection은 이 원본에서 재생성할 수 있어야 한다. native fork를 택하더라도 segment insertion보다 앞선 pre-WAL 경계를 사용해야 한다.

모든 envelope는 최소한 버전·프로파일·collection·incarnation·논리 객체 또는 물리 block identity·키 epoch·context·길이·ciphertext digest와 필요한 서명을 결합한다. 내부 Qdrant offset으로 AAD를 만들지 않는다. schema가 다르다는 이유로 바깥 JSON을 검증하고 실제 암호문 header는 무제한으로 deserialize하는 경로를 만들지 않는다.

동일 컬렉션의 public field와 암호 field는 명시적인 allowlist로 구분한다. 암호 path의 parent·child를 일반 필터, facet, order-by, formula, full-text index로 해석하는 요청은 차단한다. 문자열 replacement나 blacklist로만 보호하지 않는다.

바이트 한도는 decode 전과 후 모두 검사한다. 차원·slot·평가키·버킷·요청 batch의 개별 한도와 합계 한도를 함께 검사한다. 초기 resource policy는 실제 context의 바이트 측정 후 생성하고 다음 항목이 없는 policy는 활성화하지 않는다.

| 필수 한도 | 제한하는 위험 |
| --- | --- |
| ciphertext·public context·evaluation key 바이트 | 큰 deserialize와 메모리 사용 |
| 요청·응답 전체 바이트, batch 원소 수 | 작은 원소의 과도한 합계 |
| CKKS 동시 작업·큐·deadline·worker RSS | 계산 및 대기열 고갈 |
| private window·round·writeback 바이트 | 무제한 ORAM session |
| 준비 데이터·보존 receipt·export quota | 저장소 고갈 |
| client stash·checkpoint·journal 크기 | 클라이언트 상태의 예측 불가능한 증가 |

# 19 백업과 복원

백업은 DB transaction 일관성, 암호 manifest, root 집합, receipt, client checkpoint의 관계를 모두 설명해야 한다. 서버 snapshot만으로 private client 상태를 복원할 수 없다는 점을 운영 절차에 포함한다.

private export는 새 session을 일시 차단하고 기존 session과 모호한 commit을 정리한 뒤 revision을 고정한다. owner는 그 revision과 일치하는 checkpoint를 별도 신뢰 경계에 보관한다. export manifest에는 collection·incarnation·profile·policy digest·revision·root·key/context digest·client checkpoint commitment를 기록한다.

백업에는 plaintext key나 클라이언트 position map을 넣지 않는다. 실제 암호화 데이터 키, wrapping key, 서명 키, private client checkpoint의 백업 경로와 복구 담당자는 분리한다.

원상 복구는 상태가 같은 epoch라는 이유만으로 허용하지 않는다. owner가 보관한 freshness floor와 복원 revision을 비교한다. 오래된 백업으로 복원해야 하면 새로운 incarnation과 명시적 owner-authorized recovery 기록을 만든다. 이미 소비한 nonce 범위를 재사용하지 않는다.

오래된 private 백업의 복원은 기본적으로 소유자 측에서 새로운 키 또는 incarnation별 하위키를 사용하고, HNSW·결과 ORAM의 물리 배치와 position map을 새로 무작위화하여 모든 버킷을 재암호화한다. 새로운 signed root와 client checkpoint를 함께 만든다. incarnation 이름과 서명만 바꾸고 과거 position map·버킷 배치를 재사용하는 복원은 허용하지 않는다.

PG HA에서 무손실 복구를 주장하려면 동기 복제의 acknowledgement 범위와 승격 후보를 고정하고, acknowledged commit을 포함하지 않은 replica의 승격을 차단한다. DB 장애 조치·split brain·오래된 client·오래된 lease가 만나는 시험을 통과하기 전에는 HA를 지원 표에 추가하지 않는다.

# 20 기존 구현에서 보존할 자산

| 현재 자산 | 처리 |
| --- | --- |
| canonical encoding·domain separation·서명 test vector | 동일 bytes를 회귀 기준으로 보존하고 새 버전은 별도 domain 사용 |
| AEAD AAD·stable collection ID·key/context binding | `sec-crypto`와 protocol에 추출 |
| fail-closed 지원 표와 오용 테스트 | capability 정의에서 API·문서·시험을 함께 생성 |
| worker hardening·timeout·pool 시험 | 실제 CKKS 시험과 구분해 유지 |
| private HNSW·ORAM 증명 검증과 client 상태 | 클라이언트 모듈로 추출, 성능 변경 전 동작 기준 고정 |
| crash·restart·upgrade·snapshot·data leakage 시험 | 새 상태 소유권에 맞게 포팅 |
| Qdrant API마다 반복된 암호화 분기 | 하나의 command와 policy 계층으로 재구성 |
| Qdrant Raft에 결합된 private owner·layout·cleanup | 요구 불변식과 회귀 시나리오를 추출하고 새 저장소 계약으로 재구현 |
| 사용되지 않는 범용 registry·factory | 실제 consumer가 필요한 부분만 채택 |
| 과거 audit pass가 누적된 문서 | 현재 계약·ADR·변경 이력으로 분리 |
| 구버전 on-disk reader | migration 전용으로 유지, 새 serving path에 상시 연결하지 않음 |

기존 code size를 줄이기 위해 테스트를 삭제하지 않는다. 테스트가 구현 내부 구조만 복제하는 경우에는 외부 관찰 가능한 계약과 독립 oracle로 바꾸되, 재현한 결함과 장애 시나리오는 계속 유지한다.

# 21 이전과 전환

## 21.1 이전 원칙

기존 디렉터리와 Qdrant WAL을 새 버전에서 그대로 열어 암호 상태를 재해석하지 않는다. 새 저장 공간과 새 collection incarnation을 만들고 검증된 export/import로 이전한다.

관리형 payload는 승인된 trusted migration worker에서 복호·재암호화할 수 있다. client AEAD·client CKKS·private ORAM은 소유자의 키·서명 권한과 client state가 필요하다. 서비스 운영자 권한만으로 데이터를 안전하게 재암호화할 수 있다고 가정하지 않는다.

AAD에 collection identity가 들어 있으므로 단순 ciphertext 복사는 새 identity에서 검증되지 않을 수 있다. 기본 경로는 소유자 측 재바인딩·재암호화다. 동일 identity 유지가 필요한 호환 import는 이를 별도로 설계하고 replay·중복 운영 위험을 검증한다.

## 21.2 전환 절차

1. **Inventory:** 컬렉션별 provider, 사용 API, context, key epoch, 규모, 분산 기능, client checkpoint 소유자를 기록한다.
2. **Compatibility:** 후속 버전 capability가 기존 사용 범위를 충족하는 컬렉션만 이전 대상으로 고른다.
3. **Freeze source:** private는 검색도 writer이므로 query와 mutation을 모두 차단하고 미해결 session을 정리한다.
4. **Pin export:** 원본 revision/root와 owner checkpoint를 고정한다.
5. **Import:** 새 incarnation에 승인된 재암호화·서명·새 nonce 계보로 데이터를 만든다.
6. **Validate:** 레코드 개수·manifest·root·키 바인딩·수치 오차·검색 품질·결과 payload를 검사한다.
7. **Authorize cutover:** owner가 source와 destination 계보, revision, root를 연결한 migration certificate를 승인·서명한다.
8. **Switch:** client routing 또는 service registry를 전환하고 source는 읽기·쓰기 차단 상태로 보존한다.
9. **Observe:** 오류·recall·지연·복구 시험을 통과한 뒤 source를 정해진 보존 정책으로 정리한다.

private ORAM shadow query는 production checkpoint를 공유해 실행하지 않는다. 검색마다 상태가 달라지므로 별도 키·incarnation·checkpoint를 가진 검증용 복제본을 사용한다. 이 검증은 성능·기능 비교용이며 production의 숨겨진 접근을 공개 서버로 재생하지 않는다.

## 21.3 rollback 의미

destination이 아직 어떤 private 접근도 받지 않았다면 source 재개 조건을 확인하고 되돌릴 수 있다. destination에서 검색이나 쓰기를 이미 수행한 후에는 URL만 원복하는 rollback을 허용하지 않는다. 최신 client state를 포함한 역방향 이전 또는 owner가 승인한 재구축이 필요하다.

구버전 기능이 필요한 사용자는 해당 기능의 이전이 검증될 때까지 기존 서비스에 남는다. 두 시스템에 동시에 private writes를 보내는 단순 dual-write는 제공하지 않는다.

# 22 시험과 출시 조건

아래 수치는 성능 실측값이 아니라 초기 수용 기준이다. 제품의 실제 허용 오차·규모와 충돌하면 첫 번째 검증 단계에서 근거를 남겨 수정하고 해당 profile을 다시 고정한다.

| 분야 | 필수 시험과 수용 조건 |
| --- | --- |
| protocol | 고정 canonical bytes·서명 vector, 잘못된 tenant·collection·epoch·context·unknown field 거부 |
| API | REST/gRPC 동일 의미, 미지원 기능에 대한 명시적 오류, 일반 Qdrant 경로 우회 차단 |
| 실제 CKKS | 실제 keygen·encrypt·eval·decrypt 실행, fake backend 결과와 분리 |
| CKKS 오차 | 정규화 Cosine의 고정 시험 corpus에서 최대 절대 오차 ≤ `1e-4`를 최초 목표로 설정. 실패 profile은 출시하지 않음 |
| CKKS 순위 | 전체 스캔 결과를 모든 반환 점수의 독립 top-k와 비교. 평문 순위 비교에서는 near-tie를 별도 보고 |
| graph 오류 | 4.1의 세 점 반례를 Rust 회귀 시험으로 추가, 배치 크기 변경에도 같은 계산 후보 top-k |
| private 검색 품질 | 독립 평문 brute-force oracle과 recall@10 비교. 최초 목표는 고정 corpus 평균 ≥ 0.95, p10 ≥ 0.90 |
| private 동작 일치 | 암호화·비암호화 private 알고리즘의 같은 seed 결과 비교와 별도의 brute-force recall을 둘 다 유지 |
| ORAM 무결성 | stale root, 다른 bucket, 잘못된 Merkle proof, window 순서, 중복·누락 frame, 잘못된 서명 거부 |
| ORAM privacy 회귀 | 같은 공개 조건에서 round·메시지 크기·writeback shape 일치, 예산 내 dummy 처리, abort 후 다른 query 차단 |
| durability | read 직후·client prepare·server stage·DB commit·응답 유실·client 승격·ACK·GC의 강제 종료 시험 |
| nonce 수명 | 재시작·복원·중복 client·키 회전에서 한도와 할당 범위가 되돌아가지 않음 |
| leakage | WAL·DB dump·Qdrant storage·snapshot·로그·trace·worker stderr에 평문 sentinel 0건 |
| migration | 잘못된 context·identity·checkpoint 조합 거부, 전환 후 stale source·client·lease 거부 |
| HA | 실제 failover, stale primary, 동기 replica 손실, split brain 정책 시험. 통과 전 HA 출시 금지 |

CKKS 오차 목표는 수학적인 전 입력 보장과 동일하지 않다. 지원하는 차원·정규화·입력 범위·profile에 대한 corpus 결과와 이론적 오차 근거를 함께 남긴다. 두 후보의 평문 점수 차이가 오차 범위와 비슷한 경우 순위 변동을 별도로 보고한다. 정렬 comparator에 pairwise epsilon 비교를 넣어 순서의 추이성을 깨뜨리지 않는다.

평가 데이터는 작은 결정적 반례, 균일·군집·중복·near-tie·이상치 synthetic corpus, 실제 사용 도메인의 익명화된 embedding corpus를 포함한다. 초기 평가 격자는 `N=1,000 / 10,000 / 100,000`과 `d=128 / 768 / 1,536`로 잡고 수행 가능한 조합, 실패한 조합, 시간·메모리 제한으로 중단한 조합을 모두 표시한다. 지원 규모는 통과한 실측 범위 안에서 선언한다.

latency는 p50·p95·p99, 처리량, CPU·RSS, ciphertext/point, client memory, 전송 바이트/query, DB WAL bytes, checkpoint 시간, 장애 복구 시간을 함께 측정한다. Qdrant의 일반 벡터 benchmark를 CKKS나 private ORAM 성능으로 대체하지 않는다.

CI를 빠른 core 시험, 실제 CKKS 시험, 소규모 private E2E, 큰 품질·crash·migration 시험으로 나눈다. `ignored` 시험은 호출 명령과 실제 workflow가 있어야 출시 조건으로 인정한다.

# 23 구현 단계와 완료 기준

| 단계 | 구현 범위 | 완료 기준 |
| --- | --- | --- |
| R0 계약과 기준 확보 | 현재 capability·test vector·실제 bridge provenance·작은 top-k 오류·benchmark corpus 정리 | 소스와 문서의 기능 표 일치, 실제 CKKS 수치 기준 확보, 원본 결함 회귀 시험 |
| R1 독립 core와 데이터 경로 | protocol·crypto·policy·state·SDK, Qdrant 공개 API 어댑터, client opaque storage와 managed/trusted 기능 | upstream 소스 수정 없이 E2E, revision 고정·키 수명·export/import 시험 |
| R2 private 단일 owner | bulk-built HNSW/result ORAM, 고정 예산 검색, checkpoint·commit·복구 | read 이후 crash까지 포함한 시험, privacy·recall·leakage 조건 통과 |
| R3 제한적 private append와 HA | 고정 capacity append, 신규 authority의 DB failover, 운영 복구 | 기존 사용자의 해당 기능을 대체할 정도의 실제 multi-process 시험 |
| R4 필요한 기능만 확대 | graph 개선, 고급 검색, 동적 용량·추가 writer·외부 blob storage 등 | 기능별 별도 ADR·누출 계약·비용 측정 |

R3는 기존 Qdrant private shard resharding의 wire-compatible 복제가 아니다. 새 backend의 capacity·replication·ownership 의미를 정의해 동등한 사용자 요구를 충족해야 한다. 기존 protocol과 동일한 동작이 필요한 사용자는 구버전에 남거나 24장의 native 대안을 사용한다.

각 단계는 작동하는 vertical slice로 끝낸다. 전체 crate 뼈대와 빈 trait만 만든 상태를 단계 완료로 보지 않는다. 승인된 요구사항 없이 모든 기존 API 조합을 한 번에 이전하지 않는다.

첫 구현 작업은 다음 순서로 배정한다.

1. 현재 HEAD를 보존하고 위 수치·capability·test vector를 기준선으로 고정한다.
2. 실제 bridge를 확보해 작은 keygen→eval→decrypt 시험을 만든다.
3. 세 점 top-k 반례와 문서 모순을 독립적인 회귀 항목으로 등록한다.
4. protocol·AEAD·서명 core를 추출하고 Qdrant 없이 시험한다.
5. PostgreSQL 상태 저장소와 client checkpoint의 한 번의 private 접근·commit·재시도를 구현한다.
6. 그 위에 검색과 호환 API를 연결하고 최신 Qdrant와 black-box 계약 시험을 수행한다.

작업 일수는 데이터 규모, 기존 bridge의 존재, 운영 중인 컬렉션과 필수 분산 기능을 확인하기 전에는 확정하지 않는다. 이 항목들은 R0의 release profile을 결정하는 입력이며 보안 기본값을 느슨하게 바꾸는 사유가 아니다.

# 24 단일 바이너리가 필요한 경우의 fork 대안

외부 PostgreSQL·서비스 배치가 제품 제약에 맞지 않거나 Qdrant native collection·segment와의 통합이 필수라면, Qdrant `v1.20.2`에 제한된 adapter를 가진 모듈형 fork를 만든다. 이 경우 다음 다섯 경계를 명시적으로 관리한다.

| hook | 책임 |
| --- | --- |
| 요청 정규화와 capability | 공통 `ValidatedCommand`와 지원 정책 연결 |
| pre-WAL write | 평문이 durable operation에 들어가기 전 변환·검증 |
| logical ciphertext 접근 | 안정적인 외부 ID를 사용하고 segment offset 재배치에 대응 |
| 별도 query dispatch | private 세션과 trusted CKKS를 일반 numeric scorer와 구분 |
| lifecycle export/import | flush·optimizer·snapshot·replica transfer·restore의 명시적인 파일·state 계약 |

이 대안에서도 `ScoreType` 전체를 generic ciphertext로 바꾸거나 모든 upstream storage variant를 암호 버전으로 복제하지 않는다. cryptographic protocol은 Qdrant 내부 구조체를 참조하지 않는 독립 crate로 유지한다.

fork patch의 개수와 줄 수만 강제하지 않고 수정 허용 모듈과 이유를 manifest에 기록한다. 새 upstream 업데이트가 허용 경계 밖의 변경을 요구하면 adapter ADR을 다시 검토한다. 내부 hook 방식과 공개 API 방식의 호환성·운영 비용을 동시에 무료로 얻을 수 있다고 가정하지 않는다.

native persistence와 분산 authority를 유지한다면 기존 2-phase 준비·journal·owner 복구의 상당한 복잡성이 남는다. 이를 유지하는 비용이 제품의 단일 배치 요구를 만족하는 대가다.

# 25 문서와 개발 규칙

현재 계약은 `SPEC.md`와 생성된 capability 표에 둔다. 보안 모델은 `SECURITY_MODEL.md`, 키·context·packing은 `CRYPTO_PROFILES.md`, durable state와 복구는 `RECOVERY.md`, 이전 절차는 `MIGRATION.md`로 분리한다. 결정의 이유는 ADR, 과거 감사 기록은 changelog로 남긴다.

문서가 구현 상태를 주장할 때는 operation·test·지원 profile을 함께 연결한다. “향후 지원”, “implemented”, “미구현” 문장을 같은 현재 계약에 누적하지 않는다. 암호·storage format 변경은 버전·구버전 reader·이전 절차·rollout·downgrade 차단을 함께 변경한다.

현재 포크의 검증 자산은 새 저장소에서도 추적한다. 삭제하거나 대체하는 각 보안 테스트에는 보존된 불변식과 새 시험 위치를 기록한다. 불변식을 없애고 파일 수만 줄이는 리팩터링을 허용하지 않는다.

기존 저장소의 코드는 이 검토 과정에서 변경하지 않았다. 이 문서는 재구현의 실행 기준이며 배포나 데이터 이전을 수행한 결과가 아니다.

# 26 근거 자료

소스 링크는 검토한 commit으로 고정했다. 외부 문서는 2026년 11월 18일 확인 기준이다.

| 주제 | 근거 |
| --- | --- |
| 포크 기준과 변경 | [현재 Cargo][F-CARGO], [최초 CKKS 변경][F-FIRST], [기준과 HEAD 비교][F-COMPARE] |
| 현재 보안 모델 | [현재 provider 계약][F-MODES], [점수 반환 타입][F-SCORES] |
| 검색 제어 흐름 | [CKKS graph][F-GRAPH], [optimizer graph guard][F-GRAPH-GUARD] |
| 실제 암호 검증 범위 | [OpenFHE adapter][F-BACKEND], [fake bridge][F-MOCK], [CI][F-CI] |
| 키 수명 | [AEAD budget][F-NONCE] |
| enrollment 현재 구현 | [API][F-ENROLL], [dispatcher][F-ENROLL-DISPATCH], [문서][F-ENROLL-DOC] |
| 추상화와 품질 시험 | [control plane][F-CONTROL], [recall][F-RECALL] |
| 최신 Qdrant | [릴리스][U-RELEASE], [점수][U-SCORE], [scorer][U-RAW], [HNSW][U-HNSW] |
| Qdrant durable lifecycle | [WAL][U-WAL], [optimizer][U-OPT], [snapshot][U-SNAPSHOT] |
| 암호·ORAM의 원리와 제약 | [OpenFHE 보안 문서][HE-SEC], [CKKS 논문][HE-CKKS], [Path ORAM][ORAM] |
| 새로운 상태 저장소 | [PostgreSQL transaction isolation][PG-TX] |

[F-CARGO]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/Cargo.toml#L1-L14
[F-FIRST]: https://github.com/seo-rii/qdrant-sec/commit/d5aa627d3c72dac8b70a5f9e960cfb09b5182afa
[F-COMPARE]: https://github.com/seo-rii/qdrant-sec/compare/eabee371fda447974a94d29fbaa675a6a596cc7b...29615f5b16892d93463e27f258e8ffd1dcbec073
[F-CRYPTO]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/src/common/crypto.rs#L10280-L10305
[F-JOURNAL]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/collection/src/private_oram_owner_journal.rs
[F-MODES]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/docs/ckks.md#L2336-L2416
[F-SCORES]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/crypto/src/vector.rs#L497-L590
[F-GRAPH]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/segment/src/index/hnsw_index/ckks_ciphertext_graph.rs#L251-L392
[F-GRAPH-GUARD]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/src/common/query.rs#L3249-L3280
[F-BACKEND]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/crypto/src/openfhe.rs#L995-L1029
[F-MOCK]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/crypto/src/openfhe_concurrency_tests.rs#L1-L43
[F-NONCE]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/crypto/src/aead.rs#L489-L510
[F-ENROLL]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/src/actix/api/private_oram_mutation_api.rs#L505-L520
[F-ENROLL-DISPATCH]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/storage/src/dispatcher.rs#L764-L785
[F-ENROLL-DOC]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/docs/private-oram-v2-enrollment.md
[F-CONTROL]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/crypto/src/control_plane.rs#L230-L397
[F-RECALL]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/lib/crypto/tests/private_hnsw_recall.rs#L211-L237
[F-CI]: https://github.com/seo-rii/qdrant-sec/blob/29615f5b16892d93463e27f258e8ffd1dcbec073/.github/workflows/qdrant-sec-ci.yml
[U-RELEASE]: https://github.com/qdrant/qdrant/releases/tag/v1.20.2
[U-SCORE]: https://github.com/qdrant/qdrant/blob/23065a0bf6857c3e5da45f6c8939cc746cc0580e/lib/common/common/src/types.rs#L7-L29
[U-RAW]: https://github.com/qdrant/qdrant/blob/23065a0bf6857c3e5da45f6c8939cc746cc0580e/lib/segment/src/vector_storage/raw_scorer.rs#L38-L100
[U-HNSW]: https://github.com/qdrant/qdrant/blob/23065a0bf6857c3e5da45f6c8939cc746cc0580e/lib/segment/src/index/hnsw_index/graph_layers.rs#L114-L150
[U-WAL]: https://github.com/qdrant/qdrant/blob/23065a0bf6857c3e5da45f6c8939cc746cc0580e/lib/collection/src/shards/local_shard/shard_ops.rs#L97-L147
[U-OPT]: https://github.com/qdrant/qdrant/blob/23065a0bf6857c3e5da45f6c8939cc746cc0580e/lib/segment/src/segment_constructor/segment_builder.rs#L353-L444
[U-SNAPSHOT]: https://github.com/qdrant/qdrant/blob/23065a0bf6857c3e5da45f6c8939cc746cc0580e/lib/segment/src/segment/snapshot.rs#L225-L267
[HE-RELEASE]: https://github.com/openfheorg/openfhe-development/releases/tag/v1.6.1
[HE-SEC]: https://openfhe-development.readthedocs.io/en/latest/sphinx_rsts/intro/security.html
[HE-CKKS]: https://eprint.iacr.org/2016/421
[ORAM]: https://eprint.iacr.org/2013/280
[PG-TX]: https://www.postgresql.org/docs/18/transaction-iso.html
