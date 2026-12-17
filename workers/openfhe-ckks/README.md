# openfhe-ckks-worker

qdrant-sec v2의 실제 CKKS worker다(스펙 §12, 설계 문서 §6·§13). 서비스(`sec-ckks`의 `WorkerPool`)가
프로세스로 띄우고 stdin/stdout의 길이 제한 frame으로만 대화한다. 서비스 프로세스는 CKKS 비밀 키를 보지 않는다.

## 고정 버전

| 항목 | 값 |
| --- | --- |
| OpenFHE | `v1.6.1` (`b59e1f291965f14fbee5172cd83a20f5b856204f`) |
| OpenFHE 빌드 옵션 | Release, static(`BUILD_SHARED=OFF`, `BUILD_STATIC=ON`, PIC), `WITH_OPENMP=OFF`, `WITH_NATIVEOPT=OFF`, NATIVE_SIZE 64, MATHBACKEND 4 (`deploy/lock.toml` `cmake_flags`) |
| 언어 | C++17, CMake ≥ 3.16 |

`CMakeLists.txt`는 다른 OpenFHE 버전을 찾으면 configure 단계에서 실패한다. `Hello` 응답의
`openfhe_version`은 `1.6.1+<pinned commit>`이다.

## 빌드

OpenFHE가 이미 설치돼 있으면:

```sh
cmake -S workers/openfhe-ckks -B target/openfhe-worker \
  -DCMAKE_BUILD_TYPE=Release -DOpenFHE_DIR=<prefix>/lib/OpenFHE   # 또는 -DCMAKE_PREFIX_PATH=<prefix>
cmake --build target/openfhe-worker -j
(cd target/openfhe-worker && ctest --output-on-failure)          # frame fixture 시험
```

CI처럼 OpenFHE부터 고정 commit으로 빌드하려면 `tools/build-openfhe-worker.sh`를 쓴다
(clone → commit·깨끗한 checkout 확인 → OpenFHE 정적 빌드·설치 → stamp 기록 → worker 빌드 → fixture 시험 →
실행 파일 SHA-256 출력). 출력된 SHA-256(hex 64자, "sha256 (hex)" 줄)을 서비스 설정의 worker pin(`ckks.worker_sha256`)으로 넣는다.

- **정적 링크.** OpenFHE를 정적 라이브러리로 설치하고 worker에 정적으로 링크한다. worker에는 RUNPATH가 없고
  동적 의존은 libstdc++·libm·libgcc_s·libc뿐이므로, pin(실행 파일 SHA-256)이 CKKS 코드 전체를 덮는다.
  공유 라이브러리 OpenFHE로 configure하면 CMake가 경고하고 절대 경로 RUNPATH를 넣는다(개발 전용, pin이
  `libOPENFHE*.so`를 덮지 않는다).
- **재현 빌드.** OpenFHE와 worker를 `-ffile-prefix-map`으로 빌드해 원본·빌드·설치 경로를 고정 이름
  (`/usr/src/openfhe`, `/usr/src/qdrant-sec-worker`, `/usr/local`)으로 바꾼다. 같은 toolchain이면 어느 디렉터리에서
  빌드해도 worker와 정적 라이브러리의 SHA-256이 `deploy/lock.toml` `[openfhe.reference_build]`와 같다.
- **prefix stamp.** 스크립트는 설치한 prefix에 `.qdrant-sec-openfhe.stamp`(commit·tag·CMake 옵션·컴파일러)를 쓴다.
  `--skip-openfhe`나 캐시된 prefix는 stamp가 기대값과 같을 때만 쓰고, 다르거나 없으면 실패한다
  (`--allow-unstamped-prefix`는 build record에 `openfhe_provenance = "unverified"`를 남기며 `LOCK_STRICT=1`에서 실패).
  CMake도 stamp의 commit이 고정 commit과 다르면 configure 단계에서 실패한다.

## 명령

```sh
openfhe-ckks-worker keygen --profile <name> --key-dir <dir>   # 키 생성, stdout에 context digest
openfhe-ckks-worker serve  --key-dir <dir> [--public-only] [--max-frame-bytes N]
openfhe-ckks-worker digest --key-dir <dir>                    # 오프라인 manifest용 context digest
```

- `keygen`: 프로파일의 CryptoContext를 만들고 KeyGen, `EvalMultKeyGen`, `EvalSumKeyGen` 후 OpenFHE
  BINARY 직렬화로 `crypto_context.bin`, `public_key.bin`, `secret_key.bin`, `eval_mult_key.bin`,
  `eval_sum_key.bin`, `profile.txt`를 쓴다. 디렉터리는 0700으로 만든다. 이미 있는 디렉터리는 `O_NOFOLLOW`로 열어
  worker 사용자 소유인지 확인한 뒤 0700으로 좁히고, 다른 사용자 소유면 거부한다. 파일은 `O_EXCL`·0600(기존 키를
  덮어쓰지 않음). 쓴 뒤 `serve`와 같은 경로로 다시 읽어 검증하고 시작 자체 시험까지 통과해야 성공한다.
- `serve`: 키 디렉터리를 읽어 검증한 뒤 frame을 처리한다. 원래 stdout은 별도 fd로 옮기고 fd 1은 stderr로
  돌려서 라이브러리 출력이 frame을 깨뜨릴 수 없다. stdin EOF 또는 `Shutdown`이면 종료 코드 0.
  키 디렉터리는 `O_NOFOLLOW|O_DIRECTORY`로 한 번 열어 fd를 검사하고(worker 사용자나 root 소유, 비밀 키를 읽으면 0700,
  `--public-only`면 group/other 쓰기 금지), 키 파일은 그 fd 기준 `openat(O_NOFOLLOW)`로 연다. 비밀 키 파일과 평가 키
  파일은 group/other 권한이 있으면 거부한다.
  키를 메모리에 읽은 뒤 첫 요청 전에 스스로를 가둔다(`src/confine.cpp`): Landlock(허용 규칙 없는 ruleset, 파일 열기·
  만들기·실행과 ABI가 지원하면 TCP·abstract socket·signal 범위까지 거부)과 seccomp-bpf(socket·exec·ptrace·open류·
  chmod·확장 속성(ACL) 변경·다른 프로세스로의 signal·mount·bpf·io_uring 등 `EPERM`, 다른 syscall ABI는 종료). 커널이 지원하지 않는 층은 건너뛰고 stderr에 상태 한 줄
  (`confinement: landlock=... seccomp=... threads=...`)을 남긴다. 확인은 `openfhe-ckks-worker confinement-selftest`(격리 후
  금지 동작을 시도해 각각 거부되는지 출력)와 `real_openfhe.rs` `worker_confines_itself_after_load`.
  ScoreBatch·Encrypt 입력 암호문은 deserialize 뒤 계산 전에 구조를 검사한다(같은 context, 원소 2개, tower 수·
  ring dim·modulus, 모든 계수 < q, level·noise scale). 검사를 통과해도 키 수준 chosen-ciphertext 위험은
  남는다(`docs/SECURITY_MODEL.md` §2.6).
  `--public-only`는 비밀 키·평가 키를 읽지 않으며 `ScoreBatch`를 거부한다(클라이언트 측 암호화용).
- `digest`: 공개 재료만 읽어 `context_digest`를 base64url(no pad)로 출력한다.

stderr 진단은 정적 문자열뿐이다. 키·평문·암호문·OpenFHE 원문 오류는 어디에도 출력하지 않는다.

## 프로파일

| 이름 | N | slots(최대 차원) | 곱셈 깊이 | scale / first mod | key switching | 보안 |
| --- | --- | --- | --- | --- | --- | --- |
| `ckks-v2-n16384-d2-s50` | 16384 | 8192 | 2 | 50 / 60 bit | HYBRID | HEStd_128_classic |
| `ckks-v2-n8192-d2-s50` | 8192 | 4096 | 2 | 50 / 60 bit | **BV** | HEStd_128_classic |

모두 `FLEXIBLEAUTO`, batch size = N/2, uniform ternary 비밀 키. 깊이 2 = 내적 곱 1 + 결과 mask 1.

N=8192는 HYBRID key switching이면 보조 modulus P 때문에 log2(QP)가 약 280bit가 되어 128-bit 기준 상한
218bit를 넘고 OpenFHE도 생성을 거부한다. 그래서 이 프로파일은 BV(log2 Q ≈ 161bit)를 쓴다.

키를 읽을 때(그리고 `keygen` 직후) 실제로 deserialize된 context에서 다음을 확인한다: CKKS-RNS, ring
dimension, `GetStdLevel()==HEStd_128_classic`, FLEXIBLEAUTO, key switching 종류, 비밀 키 분포, batch size,
tower 수와 각 modulus 크기, 그리고 자기 보고와 별개로 실제 log2(Q) 또는 log2(QP)를 OpenFHE의 HE 표준 표
(`StdLatticeParm::FindMaxQ`)와 비교. 하나라도 다르면 시작하지 않는다. 비밀 키 모드에서는 시작 시
암호화→`ScoreBatch` 회로→복호 자체 시험으로 비밀 키·공개 키·평가 키가 서로 맞는지 확인한다.

측정값(이 저장소의 빌드, x86_64, 단일 스레드):

| | n8192 | n16384 |
| --- | --- | --- |
| keygen | ≈0.2 s | ≈0.5 s |
| 공개 키 / 암호문 1개 | 394 KB / 394 KB | 787 KB / 788 KB |
| eval mult / eval sum 키 | 1.2 MB / 21 MB | 2.6 MB / 50 MB |
| worker 최대 RSS(16개 배치) | ≈77 MB | ≈168 MB |
| ScoreBatch 1건(dim 768, mask) | ≈25 ms | ≈75 ms |
| 최대 절대 오차(정규화 코사인, dim 768) | ≈4e-7 | ≈6e-11 |

## frame 프로토콜 v1

```
frame    := u32be(len) || payload            (len <= --max-frame-bytes, 기본 64 MiB)
request  := canonical(qdrant-sec/v2/ckks-worker-frame; u8 msg_type, fields...)
response := canonical(qdrant-sec/v2/ckks-worker-frame; u8 msg_type(echo), u8 status,
                      status 0: fields... | status 1: u16be error_code)
```

canonical 인코딩은 설계 문서 §2.1과 같다(`src/canonical.hpp`). 디코더는 엄격하다: 잘림·남는 바이트·잘못된
bool·NaN/Inf·한도 초과 길이를 거부하고, list 개수는 남은 바이트로도 상한을 검사한 뒤에 할당한다.

| type | 요청 필드 | 성공 응답 필드 |
| --- | --- | --- |
| 1 Hello | `u32 protocol_version(=1)` | `u32 protocol_version, str build_id, str openfhe_version` |
| 2 ContextInfo | - | `digest32 context_digest, str profile_name, u32 ring_dim, u32 slots, u32 mult_depth, u32 scale_bits, u32 security_level_bits, bool has_secret_key` |
| 3 ExportPublic | - | `bytes crypto_context, bytes public_key` |
| 4 Encrypt | `list<list<f64>> vectors` | `list<bytes> ciphertexts` |
| 5 ScoreBatch | `str operation_id, digest32 query_digest, digest32 context_digest, u64 revision, u8 metric, u32 expected_count, bool result_mask, bytes query_ct, list<bytes> record_cts` | `list<f64> scores` |
| 6 Shutdown | - | - (응답 후 종료) |

- `context_digest = SHA256(canonical(qdrant-sec/v2/ckks-context; str profile_name, SHA256(crypto_context), SHA256(public_key)))`.
  SHA-256은 `src/sha256.hpp`의 자체 구현이다(OpenSSL 의존 없음).
- Encrypt: 벡터 길이 1..=slots, 모두 유한값, L2 norm ≤ 16(|score| ≤ 256으로 마지막 60-bit modulus에서
  복호 범위 유지). 한 벡터를 `slots = max(2, 2^ceil(log2(dim)))` sparse packing으로 암호화한다.
- ScoreBatch: metric(1=dot, 2=cosine, cosine은 정규화된 입력 전제), `plan.context_digest == 로드한 context`,
  `SHA256(query_ct) == query_digest`, `len(record_cts) == expected_count`(1..=4096)를 확인한다.
  각 암호문은 같은 CryptoContext·같은 key tag·CKKS packed·fresh(level 0, noise degree 1, scaling factor)·
  ring/tower 모양·query와 같은 slot 수여야 한다. 계산은 `EvalInnerProduct(query, record, slots)` →
  `result_mask`면 one-hot plaintext 곱 → 복호 → slot 0(double). 결과가 유한값이 아니면 오류.
  **임의 암호문을 복호하는 명령은 없다.**
- 오류 코드(`u16`): 1 malformed frame, 2 unsupported message, 3 protocol version, 4 frame too large,
  5 context mismatch, 6 query digest mismatch, 7 count mismatch, 8 invalid vector, 9 invalid ciphertext,
  10 not permitted(public-only), 11 eval failed, 12 non-finite result, 13 limit exceeded, 14 internal,
  15 unsupported metric. Rust 쪽 대응은 `sec_ckks::protocol::WorkerErrorCode`.
- frame 길이가 한도를 넘으면 오류 frame(type 0, code 4)을 쓰고 종료한다(재동기화 불가). 응답이 한도를 넘으면
  code 13으로 바꾼다.

`testdata/frame-fixtures.txt`는 C++ worker와 Rust crate 양쪽 시험이 바이트 단위로 재현하는 공용 fixture다
(C++: `ctest`, Rust: `cargo test -p sec-ckks protocol::tests`).

## 실행 환경(서비스가 강제)

`sec_ckks::pool::WorkerPool`이 실행 파일 SHA-256 pin(`O_NOFOLLOW`로 연 fd를 해시하고 같은 fd를
`/proc/self/fd/N`으로 exec), 빈 환경 변수, cwd `/`, 고정 인자, `PR_SET_NO_NEW_PRIVS`, 새 session,
상속 fd CLOEXEC, `RLIMIT_CORE=0`, `RLIMIT_FSIZE=0`, `RLIMIT_NOFILE`, `RLIMIT_AS`, `RLIMIT_CPU`, umask 077을
적용한다. worker당 동시 요청 1개, timeout·취소 시 kill 후 재시작하고 새 프로세스는 handshake에서 같은
context digest를 제시해야 한다.

## 알려진 한계

- OpenFHE 내부 메모리의 비밀 키·평가 결과는 zeroize되지 않는다(파일에서 읽은 비밀 키 바이트 버퍼만 지운다).
- 같은 파라미터의 다른 context로 직렬화된 암호문은 거부되지만, deserialize 과정에서 OpenFHE context factory에
  항목이 생길 수 있다. 메모리는 `RLIMIT_AS`로 제한되고 초과 시 worker가 재시작된다.
- 정규화 여부는 암호문에서 검증할 수 없다(스펙 §12.2). cosine 결과는 입력이 정규화됐다는 전제의 내적이다.
- 공유 라이브러리 OpenFHE로 빌드한 개발용 worker는 pin이 libOPENFHE*.so를 포함하지 않는다(위 빌드 절 참고). 배포 빌드는 정적 링크다.
