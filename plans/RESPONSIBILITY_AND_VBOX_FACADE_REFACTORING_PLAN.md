# 책임 분리 및 API 전환 후속 계획

## 문서 원칙

이미 구현된 CLI/application 분리, operation 포트, VirtualBox backend 평탄화,
provider 의미·경로·진단 경계, 공개 state 접근 제거 작업은 이 계획에서 제외한다.
이 문서는 실제 API transport를 도입할 때 새로 필요해지는 책임만 다룬다.

현재 제품의 VirtualBox 용어, durable evidence, checkpoint와 receipt 형식은
호환성 계약이다. 두 번째 hypervisor 구현이 생기기 전에는 provider-neutral
스키마나 범용 capability 체계를 미리 만들지 않는다.

## 1. 직렬 제어 실행기

### 착수 조건

- 하나의 프로세스가 동시에 둘 이상의 API 요청을 받을 수 있다.
- VirtualBox 호출의 thread affinity와 작업 순서를 transport 수명보다 길게
  관리해야 한다.

### 구현 범위

1. application 앞에 bounded command queue를 둔다.
2. 한 worker가 hypervisor mutation을 직렬 실행한다.
3. read-only state query가 queue를 우회할 수 있는지는 측정 후 결정한다.
4. queue capacity, enqueue timeout과 overload 응답을 명시한다.
5. 종료 시 신규 요청을 차단하고 진행 중 operation을 persisted checkpoint까지
   정리한다.

### 종료 조건

- 동시에 제출된 mutation의 실행 순서가 결정적이다.
- queue 포화와 종료 중 요청이 안정된 application 오류로 반환된다.
- process 종료 후 operation recovery 계약이 유지된다.

## 2. 요청 행위자와 권한

### 착수 조건

- 로컬 단일 사용자 이외의 caller가 API를 호출한다.
- 인증 수단과 Windows 실행 주체 사이의 매핑 정책이 정해진다.

### 구현 범위

1. transport 인증 결과를 `RequestActor`로 변환한다.
2. application command에 필요한 최소 actor 정보만 전달한다.
3. 기존 owner SID와 integrity 검사를 actor 정책과 함께 적용한다.
4. credential reveal, cancel, recover와 destructive mutation의 권한을 분리한다.
5. 인증 토큰과 secret은 operation request, event, log에 저장하지 않는다.

### 종료 조건

- 익명·인증 실패·권한 부족이 서로 다른 안정된 오류로 표현된다.
- actor 정보가 operation audit에는 남지만 secret은 남지 않는다.
- 기존 로컬 CLI 권한 계약이 회귀하지 않는다.

## 3. 요청 멱등성

### 착수 조건

- HTTP retry, proxy retry 또는 client reconnect가 동일 mutation을 재전송할 수 있다.

### 구현 범위

1. mutation 요청에 idempotency key를 요구한다.
2. actor, command와 정규화된 request hash를 key에 결합한다.
3. 최초 요청과 operation ID의 매핑을 durable state에 저장한다.
4. 동일 key·동일 hash는 기존 operation을 반환한다.
5. 동일 key·다른 hash는 conflict로 거절한다.
6. 보존 기간과 정리 정책을 명시한다.

### 종료 조건

- process restart 뒤에도 중복 mutation이 발생하지 않는다.
- 동일 key 충돌과 기존 operation 재사용이 테스트된다.
- 기존 operation journal과 resource lock 원자성이 유지된다.

## 4. HTTP API adapter

### 착수 조건

- 직렬 실행기, actor와 멱등성 계약이 확정된다.

### 구현 범위

1. router는 request parsing, 인증, application 호출과 response rendering만 담당한다.
2. CLI와 HTTP가 같은 application command/operation 포트를 사용한다.
3. operation submit, snapshot, cursor event와 cancel endpoint를 제공한다.
4. progress는 sequence cursor 기반 polling 또는 streaming으로 제공한다.
5. transport status와 application error code의 매핑을 한 모듈에 둔다.
6. request body, response와 progress payload에 동일 redaction 정책을 적용한다.

### 종료 조건

- HTTP handler가 state, orchestrator 또는 VirtualBox backend를 직접 참조하지 않는다.
- CLI와 API의 동일 command가 같은 application 결과와 오류 코드를 낸다.
- reconnect 시 event 누락·중복이 없고 terminal race가 검증된다.

## 5. 두 번째 hypervisor 도입 시에만 수행할 항목

다음 항목은 실제 두 번째 구현과 그 차이가 확인되기 전에는 착수하지 않는다.

- `BackendCapabilities`
- `GuestOsProfile`
- provider-neutral DB column과 checkpoint 이름
- provider-neutral artifact/diagnostic schema migration

착수 시에는 추상화부터 만들지 않고 두 구현의 차이를 표로 고정한 뒤 가장 작은
공통 계약을 추출한다. 기존 VirtualBox evidence는 migration 전후에 읽을 수 있어야 한다.

## 공통 검증

각 후속 단계는 다음 검증을 통과해야 한다.

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
architecture boundary tests
git diff --check
```

실제 VirtualBox contract 검증은 project-owned 전용 VM과 scratch directory에서만
수행한다. 기존 사용자 VM, snapshot, backup과 provider 설치 상태는 자동 변경하거나
정리하지 않는다.
