# API-primary 전환 리팩토링 계획

## 1. 문서 상태와 고정 결정

이 문서는 WinBranch의 제품 진입점을 기존 기능 CLI에서 로컬 API로 전환하기 위한
권위 있는 후속 계획이다. 이미 완료된 CLI/application 분리, operation journal,
VirtualBox safe façade와 backend adapter 분리는 다시 수행하지 않는다.

다음 결정은 이 계획의 전제다.

1. 제품은 한 Windows 사용자만 사용하는 개인용으로 한정한다.
2. 제품 기능은 API endpoint로만 제공한다.
3. 기존 `winbranch` 기능 CLI와 호환 alias는 최종 배포물에서 제거한다.
4. 남는 CLI는 API daemon의 설치·기동·상태·진단·종료만 담당한다.
5. 운영 CLI는 state DB, application use-case, orchestrator 또는 VirtualBox를 직접 호출하지 않는다.
6. 첫 API 버전은 loopback 전용이며 원격 bind와 다중 사용자 권한 모델을 지원하지 않는다.
7. VirtualBox는 유일한 provider다. 두 번째 provider가 생기기 전에는 범용 capability 체계나
   provider-neutral DB migration을 만들지 않는다.

최종 배포물은 다음 두 실행 파일로 제한한다.

- `winbranch-api.exe`: API listener, application runtime, operation executor의 소유자
- `winbranchctl.exe`: API 프로세스 운영 전용 CLI

## 2. 목표와 비목표

### 목표

- 모든 프로젝트·VM·snapshot·artifact·payload 기능을 versioned API endpoint로 제공한다.
- mutation을 durable operation으로 접수하고 즉시 operation handle을 반환한다.
- VirtualBox 호출을 하나의 전용 thread와 하나의 daemon process 아래 직렬화한다.
- API 재시도, 프로세스 재시작, graceful shutdown에서 중복 mutation과 operation 유실을 막는다.
- CLI parser, stdout renderer와 interactive cursor를 제품 계약에서 제거한다.
- API handler가 state, orchestrator, hypervisor 또는 VirtualBox adapter를 직접 참조하지 않게 한다.

### 비목표

- 원격 API 공개
- 다중 사용자, tenant, RBAC와 역할별 operation ownership
- 기존 기능 CLI의 API client 형태 호환
- generic `/commands` endpoint
- 두 번째 hypervisor를 위한 선행 추상화
- 기존 durable checkpoint와 VirtualBox evidence 이름의 일괄 변경

## 3. 목표 책임 구조

```text
winbranchctl
  └─ loopback management API client

winbranch-api bootstrap
  ├─ HTTP listener / local principal token
  ├─ configuration / logging / lifecycle
  ├─ API router
  │   ├─ request DTO validation
  │   ├─ application query/submit 호출
  │   └─ HTTP response/error rendering
  └─ application runtime
      ├─ pure-state query service
      ├─ durable submission + idempotency
      └─ bounded serialized control executor
          └─ dedicated OS thread
              └─ orchestrator
                  └─ HypervisorBackend
                      └─ vbox-backend
                          └─ winbranch-vbox safe façade
                              └─ vbox_raw / COM
```

의존성 규칙은 다음과 같다.

- API adapter는 `winbranch-application`만 production dependency로 가진다.
- API server bootstrap만 `winbranch-vbox-backend`를 composition dependency로 가진다.
- `winbranchctl`은 management HTTP client와 serde/CLI runtime만 의존한다.
- `winbranchctl`은 `application`, `domain`, `state`, `orchestrator`, `hypervisor`,
  `vbox-backend`, `winbranch-vbox`를 의존하지 않는다.
- `vbox_raw`와 VirtualBox SDK 객체는 계속 `winbranch-vbox` 밖으로 나오지 않는다.

## 4. 프로세스와 로컬 보안 경계

개인용은 인증이 없는 공개 API를 의미하지 않는다. 첫 버전은 다음 경계를 고정한다.

1. `127.0.0.1` 또는 `::1`에만 bind하고 wildcard/remote bind 설정은 제공하지 않는다.
2. daemon은 state DB를 처음 claim한 동일 Windows SID의 medium-integrity 프로세스로 실행한다.
3. 관리자, LocalSystem 또는 일반 Windows Service security context에서 VirtualBox 제어를 시작하지 않는다.
4. 설치 시 사용자 logon에서 medium-integrity로 시작되는 per-user autostart 방식을 사용한다.
5. 단일 local principal token을 Windows Credential Manager 또는 동일 SID만 읽을 수 있는 저장소에 둔다.
6. 모든 endpoint는 token을 요구하되 역할, tenant와 세분화된 권한은 두지 않는다.
7. CORS는 비활성화하고 예상하지 않은 `Origin` 요청을 거절한다.
8. secret을 포함하는 요청과 응답은 access log/body log에 기록하지 않고 `Cache-Control: no-store`를 적용한다.

이 token은 다중 사용자 권한 모델이 아니라 localhost의 다른 프로세스와 브라우저 기반 요청으로부터
개인용 제어면을 보호하는 단일 principal 경계다.

## 5. API 계약 원칙

### 5.1 공통 규칙

- 모든 제품 endpoint는 `/v1` 아래에 둔다.
- request/response는 endpoint별 serde DTO를 사용한다.
- 내부 `Command` 또는 `ExecutionRequest`를 HTTP schema로 직렬화하지 않는다.
- project와 branch는 path 또는 request body에서 항상 명시한다.
- CLI의 workspace/project/branch cursor fallback은 API에 존재하지 않는다.
- pure-state read는 `200 OK`, 생성 완료 read는 `201 Created`, durable mutation 접수는
  `202 Accepted`와 `OperationHandle`을 반환한다.
- mutation은 `Idempotency-Key`를 필수로 받는다.
- destructive mutation은 먼저 plan endpoint에서 hash와 만료시각을 받고 실행 요청에서
  그 hash를 확인한다.
- 긴 결과, raw output과 파일은 JSON에 직접 싣지 않고 artifact/result reference로 반환한다.
- error envelope는 `code`, `category`, `message`, `retryable`, `safe_state`,
  `operation_id`, `details`, `next_actions`를 안정적으로 제공한다.
- `next_actions`는 CLI 문자열이 아니라 `action_code`와 parameter object로 제공한다.

### 5.2 HTTP 상태 매핑

| 상황 | 상태 |
|---|---:|
| 유효한 state read | 200 |
| 동기 생성 완료 | 201 |
| durable mutation 접수 | 202 |
| 성공했지만 body 없음 | 204 |
| DTO/형식 오류 | 400 |
| local token 누락·불일치 | 401 |
| 리소스 없음 | 404 |
| idempotency 충돌, resource lock, stale plan | 409 |
| precondition 불충족 | 412 |
| 의미 검증 실패 | 422 |
| executor queue 포화 | 429 |
| drain 중 또는 backend 준비 실패 | 503 |

busy와 stale plan을 같은 `409`로 전달하더라도 application error code는 서로 다르게 유지한다.

## 6. Endpoint 표면

아래 표는 endpoint family와 책임을 고정한다. 세부 request field는 각 vertical slice 구현 전에
OpenAPI contract test로 먼저 확정한다.

| 영역 | 대표 endpoint | 계약 |
|---|---|---|
| system | `GET /v1/health/live`, `GET /v1/health/ready`, `GET /v1/system`, `POST /v1/system/doctor` | listener 생존, DB/schema/executor 준비, host 진단 분리 |
| projects | `GET /v1/projects`, `GET /v1/projects/{project}` | cursor 없이 명시적 project 조회 |
| credentials | `PUT /v1/credentials/{id}`, `GET /v1/credentials/{id}` | secret metadata와 set 분리; 평문 secret 미저장 |
| ISO | `POST /v1/isos:register`, `POST /v1/isos:scan`, `GET /v1/isos`, `GET /v1/isos/{id}` | server-local path 정책과 scan 범위 명시 |
| bases | `POST /v1/projects/{p}/bases`, `GET /v1/projects/{p}/bases/{b}`, `POST .../{b}:resume`, `POST .../{b}/destroy-plan`, `POST .../{b}:destroy` | create/resume/destroy를 operation으로 접수 |
| branches | `GET/POST /v1/projects/{p}/branches`, `GET .../{b}`, `POST .../{b}:start`, `:stop`, `:reset`, `:reconcile`, destroy plan/action | branch cursor와 compatibility destroy alias 제거 |
| operations | `GET /v1/operations`, `GET /v1/operations/{id}`, `GET /v1/operations/{id}/events`, `GET /v1/operations/{id}/stream`, `POST .../{id}:cancel`, `:recover`, `:resume` | filterable list, sequence cursor, terminal snapshot, reconnect 보장 |
| KB decisions | `/v1/projects/{p}/kb-candidates`, candidate decision action | persisted candidate identity를 사용 |
| snapshots | `/v1/projects/{p}/branches/{b}/snapshots`와 `:checkout`, `:verify`, `:reconcile`, delete/protection plan/action | live probe와 stored read를 query로 구분 |
| snapshot tests | `/v1/projects/{p}/branches/{b}/snapshot-tests` | disposable operation과 result reference 반환 |
| backups | `/v1/snapshot-backups`와 `:verify`, unbind/delete plan/action | user-selected root와 immutable manifest 유지 |
| artifacts | `/v1/projects/{p}/branches/{b}/artifacts`, `/{id}:verify`, `/{id}:export`, prune plan/action | immutable provenance와 destination 정책 유지 |
| debug | `/v1/projects/{p}/branches/{b}/debug`, `:enable`, `:disable`, `/connection` | host debugger process 제어는 제공하지 않음 |
| agent | `/v1/projects/{p}/branches/{b}/agent`, TCP enable/disable/status, diagnostics | guest control과 optional TCP를 구분 |
| drivers | `/v1/projects/{p}/branches/{b}/drivers`, collect action | signed evidence 계약 유지 |
| exchange | `/v1/projects/{p}/branches/{b}/files:push`, `:pull` | bounded exchange root와 manifest 검증 |
| payloads | `/v1/projects/{p}/branches/{b}/payloads`, `:stage`, `:run`, `:recover`, delete plan/action | exact argv/hash/profile와 bounded output 유지 |
| collect | `POST /v1/projects/{p}/branches/{b}:collect` | immutable artifact operation 반환 |

`credential reveal`은 기본 API 표면에서 제외한다. 반드시 필요한 경우에만 별도 설정으로 활성화되는
`POST /v1/credentials/{id}:reveal` endpoint를 추가하고 `no-store`, body logging 금지와 짧은 응답 수명을
contract test로 고정한다.

### 6.1 기존 최상위 CLI 매핑

| 기존 command | API 또는 제거 결정 |
|---|---|
| `doctor`, `privilege` | system/health endpoint |
| `project list` | projects endpoint |
| `project current`, `project use`, `use`, `current` | 제거; 모든 target 명시 |
| `credential` | credentials endpoint |
| `iso` | ISO endpoint family |
| `base` | bases endpoint family |
| `operation` | operations endpoint family; CLI wait는 polling/SSE로 대체 |
| `kb` | KB decision endpoint family |
| `branch` | branches endpoint family |
| `artifact` | artifacts endpoint family |
| `snapshot` | snapshots/tests/backups endpoint family |
| `agent` | agent endpoint family |
| `status` | project/branch resource GET |
| `debug` | debug endpoint family |
| `driver` | drivers endpoint family |
| `file` | exchange endpoint family |
| `payload` | payloads endpoint family |
| `collect` | branch collect action |
| top-level `destroy` alias | 제거; branch destroy plan/action만 유지 |

### 6.2 파일과 경로 입력

API가 같은 사용자 PC에서 실행되더라도 임의 문자열 경로를 그대로 사용하지 않는다.

- recipe, ISO, payload source, export destination과 backup root는 endpoint별 typed path DTO를 사용한다.
- 상대경로의 기준과 절대경로 허용 여부를 endpoint별로 고정한다.
- canonicalization 후 허용 root, symlink/reparse point, reserved name과 overwrite 정책을 검증한다.
- 대형 ISO와 backup은 불필요한 HTTP upload/download를 강제하지 않고 server-local path를 지원한다.
- VirtualBox용 Windows path 문자열 변환은 orchestrator가 아니라 `vbox-backend`가 담당한다.
- host→guest와 guest→host copy 요청에서 host path와 guest path를 타입으로 구분한다.

## 7. Durable submission과 operation 결과

현재 동기 `Application::execute`를 HTTP handler가 직접 호출하지 않는다. application에 transport-neutral한
다음 포트를 추가한다.

```text
submit(request, idempotency_key) -> OperationHandle
query(request) -> QueryOutcome
operation_snapshot(operation_id) -> OperationSnapshot
operation_events(operation_id, after_sequence, limit) -> ProgressEvent[]
request_cancel(operation_id) -> OperationSnapshot
```

구현 조건은 다음과 같다.

1. operation row, request hash, idempotency mapping과 resource lock을 한 transaction에서 확정한다.
2. idempotency key는 한 state DB 안에서 전역으로 유일하게 취급한다.
3. 같은 key·같은 normalized request hash는 기존 operation handle을 반환한다.
4. 같은 key·다른 hash는 `IDEMPOTENCY_CONFLICT`로 거절한다.
5. operation을 durable하게 만들기 전에는 `202`를 반환하지 않는다.
6. 성공 시 `session.succeed(None)`을 사용하지 않고 redacted/bounded terminal result 또는 receipt reference를 저장한다.
7. secret 평문은 normalized request, operation request, event, result와 log에 저장하지 않는다.
8. terminal result와 마지막 event commit의 순서를 고정해 polling/SSE terminal race를 제거한다.

## 8. 직렬 VirtualBox 제어 실행기

### 8.1 실행 모델

- bounded MPSC queue와 dedicated OS thread 하나를 application runtime이 소유한다.
- `HypervisorBackend`는 worker thread 안에서 생성하고 같은 thread에서 사용·drop한다.
- HTTP async task, generic thread pool 또는 `spawn_blocking` 사이에서 backend object를 이동하지 않는다.
- live VirtualBox probe와 mutation은 모두 이 queue를 사용한다.
- SQLite만 읽는 pure-state query는 별도 connection으로 queue를 우회할 수 있다.
- refresh-and-persist는 mutation과 동일하게 queue를 사용한다.
- queue capacity, enqueue timeout, operation deadline, drain deadline을 configuration으로 제한한다.

### 8.2 단일 control-plane 소유권

기존 process-local `CLIENT_LOCK`만으로 CLI/API 프로세스 동시 제어를 막을 수 없으므로 다음을 추가한다.

1. daemon 시작 시 동일 SID 범위의 Windows named mutex를 획득한다.
2. state DB에 daemon epoch와 worker lease를 기록한다.
3. 두 번째 daemon과 legacy CLI mutation 진입을 거절한다.
4. worker panic/exit 시 readiness를 내리고 신규 mutation을 차단한다.
5. daemon PID가 살아 있어도 worker epoch가 사라진 operation을 startup/recovery에서 판별한다.
6. 종료 시 admission 차단 → readiness false → queue drain → active operation safe checkpoint → lease 해제 순서를 지킨다.

### 8.3 façade 경계 보완

API 전환과 함께 실제 경계 누수만 수정한다.

- `host_path_for_vbox`를 orchestrator에서 제거하고 adapter에서 경로를 정규화한다.
- 신규 business logic은 `device_type`, `medium_type`, `session_state_code` 같은 provider raw 숫자를 사용하지 않는다.
- semantic enum/boolean을 공통 DTO의 판단 기준으로 사용한다.
- raw 값은 기존 evidence 역직렬화와 adapter 진단용으로만 유지한다.
- backend 이름은 `HostEnvironment`에서 얻고 orchestrator에 새 하드코딩을 추가하지 않는다.

기존 `vbox_name_at_create`, `_vbox_requested` checkpoint, `.vbox` backup evidence는 호환성 계약이므로
이 계획에서 migration하지 않는다.

## 9. 운영 전용 CLI

최종 `winbranchctl`의 허용 명령은 다음으로 제한한다.

```text
winbranchctl install
winbranchctl uninstall
winbranchctl start
winbranchctl stop [--drain-timeout]
winbranchctl restart
winbranchctl status
winbranchctl health
winbranchctl version
winbranchctl config check
winbranchctl logs [--follow]
```

책임 규칙은 다음과 같다.

- `status`, `health`, `stop`은 management endpoint를 호출한다.
- `install`, `uninstall`, `start`는 per-user autostart/process lifecycle만 다룬다.
- `config check`는 daemon configuration schema와 filesystem 접근 가능성만 검증한다.
- `logs`는 daemon이 공개한 log 위치 또는 management stream만 사용한다.
- DB migration은 daemon startup이 소유하며 CLI가 SQL을 직접 실행하지 않는다.
- operation list/cancel, project, base, branch, snapshot, credential, payload 기능은 제공하지 않는다.
- generic `request`, `command`, `exec` 또는 기존 CLI passthrough를 제공하지 않는다.

운영 endpoint는 `/admin/v1`에 분리한다.

| Endpoint | 용도 |
|---|---|
| `GET /admin/v1/status` | PID, version, uptime, queue, active operation 요약 |
| `GET /admin/v1/health` | DB, schema, executor, lease readiness |
| `POST /admin/v1/drain` | 신규 admission 차단과 graceful drain 시작 |
| `POST /admin/v1/shutdown` | drain 후 프로세스 종료 |
| `GET /admin/v1/logs` | bounded recent structured log 또는 log 위치 |

## 10. 구현 단계

### 단계 0. 계약 동결과 legacy CLI freeze

1. 기존 기능 CLI에 신규 command를 추가하지 않는다.
2. 현재 command family와 application use-case의 endpoint inventory를 확정한다.
3. `/v1` error envelope, operation handle, event cursor, idempotency와 plan confirmation schema를 먼저 테스트로 고정한다.
4. legacy CLI는 전환 기간 테스트 fixture로만 유지하고 최종 호환성을 약속하지 않는다.

종료 조건:

- 모든 기존 기능 command가 endpoint inventory의 한 항목 또는 명시적 제거 항목에 매핑된다.
- generic command endpoint가 OpenAPI에 없다.

### 단계 1. daemon runtime 기반

1. serialized control executor를 구현한다.
2. durable idempotency mapping과 bounded terminal result를 구현한다.
3. daemon epoch, worker lease, named mutex와 graceful drain을 구현한다.
4. per-user medium-integrity startup 검증을 구현한다.
5. VirtualBox path와 raw-code 경계 누수를 보완한다.

종료 조건:

- 동시에 제출한 mutation이 한 worker에서 결정적 순서로 실행된다.
- queue 포화, worker crash, daemon restart와 drain이 안정된 operation 상태를 남긴다.
- API handler 없이 application runtime test만으로 모든 조건을 검증할 수 있다.

### 단계 2. API 골격과 read surface

1. API crate와 server binary를 추가한다.
2. local token, loopback bind, request limit, timeout, redaction middleware를 추가한다.
3. health, system, project, stored ISO, base/branch status, operation snapshot/event endpoint를 구현한다.
4. OpenAPI snapshot과 endpoint contract test를 추가한다.

종료 조건:

- read endpoint가 CLI parser/stdout을 거치지 않는다.
- API crate가 internal state/orchestrator/hypervisor/VBox crate에 의존하지 않는다.
- operation event polling과 SSE reconnect가 같은 sequence 계약을 따른다.

### 단계 3. 핵심 mutation vertical slice

다음 순서로 하나의 family를 request DTO → application mapping → executor → operation → API result까지
수직 완성한 뒤 다음 family로 이동한다.

1. ISO register/scan과 credential set
2. base create/resume/destroy
3. branch create/start/stop/reset/reconcile/destroy
4. snapshot create/checkout/verify/reconcile/delete/protection
5. operation cancel/recover/resume

종료 조건:

- 각 mutation은 `202`, durable operation과 idempotency replay를 제공한다.
- destructive mutation은 fresh plan hash 없이는 실행되지 않는다.
- 실제 VirtualBox fixture test는 project-owned 전용 VM에서만 실행된다.

### 단계 4. 증거·도구 기능 endpoint

1. snapshot test/backup
2. artifact verify/export/prune와 collect
3. debug/agent/driver
4. file exchange
5. payload stage/run/recover/delete
6. KB decision

종료 조건:

- path 입력은 endpoint별 정책과 adapter 경계를 지킨다.
- raw output과 대형 결과가 bounded result 또는 artifact reference로 반환된다.
- secret canary가 request/event/result/log 어디에도 남지 않는다.

### 단계 5. 운영 CLI 교체

1. `winbranchctl`을 새 운영 전용 crate로 만든다.
2. install/start/stop/status/health/config/logs만 구현한다.
3. application과 VirtualBox 관련 crate dependency가 없음을 architecture test로 고정한다.
4. daemon이 꺼진 상태와 손상된 configuration의 오류를 운영자가 이해할 수 있게 렌더링한다.

종료 조건:

- `winbranchctl --help`에 제품 domain command가 하나도 없다.
- CLI를 실행해도 state DB 또는 VirtualBox client가 열리지 않는다.

### 단계 6. 기존 CLI 제거와 packaging 전환

1. endpoint parity matrix를 완료한다.
2. `crates/cli/src/args.rs`, 기능 output renderer와 progress UI를 제거한다.
3. application의 `cli` feature와 Clap derive를 제거한다.
4. 기존 `winbranch.exe` binary와 compatibility alias를 workspace/package에서 제거한다.
5. LocalSystem service 경로를 사용하지 않으므로 불필요한 `windows-service` dependency를 제거한다.
6. 문서의 모든 제품 workflow를 HTTP/OpenAPI 기준으로 변경한다.
7. 설치 패키지에는 `winbranch-api.exe`와 `winbranchctl.exe`만 포함한다.

종료 조건:

- production dependency graph에 기존 기능 CLI가 없다.
- 문서와 test fixture에 제품 기능용 `winbranch ...` 예제가 남아 있지 않다.
- API를 우회해 application mutation을 호출하는 shipped executable이 없다.

## 11. 예상 파일/크레이트 변화

| 현재 | 목표 |
|---|---|
| `crates/cli` | 전환 완료 후 제거 |
| `crates/application::Command`의 Clap derive | 제거; 내부 use-case 표현으로만 유지 |
| 신규 `crates/api` | versioned DTO, router, middleware, HTTP rendering |
| 신규 `crates/server` | `winbranch-api` bootstrap과 concrete backend composition |
| 신규 `crates/admin-cli` | `winbranchctl` 운영 명령과 management API client |
| `crates/application` | query/submit/operation port, executor, idempotency, daemon lease |
| `crates/vbox-backend` | provider path normalization과 semantic DTO mapping |
| workspace `windows-service` dependency | per-user autostart 구현이 확정되면 제거 |

초기부터 세분화된 `api-contract`, `api-client`, `service-core` crate를 추가하지 않는다. 실제 순환 의존이나
독립 배포 필요가 확인될 때만 가장 작은 경계를 추출한다.

## 12. 검증 게이트

각 단계는 다음 정적 gate를 통과해야 한다.

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
git diff --check
```

추가 architecture gate:

- API adapter가 application 외 내부 product crate에 의존하지 않는다.
- admin CLI가 application/domain/state/orchestrator/hypervisor/VBox crate에 의존하지 않는다.
- server bootstrap 외에는 production dependency로 `vbox-backend`를 갖지 않는다.
- `vbox_raw`는 `winbranch-vbox`만 의존한다.
- orchestrator/application에 `winbranch_vbox`, HRESULT/COM type과 provider path helper가 없다.
- shipped binary 중 API를 우회해 product mutation을 실행하는 binary가 없다.

필수 통합 test:

- 같은 idempotency key의 process restart replay
- 같은 key·다른 body conflict
- queue saturation과 drain 중 admission 거절
- worker panic과 daemon epoch recovery
- terminal result/event commit race
- polling/SSE reconnect의 누락·중복 방지
- destructive plan stale/changed-target 거절
- path traversal, reparse point와 overwrite 거절
- secret canary request/event/result/log 검사
- loopback 외 bind 거절과 CORS/Origin 거절
- 실제 process kill 뒤 operation/lock 복구

실제 VirtualBox test는 전용 project-owned VM과 scratch/backup root에서만 실행한다. 기존 사용자 VM,
snapshot, media, backup과 VirtualBox 설치 상태는 자동 변경하거나 정리하지 않는다.

## 13. 최종 완료 조건

다음 조건을 모두 만족해야 API-primary 전환이 완료된다.

1. 모든 유지 기능이 `/v1` endpoint와 OpenAPI contract를 가진다.
2. 모든 mutation이 API에서만 durable submission된다.
3. VirtualBox backend는 한 daemon의 한 worker thread에서만 생성·사용·drop된다.
4. CLI와 두 번째 daemon이 control-plane을 우회할 수 없다.
5. `winbranchctl`은 운영 기능만 제공하고 product domain을 알지 못한다.
6. legacy 기능 CLI, Clap application feature와 stdout presentation 계약이 제거된다.
7. restart, retry, drain, cancel과 recovery test가 operation/evidence 불변식을 유지한다.
8. packaging과 사용자 문서가 `winbranch-api` + `winbranchctl`만 안내한다.
