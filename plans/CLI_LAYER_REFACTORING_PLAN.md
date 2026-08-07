# WinBranch CLI 계층 분리 리팩토링 구현 계획

기준일: 2026-08-07

상태: 구현 및 release gate 검증 완료

대상: `crates/cli`, 신규 `crates/application` 및 관련 contract test

후속 가능 범위: 로컬 HTTP/JSON API adapter

## 1. 요약

현재 `crates/cli/src/main.rs`는 CLI parser와 renderer뿐 아니라 다음 애플리케이션 책임을 함께 가진다.

- project/branch 대상 선택과 explicit-mode 정책
- read semantics와 privilege requirement 판정
- tracked operation 이름, request, resource key와 cancellability 계산
- operation session 시작·종료·실패·취소·복구
- `NativeOrchestrator` 생성과 전체 command dispatch
- plan/confirm 검증
- machine error code, category, safe state와 next action 생성
- terminal/JSON/JSONL 출력과 locale 처리

이 구조는 한 번 실행되고 종료되는 CLI 프로세스에서는 동작하지만, 다른 transport가 같은 기능을 안전하게 재사용하기 어렵다. 특히 출력과 대상 정보가 process-global state이고, application policy가 private CLI enum 및 renderer에 묶여 있다.

이번 리팩토링의 목표는 CLI 동작을 바꾸는 것이 아니라 다음 dependency direction을 만드는 것이다.

```text
winbranch-cli
├── Clap parse와 CLI compatibility
├── terminal/JSON/JSONL renderer
├── Ctrl+C와 process exit code
└── winbranch-application 호출
    ├── request-scoped execution context
    ├── target/read/privilege/tracking policy
    ├── operation lifecycle
    ├── command dispatch
    └── structured outcome/error
        ├── winbranch-orchestrator
        ├── winbranch-state
        ├── winbranch-domain
        └── winbranch-hypervisor
```

리팩토링 완료 후에도 `winbranch` binary의 명령, 기본값, stdout/stderr, exit code, operation 이름, resource lock, plan hash와 state mutation 순서는 유지한다.

## 2. 목표

### 2.1 기능 목표

1. transport-neutral `winbranch-application` crate를 추가한다.
2. 모든 공개 CLI command를 application command로 변환할 수 있게 한다.
3. application 실행 결과를 출력 이전의 structured outcome으로 반환한다.
4. application 오류를 machine code 중심의 structured error로 반환한다.
5. target selection, read semantics, operation ID를 요청별 결과에 포함한다.
6. operation 생성과 resource lock 시점을 현재와 동일하게 유지한다.
7. VirtualBox client가 생성·사용·drop되는 스레드를 바꾸지 않는다.
8. CLI의 human/verbose/JSON/JSONL/locale contract를 그대로 보존한다.
9. 후속 API adapter가 CLI parser, stdout 또는 subprocess를 거치지 않고 application crate를 호출할 수 있게 한다.

### 2.2 구조 목표

- `crates/cli/src/main.rs`는 process bootstrap과 최종 exit 처리만 담당한다.
- CLI crate의 Clap type에는 application 실행 로직을 두지 않는다.
- application crate는 `clap`, `rpassword`, terminal detection, stdout/stderr와 process exit에 의존하지 않는다.
- CLI crate는 `NativeOrchestrator` 메서드를 직접 dispatch하지 않는다.
- application crate는 VirtualBox 구현 crate에 직접 의존하지 않고 backend factory를 주입받는다.
- request별 target, locale, read semantics와 operation ID를 전역 변수에 저장하지 않는다.

### 2.3 비목표

이번 계획에는 다음을 포함하지 않는다.

- HTTP server와 endpoint 구현
- 새로운 인증·인가 체계
- SQLite schema 변경
- operation queue 또는 daemon worker lease
- CLI command 이름·인수·기본값 변경
- cursor 기능 제거
- plan hash algorithm 변경
- VirtualBox backend의 async화 또는 `Send`/`Sync`화
- guest agent protocol 변경
- 기존 plaintext credential 저장 정책 변경
- human output 문구의 전면 재작성

API 전환에 필요한 actor ownership, idempotency key, host path sandbox와 daemon recovery는 application 계층 분리 완료 후 별도 계획으로 수행한다.

## 3. 보존해야 하는 계약

### 3.1 실행 계약

- VirtualBox 제어 command는 동일 Windows user SID와 Medium-integrity process에서 실행한다.
- privilege 검사는 state DB나 backend side effect보다 먼저 수행한다.
- tracked mutation은 side effect 전에 operation row와 resource lock을 한 transaction에서 생성한다.
- operation session이 명시적으로 성공·실패·중단되지 않고 종료되면 `INTERRUPTED` evidence를 남긴다.
- cancellable operation의 heartbeat와 cancel checkpoint 동작을 보존한다.
- `NativeOrchestrator::active_operation_id`는 tracked operation 동안에만 설정한다.

### 3.2 대상 선택 계약

- `--explicit`은 project/branch cursor fallback을 금지한다.
- explicit command의 project/branch 누락은 DB 또는 backend를 열기 전에 거부한다.
- convenience mode의 workspace project cursor, unique project, project branch cursor 우선순위를 유지한다.
- resource ID에서 project/branch를 해석하는 operation, artifact, backup과 test-recovery command의 예외 규칙을 유지한다.
- 성공과 오류 모두 실제 선택 source를 포함한다.

### 3.3 출력 계약

- `--json` 성공과 오류는 stdout에 JSON value 하나만 출력한다.
- JSON error 시 stderr는 비어 있어야 한다.
- JSONL progress는 stderr, final JSON은 stdout에 둔다.
- machine code와 JSON field는 locale과 무관하게 English로 유지한다.
- human error는 stderr에 출력한다.
- 기존 exit category를 유지한다.

### 3.4 안전 계약

- destructive/overwrite command의 dry-run과 fresh plan confirmation을 유지한다.
- cursor fallback이 금지된 payload command의 exact target 요구를 유지한다.
- secret은 progress와 일반 log에 포함하지 않는다.
- `credential reveal`과 `debug connection --show-credential`의 disclosure gate를 약화하지 않는다.
- CLI 계층 분리 과정에서 ownership, materialization, snapshot cold gate 또는 artifact 보존 정책을 변경하지 않는다.

## 4. 목표 crate와 모듈 구조

### 4.1 신규 `crates/application`

예상 구조:

```text
crates/application/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── command/
    │   ├── mod.rs
    │   ├── project.rs
    │   ├── credential.rs
    │   ├── iso.rs
    │   ├── base.rs
    │   ├── operation.rs
    │   ├── kb.rs
    │   ├── branch.rs
    │   ├── artifact.rs
    │   ├── snapshot.rs
    │   ├── agent.rs
    │   ├── debug.rs
    │   ├── driver.rs
    │   ├── file.rs
    │   └── payload.rs
    ├── context.rs
    ├── target.rs
    ├── semantics.rs
    ├── privilege.rs
    ├── tracking.rs
    ├── execution.rs
    ├── operation_control.rs
    ├── error.rs
    ├── outcome.rs
    └── platform.rs
```

초기 구현에서 파일을 지나치게 세분화할 필요는 없다. 다만 `command`, `execution`, `tracking`, `error`, `outcome` 경계는 처음부터 분리한다.

### 4.2 정리된 `crates/cli`

예상 구조:

```text
crates/cli/src/
├── main.rs
├── args/
│   ├── mod.rs
│   └── command family modules
├── convert.rs
├── output/
│   ├── mod.rs
│   ├── human.rs
│   ├── snapshot.rs
│   ├── error.rs
│   └── locale.rs
├── progress.rs
├── cancel.rs
└── secret.rs
```

`main.rs`는 다음 순서만 조정한다.

1. raw argument에서 JSON/locale parse-error mode를 식별
2. Clap parse
3. CLI argument를 application request로 변환
4. host worker thread에서 application 실행
5. observer를 통해 Ctrl+C/progress adapter 연결
6. structured outcome/error를 렌더링
7. exit code 반환

### 4.3 dependency direction

신규 workspace dependency:

```text
winbranch-cli
└── winbranch-application
    ├── winbranch-domain
    ├── winbranch-hypervisor
    ├── winbranch-orchestrator
    └── winbranch-state
```

`winbranch-application`은 `winbranch-vbox-backend`를 알지 않는다. CLI bootstrap이 다음과 같은 runtime dependency를 주입한다.

```rust
ApplicationRuntime {
    backend_factory: winbranch_vbox_backend::connect_default_backend,
    // workspace, state path와 host execution environment
}
```

이 구조는 후속 API process도 같은 backend factory를 자신의 execution worker에서 주입할 수 있게 한다.

## 5. 핵심 application 계약

아래 type 이름은 구현 중 조정할 수 있지만 책임 경계는 유지한다.

### 5.1 요청

```rust
pub struct ExecutionRequest {
    pub command: AppCommand,
    pub selection: RequestedTarget,
    pub explicit: bool,
    pub host_memory_reserve_mb: Option<u64>,
    pub secret_disclosure: SecretDisclosureAuthorization,
}
```

원칙:

- `AppCommand`에는 Clap attribute를 두지 않는다.
- path argument는 application에서 사용할 수 있는 resolved `PathBuf`로 받는다.
- locale, JSON과 verbose는 실행 의미가 아니라 renderer 관심사이므로 command에서 제외한다.
- secret disclosure는 boolean CLI flag를 그대로 전달하지 않고 adapter가 승인한 capability로 전달한다.
- API는 후속 단계에서 upload/artifact handle을 안전한 server path로 해석한 뒤 같은 command를 만들 수 있다.

### 5.2 runtime context

```rust
pub struct ApplicationRuntime {
    pub workspace: PathBuf,
    pub state_path: PathBuf,
    pub backend_factory: BackendFactory,
    pub execution_environment: Box<dyn ExecutionEnvironment>,
}
```

`ExecutionEnvironment`는 최소한 다음 기능을 제공한다.

- 현재 username과 user SID
- integrity level/RID와 elevation 여부
- 현재 process ID와 creation time
- owner PID/creation time probe

Windows 구현은 현재 CLI의 `whoami.exe`, `OpenProcess`와 `GetProcessTimes` 동작을 이동한다. 테스트에서는 fake environment를 주입한다.

### 5.3 결과

```rust
pub struct CommandOutcome {
    pub payload: serde_json::Value,
    pub target: Option<TargetSelection>,
    pub read_semantics: ReadSemantics,
    pub operation_id: Option<String>,
}
```

`payload`에는 renderer용 `target_selection`과 `output_context`를 미리 삽입하지 않는다. CLI output adapter가 `CommandOutcome`을 현재 JSON shape으로 변환한다.

장기적으로 orchestrator의 `Value` 반환을 typed DTO로 바꾸는 작업은 별도 리팩토링으로 둔다. 이번 단계에서는 serialization drift를 줄이기 위해 기존 payload를 그대로 보존한다.

### 5.4 오류

```rust
pub struct AppError {
    pub code: String,
    pub category: ErrorCategory,
    pub technical_message: String,
    pub retryable: bool,
    pub safe_state: SafeState,
    pub operation_id: Option<String>,
    pub target: Option<TargetSelection>,
    pub details: BTreeMap<String, String>,
    pub next_actions: Vec<NextAction>,
    pub source: Option<anyhow::Error>,
}
```

`AppError`는 출력하지 않고 정보를 반환한다. CLI가 다음을 추가한다.

- locale별 `message`
- `message_key`
- 현재 JSON envelope
- human error renderer
- exit code

오류 전환은 두 단계로 수행한다.

1. 먼저 현재 `machine_error_code`, `error_catalog`, details와 next-action 생성기를 application crate로 그대로 이동하여 behavior를 보존한다.
2. contract가 고정된 뒤 command family별로 string parsing을 typed constructor로 치환한다.

한 PR에서 전체 orchestrator error를 typed error로 바꾸지 않는다.

### 5.5 실행 observer

CLI progress relay는 operation ID가 생성된 직후 시작되어야 한다. application이 stderr를 직접 사용하지 않도록 observer를 둔다.

```rust
pub trait ExecutionObserver {
    fn operation_started(&self, operation: &OperationRecord);
    fn operation_finished(&self, operation_id: &str);
}
```

요구 사항:

- observer failure가 operation의 domain result를 덮어쓰지 않게 정책을 명시한다.
- CLI observer는 state DB polling relay와 Ctrl+C cancel relay를 시작한다.
- no-op observer를 기본 제공한다.
- observer payload에 secret 또는 raw request body를 전달하지 않는다.
- operation이 없는 pure read에서는 호출하지 않는다.

## 6. 기존 코드 이동 지도

| 현재 책임 | 현재 위치 | 목표 위치 |
|---|---|---|
| Clap root/command enum | `main.rs` 66 이후 | `cli::args` |
| process bootstrap/parse error/exit | `main.rs::main`, `run` 전반부 | `cli::main` |
| target selection | `resolve_project`, `configure_target_selection`, `command_branch_selection` | `application::target` |
| explicit target validation | `enforce_explicit_*` | `application::target` |
| read semantics | `command_read_semantics` | `application::semantics` |
| VirtualBox command classification | `command_uses_virtualbox` | `application::privilege` |
| privilege/context 검증 | `detect_host_process_context`, `enforce_privilege_boundary` | `application::platform`, `application::privilege` |
| tracked operation spec | `tracked_operation_spec` 및 helper | `application::tracking` |
| operation session lifecycle | `run` 1372 이후와 2422 이후 | `application::execution` |
| command dispatch | `run`의 command match | `application::execution` 및 command family |
| operation show/watch/cancel/recover/resume | CLI helper | `application::operation_control` |
| plan verification/file evidence helper | CLI helper | 해당 application command module |
| machine error catalog | CLI error helper | `application::error` |
| localized message | `localized_error_message` | `cli::output::locale` |
| JSON/human/snapshot renderer | `print*`, `human_summary` | `cli::output` |
| progress redaction/render | `emit_progress`, `redact_progress_value` | redaction은 application 공용 helper, 출력은 `cli::progress` |
| Ctrl+C handler | `CtrlCCancelRelay`, console handler | `cli::cancel` |
| secret terminal gate | `ensure_secret_output_allowed` | `cli::secret` + application capability 검사 |

## 7. 단계별 구현 계획

각 단계는 독립적으로 build/test 가능해야 한다. 이동과 동작 변경을 같은 단계에서 섞지 않는다.

### 단계 0 — Characterization baseline

목적: 리팩토링 전 현재 계약을 실행 가능한 기준으로 고정한다.

작업:

1. 전체 public command를 command family/variant/option/effect로 정리한 test matrix를 만든다.
2. 다음 success JSON field의 golden 또는 structural assertion을 보강한다.
   - `target_selection`
   - `output_context`
   - operation ID와 receipt
   - dry-run plan과 `plan_hash`
3. 다음 오류 category별 binary contract를 보강한다.
   - usage
   - precondition
   - busy
   - user-action
   - transient
   - invariant
4. JSON error stdout/stderr와 human error stderr contract를 고정한다.
5. progress JSONL의 schema, 순서, redaction과 final stream 분리를 고정한다.
6. hidden compatibility alias와 locale `ko` parse/error contract를 포함한다.
7. tracked command별 operation 이름, resource key와 cancellability snapshot test를 만든다.

완료 기준:

- 모든 공개 variant가 matrix에 존재한다.
- 기존 185개 test와 신규 characterization test가 통과한다.
- test fixture가 실제 VirtualBox 없이 target/tracking/error policy를 검증할 수 있다.

### 단계 1 — Application crate skeleton과 공용 type

목적: 동작 이동 전에 dependency boundary를 만든다.

작업:

1. workspace에 `crates/application`을 추가한다.
2. `AppCommand`, `ExecutionRequest`, `CommandOutcome`, `ReadSemantics`, `TargetSelection`과 `AppError` type을 정의한다.
3. backend factory와 execution environment injection type을 정의한다.
4. CLI Clap type에서 `AppCommand`로의 exhaustive conversion을 추가한다.
5. 아직 기존 dispatch를 사용하되 conversion test로 모든 variant를 고정한다.

완료 기준:

- application crate가 `clap`, `rpassword`, `winbranch-vbox-backend`에 의존하지 않는다.
- 모든 Clap command variant가 하나의 application command로 변환된다.
- 변환에서 cursor resolution, DB open 또는 backend 연결을 수행하지 않는다.
- 기존 CLI 출력이 byte 또는 structural contract상 변하지 않는다.

### 단계 2 — 순수 policy 추출

목적: side effect가 없는 분류와 대상 정책을 먼저 이동한다.

이동 순서:

1. `ReadSemantics`
2. command의 project 필요 여부
3. branch selection descriptor
4. explicit project/branch validation
5. payload explicit-intent validation
6. VirtualBox 사용 여부와 privilege requirement
7. syntactic target selection

주의:

- `AppCommand`를 기준으로 exhaustive match한다.
- CLI enum과 application enum에 별도 policy match를 중복 유지하지 않는다.
- read semantics는 문자열 대신 enum으로 저장하고 renderer에서 기존 문자열로 직렬화한다.

완료 기준:

- CLI에는 command effect/privilege 분류 match가 남지 않는다.
- 모든 분류는 기존 table 및 `docs/USAGE.md`와 일치한다.
- DB가 없어도 explicit target 오류가 동일 code로 발생한다.

### 단계 3 — resolved target와 host execution context 추출

목적: DB가 필요한 target resolution과 Windows identity 검사를 application 책임으로 이동한다.

작업:

1. `ExecutionEnvironment` trait와 Windows 구현을 추가한다.
2. host process context, owner process probe와 privilege boundary를 이동한다.
3. workspace/state path resolution을 runtime bootstrap과 application 실행 사이에서 명확히 나눈다.
4. `StateStore::open` 후 project/cursor resolution을 application으로 이동한다.
5. `ResolvedExecutionContext`에 resolved project/branch와 source를 저장한다.
6. host execution context claim 시점과 기존 오류를 보존한다.

완료 기준:

- fake execution environment로 Medium/high/System identity test가 가능하다.
- application 결과와 오류가 request-local target을 가진다.
- static `TARGET_SELECTION`, `READ_SEMANTICS`, `OUTPUT_LOCALE`에 application 실행이 의존하지 않는다.

### 단계 4 — tracked operation policy 추출

목적: side effect 직전 operation/lock 계약을 application 계층에 고정한다.

작업:

1. `TrackedOperationSpec`과 helper를 이동한다.
2. command family별 operation name/request/resource key/cancellability test를 application crate로 옮긴다.
3. plan-only와 pure-read command가 operation을 생성하지 않는 조건을 고정한다.
4. branch/base/instance/VM UUID에 따른 동적 resource key 조회를 보존한다.
5. request payload에서 secret이 operation journal에 들어가지 않는지 canary test를 추가한다.

완료 기준:

- CLI에는 operation 이름 또는 resource-key 생성 코드가 없다.
- 같은 command/state fixture에서 이전과 같은 spec을 생성한다.
- resource key 정렬·dedup과 atomic acquire는 `StateStore` 기존 구현을 그대로 사용한다.

### 단계 5 — Application execution runner 추출

목적: operation session과 orchestrator lifecycle을 renderer에서 분리한다.

작업 순서:

1. `Application::execute(request, observer)` entry point를 추가한다.
2. 다음 lifecycle을 그대로 이동한다.
   - privilege/target preflight
   - store open
   - `NativeOrchestrator` 생성
   - tracked spec 계산
   - operation session 시작
   - active operation ID 설정
   - observer notification
   - command dispatch
   - active operation clear
   - session success/fail/interrupt
3. `CtrlCCancelRelay`와 progress relay는 observer를 통해 CLI에 남긴다.
4. application은 `CommandOutcome` 또는 `AppError`만 반환한다.
5. panic/unwind 시 `OperationSession::drop` behavior를 회귀 검증한다.

수명주기 제약:

- `OperationSession`이 `orchestrator.store()`를 borrow하는 현재 구조를 존중한다.
- observer relay보다 operation session이 먼저 존재해야 한다.
- relay stop, active operation clear와 session terminalization 순서를 test한다.
- VirtualBox backend object는 application worker thread 안에서 생성·drop한다.

완료 기준:

- CLI의 main path가 orchestrator/store method를 직접 호출하지 않는다.
- tracked success/failure/cancel의 DB row와 lock 결과가 이전과 동일하다.
- CLI worker의 16 MiB stack과 같은 host thread 실행 모델을 유지한다.

### 단계 6 — Command dispatch family 분리

목적: 하나의 거대한 match를 검토 가능한 family 단위로 나눈다.

권장 순서:

1. pure state read: project, operation show/list/watch, history
2. credential과 ISO
3. KB와 artifact
4. branch lifecycle
5. snapshot view와 mutation
6. agent/debug/driver/file
7. payload
8. base create/resume/destroy

family handler 예:

```rust
fn execute_snapshot(
    ctx: &ExecutionContext<'_>,
    command: SnapshotCommand,
) -> Result<serde_json::Value, AppError>;
```

원칙:

- family handler는 출력하지 않는다.
- family handler는 target을 다시 자동 선택하지 않는다.
- operation session을 family 내부에서 중복 생성하지 않는다.
- destructive plan verification helper는 해당 family에 둔다.
- 반환 payload shape는 기존 orchestrator serialization을 유지한다.

완료 기준:

- top-level execution match는 family routing만 담당한다.
- CLI source에 orchestrator dispatch match가 없다.
- family별 unit test와 기존 orchestrator test가 통과한다.

### 단계 7 — Error와 next-action 경계 이동

목적: transport가 error text parsing과 CLI command 문자열 조립에 의존하지 않게 한다.

작업:

1. 현재 error code extraction/catalog를 application으로 이동한다.
2. `ErrorCategory`, `SafeState`, retryable을 enum/field로 구조화한다.
3. `next_actions`를 최소한 다음 구조로 표현한다.

```rust
pub struct NextAction {
    pub action: String,
    pub command_hint: Option<CommandHint>,
}
```

4. CLI renderer는 `CommandHint`를 현재 `winbranch ...` text로 변환한다.
5. application 결과에서는 locale message를 만들지 않는다.
6. command family를 하나씩 typed error constructor로 전환한다.
7. `anyhow` context chain의 technical message는 보존한다.

완료 기준:

- application caller는 error message token을 parsing하지 않아도 category를 판단할 수 있다.
- 기존 code/category/retryable/safe_state/exit 결과가 변하지 않는다.
- locale 차이가 machine field에 영향을 주지 않는다.

### 단계 8 — CLI renderer와 process-global state 제거

목적: CLI를 완전한 request-local adapter로 만든다.

작업:

1. `JSON_OUTPUT`, `VERBOSE_OUTPUT`, `JSONL_EVENTS`를 `CliOutputMode` 값으로 교체한다.
2. `TARGET_SELECTION`, `ERROR_OPERATION_ID`, `READ_SEMANTICS`, `OUTPUT_LOCALE`를 outcome/error field로 교체한다.
3. `print`, snapshot renderer와 human summary가 `&CliRenderContext`를 받게 한다.
4. parse 이전 오류를 위해 raw argument에서 필요한 최소 output hint만 유지한다.
5. Ctrl+C count는 한 CLI invocation의 process signal state이므로 CLI 내부 static으로 남길 수 있지만 application에서 참조하지 않게 한다.
6. secret disclosure authorization을 terminal 상태와 `--allow-redirect`에서 생성한다.

완료 기준:

- application crate와 renderer가 process-global request state를 사용하지 않는다.
- 서로 다른 locale/target/output mode의 두 execution을 같은 process test에서 교차 실행해도 값이 섞이지 않는다.
- `main.rs`에는 domain command match와 human rendering 로직이 없다.

### 단계 9 — 정리, 문서와 API 준비 gate

작업:

1. 사용되지 않는 CLI helper와 compatibility duplicate를 제거한다.
2. crate dependency와 public API 문서를 추가한다.
3. `docs/IMPLEMENTATION.md`의 계층 표를 갱신한다.
4. `docs/TESTING.md`에 application/CLI parity gate를 추가한다.
5. release bundle의 implementation 문서 생성 절차를 갱신한다.
6. API adapter가 사용할 수 있는 최소 public surface를 검토한다.
7. application public API 이외의 helper는 `pub(crate)`로 제한한다.

완료 기준:

- CLI contract와 문서 command example test가 모두 통과한다.
- API proof test가 Clap type이나 stdout 없이 application의 pure read command 하나를 호출할 수 있다.
- 실제 HTTP dependency는 아직 추가하지 않는다.

## 8. 테스트 전략

### 8.1 Unit test

application crate:

- 모든 `AppCommand`의 read semantics
- project requirement와 branch selection
- privilege requirement
- explicit target validation
- target source resolution
- tracked operation spec
- error catalog와 typed mapping
- secret redaction
- plan hash mismatch

CLI crate:

- Clap → `AppCommand` exhaustive conversion
- output mode와 raw parse-error hint
- `CommandOutcome` → 기존 JSON shape
- localized human/error rendering
- JSONL progress rendering
- terminal disclosure gate

### 8.2 Integration test

- temp SQLite DB에서 application command 직접 실행
- fake backend와 fake execution environment 사용
- success/failure/cancel operation terminalization
- resource lock 충돌과 해제
- observer start/finish 호출 순서
- 두 독립 execution context 간 target/locale/operation 격리
- operation session drop과 stale evidence

### 8.3 Binary contract test

기존 `crates/cli/tests/binary_contract.rs`를 확장해 다음을 검증한다.

- stdout/stderr 분리
- exit code
- success/error schema
- locale
- help/version
- hidden alias
- `--explicit` 위치와 global option 위치
- dry-run에 operation이 생기지 않는 command
- mutation의 operation ID와 final receipt

### 8.4 Live/release gate

리팩토링은 VirtualBox behavior 변경이 아니지만 다음 기존 gate를 그대로 수행한다.

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked --offline --jobs 1
cargo test --workspace --all-targets --locked --offline --jobs 1
cargo test --release --workspace --all-targets --locked --offline --jobs 1
cargo test --workspace --doc --locked --offline --jobs 1
cargo clippy --workspace --all-targets --all-features --locked --offline --jobs 1 -- -D warnings
cargo build --release --workspace --locked --offline --jobs 1
```

최종 단계에서는 기존 실제 환경 acceptance 중 최소 다음을 반복한다.

- `doctor`
- explicit project/branch `status`
- stored/live snapshot view
- operation list/show/watch
- plan-only destructive command
- cancellable operation 하나의 cancel/checkpoint/receipt
- VirtualBox backend connect/drop와 동일 user Medium-integrity 확인

실제 destructive confirm은 별도 disposable fixture와 기존 cleanup 기준을 사용한다.

## 9. 단계별 PR/commit 전략

권장 분할:

1. characterization test만 추가
2. application crate와 DTO skeleton
3. Clap conversion과 pure policy 이동
4. platform/target resolution 이동
5. tracking spec 이동
6. execution runner와 observer
7. pure-read command family 이동
8. mutation command family 이동
9. structured error 이동
10. renderer/global state 정리
11. 문서와 release gate

각 변경은 다음 원칙을 지킨다.

- 파일 이동과 behavior 변경을 같은 commit에서 최소화한다.
- 한동안 compatibility wrapper가 필요하면 제거 조건과 다음 commit을 명시한다.
- 신규 application test가 생긴 뒤에만 대응 CLI helper를 제거한다.
- operation/state schema migration은 이 series에 포함하지 않는다.
- 실제 VM acceptance가 필요한 단계는 merge 전에 fixture cleanup 계획을 함께 기록한다.

## 10. 위험과 대응

| 위험 | 영향 | 대응 |
|---|---|---|
| Clap command와 application command 불일치 | 특정 option 또는 hidden alias 유실 | exhaustive conversion과 help/parser golden |
| operation 생성 시점 변경 | side effect가 lock보다 먼저 발생 | 단계 0 operation/lock characterization, runner 순서 고정 |
| resource key 누락 | 충돌 mutation 동시 실행 | command별 spec snapshot과 busy integration test |
| error text/context 변화 | code/category/next action drift | 기존 string mapper를 먼저 이동하고 typed 전환은 후속 |
| global state 제거 중 locale/target 누락 | JSON/human contract 회귀 | request-local cross-execution test |
| observer 오류가 domain 결과를 덮음 | 성공 operation이 CLI relay 오류로 실패 | observer failure policy와 별도 diagnostics |
| Ctrl+C relay 연결 시점 변화 | cancel 요청 유실 | operation_started 직후 relay 시작 순서 test |
| `OperationSession` borrow/lifetime 복잡도 | 조기 drop 또는 lock 해제 | runner가 store/orchestrator/session을 한 스레드·scope에 유지 |
| VirtualBox object thread 이동 | COM/C API 오류 또는 unsafe drop | backend를 worker 내부에서 생성하고 thread-affinity gate 유지 |
| secret disclosure 정책 약화 | password/API log 노출 | capability type, canary와 redirect test |
| human renderer 이동 중 대규모 diff | 검토 난이도와 문구 drift | renderer는 마지막에 기계적으로 이동, golden 우선 |
| 문서와 binary 불일치 | automation 오동작 | help와 Markdown parser/golden release test 유지 |

## 11. 완료 정의

다음을 모두 만족해야 CLI 계층 분리가 완료된 것으로 본다.

1. `winbranch-cli`는 parse, terminal/process control과 rendering만 담당한다.
2. 모든 command 실행은 `winbranch-application`의 단일 public entry point를 통한다.
3. CLI crate에 target/read/privilege/tracking domain policy의 중복 구현이 없다.
4. application crate에 Clap, stdout/stderr, terminal 또는 process exit dependency가 없다.
5. process-global target, error operation, read semantics와 locale state가 제거됐다.
6. success/error/progress의 기존 machine contract가 유지된다.
7. operation 이름, request, resource key, cancellability와 terminal receipt가 유지된다.
8. VirtualBox client의 생성·사용·drop thread가 유지된다.
9. 기존 185개 test와 새 application/contract test가 모두 통과한다.
10. fmt/check/test/release-test/doc/clippy/build gate가 통과한다.
11. 문서와 release help/golden이 갱신됐다.
12. HTTP, subprocess 또는 Clap 없이 application pure-read command를 호출하는 proof test가 통과한다.

## 12. API 단계로 넘길 후속 항목

CLI 계층 분리 완료 후 별도 설계가 필요한 항목:

- loopback-only API process lifecycle
- API actor와 Windows execution SID의 분리
- operation별 actor ownership과 cancel/recover authorization
- daemon epoch/worker lease 및 restart recovery
- HTTP `Idempotency-Key`
- `202 Accepted` operation submission
- SSE event replay와 `Last-Event-ID`
- upload/artifact handle과 host path sandbox
- request/response size와 timeout
- credential input/reveal 정책
- API versioning, OpenAPI와 CLI/API parity test

이 항목들을 application 리팩토링에 미리 끼워 넣지 않는다. 이번 계획의 성공 기준은 기존 CLI가 안정적인 application API의 첫 번째 adapter가 되는 것이다.
