# WinBranch UX 전용 리팩토링 계획

작성 기준: 2026-08-04 현재 작업 트리  
대상: Windows PowerShell에서 사용하는 `winbranch` CLI의 사람용 UX와 자동화 UX  
목표: 사용자가 어떤 경로로 조작하더라도 대상·현재 상태·진행 중인 작업·실패 원인·복구 방법을 잃지 않게 한다.

구현 상태: Phase 0의 lifecycle 보존, artifact 원자 기록, memory/recipe 계약 정합화와 DB v12 persistent operation/atomic resource lock 기반이 반영되었다. 이어서 Phase 1 recovery 수직 단위로 DB v13 process identity, `operation list|show|watch|cancel|resume|recover`, Ctrl+C 협조 취소, base/branch checkpoint와 1급 resume, lifecycle transition validation, status 복구 요약, KB candidate 조회·선택·기각 및 approval fingerprint를 구현했다. 기존 non-`READY` branch의 `branch create` 재실행은 이제 side effect 전에 `BRANCH_RESUME_REQUIRED`로 멈추며, `READY` 멱등 검증만 명시적인 compatibility receipt와 함께 유지한다. 실제 외부 owner process를 강제 종료하는 Windows 인수 테스트까지 통과했으며, `branch abandon`, 전체 JSON 오류 envelope 등 남은 경계는 [UX 가이드라인](UX_GUIDELINES.md)을 따른다.

## 1. 문서의 성격과 검토 범위

이 문서는 기능 확장 계획이 아니라 **UX 신뢰성 리팩토링 계획**이다. 특히 다음 질문에 답하도록 현재 CLI, orchestrator, SQLite 상태 모델, recipe/schema, README와 release CLI 도움말을 교차 검토했다.

- 사용자가 지금 어느 project/branch/VM을 조작하는지 확실히 알 수 있는가?
- 오래 걸리는 작업이 멈춘 것인지 진행 중인지, 안전하게 중단할 수 있는지 알 수 있는가?
- 실패·프로세스 종료·재부팅·동시 실행 뒤에 사용자가 제품 명령만으로 회수할 수 있는가?
- `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED`, `Saved`, 권한 불일치 등 비정상 상태에서 다음 행동이 명확한가?
- 사람용 출력과 `--json` 자동화 계약이 각각 완결되어 있는가?
- 삭제, 강제 종료, overwrite, credential 표시 같은 위험 동작에서 실수를 방지하고 결과물을 회수할 수 있는가?

감사는 읽기 전용으로 수행했다. 소스와 문서를 읽고 기존 `target/release/winbranch.exe`의 `--help`만 실행했으며, VM·SQLite·artifact를 조작하는 제품 명령은 실행하지 않았다. 따라서 실제 대기 시간과 VirtualBox 화면의 사용성은 이번 감사에서 측정하지 않았고, 해당 항목은 구현 인수 테스트에 포함한다.

## 2. 결론

현재 구현은 ownership 검증, Saved state 보존, cold snapshot, overwrite 거부, hash 검증 등 **개별 안전장치**는 강하다. 그러나 사용자가 실패에서 정상 상태로 돌아오는 전체 경험은 아직 완결되지 않았다. 가장 먼저 고쳐야 할 것은 문구나 명령 이름이 아니라 다음 세 가지다.

1. **branch의 본래 lifecycle과 일시적인 operation 상태가 한 필드에서 서로 덮어쓰는 문제**
2. **동시 실행 잠금과 지속되는 작업 레코드가 없어 중단·경합·재개를 제품 수준에서 설명하지 못하는 문제**
3. **schema, sample recipe, runtime 정책이 서로 다른 약속을 하는 문제**

이 세 항목이 해결되기 전에는 더 친절한 메시지를 추가해도 사용자가 잘못된 상태를 신뢰하게 될 수 있다. 따라서 P0은 상태 무결성과 회수 계약에 집중하고, 그 위에 발견성·진행 표시·출력 개선을 올린다.

## 3. 핵심 문제 목록

| ID | 우선순위 | 문제 | 사용자 영향 | 대표 근거 |
|---|---|---|---|---|
| UX-001 | P0 | lifecycle과 operation 상태가 서로 덮어쓴다 | 해결되지 않은 KB 문제가 정상에 가까운 상태로 보이거나, 재시도 뒤 원래 상태를 잃을 수 있다 | `crates/orchestrator/src/native.rs:4173`, `:4296`, `:4311`, `:3887`, `:4002`, `:7555` |
| UX-002 | P0 | 지속 task와 resource lock이 실제 실행 경로에 연결되지 않았다 | 두 터미널/프로세스가 같은 VM·branch를 동시에 조작해 checkpoint와 VirtualBox write session이 경쟁할 수 있다 | `crates/state/src/lib.rs:20`, `:47`; 해당 테이블의 CRUD 사용 경로 없음 |
| UX-003 | P0 | schema·sample·runtime 설정 계약이 불일치한다 | schema상 유효한 recipe가 runtime에서 거부되거나, 메모리 보호가 적용된다고 믿고 실행할 수 있다 | `schemas/base.schema.json:72`, `:95`, `crates/domain/src/native.rs:176`, `crates/orchestrator/src/native.rs:463`, `recipes/base-minimal.example.yaml:39` |
| UX-004 | P0 | `NEEDS_USER_ACTION`을 확인할 수는 있지만 해결하는 제품 명령이 없다 | 후보가 0개/여러 개인 KB branch를 SQLite 원문 해석 없이 명시적으로 선택·기각·재개할 수 없다 | 후보는 `kb_state`에 보존되지만 CLI에는 KB 후보 조회/선택/branch resume 명령이 없음 |
| UX-005 | P1 | 긴 작업의 상위 단계 진행·중단·재개 모델이 부족하다 | 수십 분 작업이 멈춘 것으로 보이고, Ctrl+C 이후 무엇을 재실행해야 하는지 확신할 수 없다 | 일부 agent event만 stderr에 출력; base/clone/power/snapshot 전체 operation ID와 watch/cancel 없음 |
| UX-006 | P1 | 기본 status가 실패 원인과 다음 행동을 숨긴다 | `FAILED`/`NEEDS_USER_ACTION`은 보이나 `last_error`, `retryable`, 마지막 성공 단계, 정확한 복구 명령은 `--json`을 뒤져야 한다 | `crates/cli/src/main.rs:807`의 제한된 human summary |
| UX-007 | P1 | project/branch 선택과 cursor의 부수효과가 충분히 드러나지 않는다 | 생략된 `--branch`가 예상과 다른 branch를 조작하거나, branch 생성 후 cursor가 바뀐 사실을 놓칠 수 있다 | branch 완료 시 `set_cursor` 호출: `crates/orchestrator/src/native.rs:3259`; project list/use 명령 없음 |
| UX-008 | P1 | 일반/관리자 터미널을 오가는 debug 흐름이 단절되어 있다 | `debug start`가 VM을 시작한다고 오해하거나, 어느 터미널에서 다음 명령을 실행할지 잃기 쉽다 | `debug start/stop`만 관리자, VM/debug status는 일반 권한; live 연결 monitor 없음 |
| UX-009 | P1 | 사람용 출력과 자동화 출력이 모두 불완전하다 | 사람 모드에서도 많은 명령이 큰 JSON을 출력하고, `--json` 오류는 JSON이 아닌 단일 문자열과 exit 1만 반환한다 | `crates/cli/src/main.rs:330`, `:795`, `:807` |
| UX-010 | P1 | credential 공개 동작의 마찰과 scope 표시가 부족하다 | 평문 비밀번호가 redirect/로그에 남거나, project별 credential이라고 오해할 수 있다 | `credential show`는 별도 확인 없이 공개; `debug connection --show-credential`; credential key는 DB 전역 kind/id |
| UX-011 | P1 | branch 삭제 후 artifact의 파일과 색인이 갈라진다 | 파일은 남지만 DB artifact 행은 지워져 provenance 검색이 끊기고, 같은 branch ID 재사용 시 옛 결과와 섞일 수 있다 | artifact 행 삭제: `crates/state/src/native.rs:832`; host artifact 디렉터리는 보존 |
| UX-012 | P2 | ISO scan의 범위·비용·진행률이 보이지 않는다 | workspace의 여러 대용량 ISO를 순차 검사하는 동안 사용자는 현재 파일과 남은 작업을 알 수 없다 | `iso scan`은 workspace 재귀 탐색, 개별 `--path`/진행 요약 없음 |
| UX-013 | P2 | 상대 경로 기준과 sample recipe가 일관되지 않다 | recipe 위치 기준으로 보이는 `../...` ISO가 workspace 기준으로 해석되어 첫 실행이 실패할 수 있다 | ISO는 workspace 기준, agent binary는 recipe 디렉터리 기준; 예제의 ISO `../...` |
| UX-014 | P2 | 조회 명령의 read-only 의미가 불명확하다 | status/identity 실행이 execution-context timestamp, credential 또는 identity metadata를 갱신할 수 있어 감사·진단 시 예상과 다르다 | store open/migration, context claim, live identity persist, `ensure_credential` 호출 |
| UX-015 | P2 | 도움말과 README의 발견성이 낮고 일부 예제가 잘못됐다 | 사용자가 README 전체를 읽기 전에는 인자 의미·부수효과·복구법을 찾기 어렵다 | release `--help`에서 다수 command/flag 설명이 공란; README debug 예제의 `--project` 중복 |

위 표와 아래 재현 경로는 최초 감사 시점의 근거를 보존한다. UX-002는 DB v12 기반과 현재 v13 recovery 수직 단위에서 persistent operation, atomic resource lock, heartbeat, structured `BUSY`, Ctrl+C·crash 판별과 resume/recover까지 해결됐다. 실제 외부 process kill 인수만 남아 있다.

## 4. 문제별 재현 경로와 기대 UX

### 4.1 상태 덮어쓰기와 복구 실패

#### 경로 A: KB 후보가 모호한 branch에서 debug 설정

1. `branch create --kb ...`가 후보 모호성 때문에 `NEEDS_USER_ACTION`으로 끝난다.
2. 사용자가 진단 목적으로 `debug enable` 또는 `debug disable`을 실행한다.
3. 구현은 branch를 `CONFIGURING_DEBUG`로 바꾼 뒤 완료 시 `READY` 또는 `AGENT_READY`로 기록한다.
4. `kb_state.status=NEEDS_USER_ACTION`은 내부에 남더라도 상위 lifecycle이 더 이상 조치 필요 상태를 표현하지 못한다.

기대 UX:

- debug는 독립 operation이어야 하며 branch lifecycle을 바꾸지 않아야 한다.
- 완료 후에도 lifecycle은 `NEEDS_USER_ACTION`, debug capability는 별도 `enabled/disabled`, operation은 `SUCCEEDED`여야 한다.
- status는 “KB 선택 필요, debug 구성 완료”를 동시에 표현해야 한다.

#### 경로 B: `collect` 실패 후 재시도

1. `NEEDS_USER_ACTION` 또는 다른 비정상 lifecycle에서 artifact 수집을 시작한다.
2. DB 상태가 `COLLECTING`으로 바뀐 후 host copy/hash 단계에서 실패한다.
3. DB가 `COLLECTING`에 남는다.
4. 사용자가 `collect`를 다시 실행해 성공하면, 재시도 시 읽은 이전 값이 `COLLECTING`이므로 lifecycle이 `READY`로 바뀔 수 있다.

기대 UX:

- `collect`는 lifecycle이 아닌 operation record만 바꾼다.
- 실패 시 `operation=FAILED`, branch lifecycle은 시작 전 값으로 유지한다.
- 부분 파일은 최종 artifact로 보이지 않아야 하며 재시도는 동일 operation 또는 명시적 새 attempt로 기록한다.

### 4.2 동시 실행과 Ctrl+C

현재 README는 다른 WinBranch process나 VirtualBox GUI와 경쟁시키지 말라고 경고하지만, 사용자는 두 PowerShell 창에서 쉽게 다음을 실행할 수 있다.

```text
터미널 A: debug enable --branch lab
터미널 B: branch stop --branch lab
```

최초 감사 시점에는 SQLite의 `tasks`, `resource_locks` 테이블이 실제 orchestration 경로에서 사용되지 않았다. 현재는 모든 CLI mutation 공통 진입점이 DB v13 operation과 resource lock을 사용해 동시 부수효과를 막고, `operation recover`가 owner SID, PID/creation time과 stale heartbeat를 검증한 뒤에만 강제 종료로 남은 lock을 회수한다.

기대 UX:

- 모든 mutation은 시작 전에 `project/base/branch/vm` 계층 lock을 획득한다.
- 충돌 시 `BUSY` 오류에 operation ID, 명령, PID, 시작 시각, 마지막 heartbeat, `operation watch`/`cancel` 명령을 제공한다.
- Ctrl+C 1회는 안전한 취소 요청, 2회는 host 대기만 종료하되 remote operation ID와 복구 명령을 반드시 출력한다.
- stale lock 회수는 TTL만으로 자동 삭제하지 않고, 실제 PID/heartbeat/checkpoint를 검사하는 `operation recover`로 수행한다.

### 4.3 `NEEDS_USER_ACTION`의 막힌 출구

최초 감사 시점에는 KB 후보 원문과 평가 사유만 보존했고, 사용자는 다음 행동을 제품 명령으로 표현할 수 없었다.

- 후보를 사람이 검토한다.
- 특정 catalog GUID를 승인한다.
- 잘못된 후보를 영구 기각한다.
- ISO/release 불일치를 확인하고 branch를 포기한다.
- prerequisite를 명시해 다시 평가한다.
- 해결 후 중단 지점부터 재개한다.

기대 UX command surface:

```text
winbranch kb candidates --branch <branch>
winbranch kb select --branch <branch> --guid <guid>
winbranch kb reject --branch <branch> --guid <guid> --reason <text>
winbranch branch resume --branch <branch>
winbranch branch abandon --branch <branch> --keep-vm
```

`select`는 저장된 후보 집합과 guest identity fingerprint에 포함된 GUID만 허용하고, identity/catalog가 바뀌면 승인을 재사용하지 않는다. 사용자가 임의 URL이나 package path를 넣어 안전 gate를 우회하는 기능은 만들지 않는다.

### 4.4 잘못된 설정 약속

두 계약 불일치는 온보딩 단계에서 우선 제거해야 한다.

1. JSON schema에는 제거된 `classic_debug_tools`가 남아 있지만 Rust `BaseSpec`은 unknown field를 거부한다. 에디터/schema 검사 통과 후 CLI에서 실패하는 경로다.
2. recipe의 `resources.min_host_free_after_start_mb` 설명은 VM 시작 전 검사를 약속하지만 실제 시작 gate는 CLI의 opt-in `--safe` 값만 사용한다. 사용자는 4096 MiB 보호가 적용된 것으로 오해할 수 있다.

기대 UX:

- schema, serde model, sample recipe, `base validate`가 동일 corpus를 통과해야 한다.
- 메모리 정책의 단일 진실 공급원을 정한다. 권장 우선순위는 `명령행 override > recipe > 안전한 제품 기본값`이다.
- 실제 적용값과 출처를 `base plan` 및 모든 VM 시작 결과에 표시한다.
- 설정돼 있으나 사용되지 않는 필드는 경고가 아니라 validation error로 막거나 명시적으로 deprecated 처리한다.

### 4.5 대상 선택과 cursor

간편 모드의 cursor는 반복 작업을 줄이지만 mutation에서 대상 가시성이 부족하다. 특히 branch 생성 성공 시 cursor가 자동으로 새 branch로 이동한다. 이후 `branch stop`, `debug enable`, `collect`에서 `--branch`를 생략하면 새 대상이 사용된다.

기대 UX:

- mutation 시작 전 한 줄 preflight를 stderr에 출력한다: `project`, `branch`, `VM state`, 대상 선택 출처(`--branch`/cursor), 예상 부수효과.
- 성공 결과에는 `cursor_changed: old -> new`를 사람용 출력에도 표시한다.
- `--explicit`의 branch-scoped mutation은 `--branch`도 필수로 만든다. 현재처럼 권장만 해서는 자동화 계약이 결정적이지 않다.
- project를 1급 명령으로 제공한다: `project list`, `project current`, `project use`.
- cursor가 없거나 삭제된 branch를 가리키면 단순 null 대신 복구 가능한 후보와 `use` 명령을 제시한다.

### 4.6 권한 전환과 debug 작업

현재 권한 분리는 기술적으로 타당하지만 하나의 사용자 여정으로 연결되지 않는다. 이름도 혼동을 만든다.

- `branch start`: 일반 PowerShell에서 VM 시작
- `debug enable`: 일반 PowerShell에서 guest BCD/UART 설정 및 VM power cycle
- `debug start`: 관리자 PowerShell에서 hidden `kd.exe` 시작, VM은 시작하지 않음
- `debug status`: 일반 PowerShell에서만 live VM/UART 상태 조회
- `debug stop`: 관리자 PowerShell에서 `kd.exe` 종료

기대 UX:

- 기존 명령은 호환 alias로 유지하되 도움말의 canonical 정보 구조를 `debug guest enable|disable|status`, `debug host start|stop|status`, `debug connection`으로 분리한다.
- `debug prepare`가 현재 터미널에서 가능한 단계, 관리자 터미널에 복사할 정확한 다음 명령, 다시 일반 터미널로 돌아와야 할 명령을 순서대로 출력한다.
- 모든 권한 오류는 현재 integrity, 필요한 integrity, 이유, 실행 가능한 다음 명령을 구조화해 반환한다.
- host debugger 상태는 DB PID만 보여주지 말고 process creation time/command line/생존 여부를 검사해 `STALE`, `WAITING_FOR_TARGET`, `CONNECTED_UNKNOWN`을 구분한다. 연결 여부를 검증할 수 없으면 “연결됨”으로 표현하지 않는다.

### 4.7 출력, 오류와 도움말

현재 `human_summary`가 인식하는 일부 응답 외에는 기본 모드도 전체 JSON을 출력한다. 반대로 `--json`을 지정해도 runtime 오류는 stderr의 `error: ...` 문자열과 exit code 1뿐이다. 자동화는 문자열 파싱에 의존하고, 사람은 대형 중첩 JSON에서 핵심을 찾아야 한다.

기대 사람용 출력:

```text
FAILED  branch=kb5073455  operation=KB candidate selection
Reason: 2 eligible catalog candidates remain.
Safe state: VM Running; no package was downloaded or installed.
Next:
  winbranch kb candidates --branch kb5073455
  winbranch kb select --branch kb5073455 --guid <GUID>
Details: winbranch status --branch kb5073455 --verbose
Operation: op-...
```

기대 JSON 오류 envelope:

```json
{
  "ok": false,
  "error": {
    "code": "KB_CANDIDATE_AMBIGUOUS",
    "message": "2 eligible catalog candidates remain",
    "retryable": false,
    "safe_state": "NO_PACKAGE_APPLIED",
    "operation_id": "op-...",
    "target": { "project": "...", "branch": "..." },
    "next_actions": [
      { "command": "winbranch kb candidates --branch ..." }
    ]
  }
}
```

출력 원칙:

- `stdout`: 최종 사람 결과 또는 JSON/JSONL protocol만 출력
- `stderr`: TTY 진행 표시와 경고. `--json`에서는 선택한 `--events jsonl` 외 임의 문장 금지
- exit code: parse/usage, precondition, busy, needs-user-action, transient environment, fatal invariant를 안정적으로 구분
- 모든 command/subcommand/argument에 “무엇을 함”, “무엇을 바꿈”, “성공 시 전원 상태”, “복구 명령”을 포함
- redirect/non-TTY에서는 spinner·색상·커서 제어를 끄고, 색만으로 상태를 구분하지 않음

### 4.8 민감정보 UX

`credential show`와 `debug connection --show-credential`은 사용자가 명시적으로 요청했지만 redirect나 녹화 중인 터미널에서 비밀번호를 노출할 수 있다. 또한 credential은 project 인자와 무관한 state DB 전역 key인데, CLI 전역 옵션 때문에 project-scoped처럼 보인다.

기대 UX:

- 기본 `credential show`는 username, credential ID, 존재 여부, 저장 위치만 보여주고 secret은 가린다.
- 공개는 `credential reveal <id> --confirm`처럼 별도 동사로 분리한다.
- TTY가 아니면 `--allow-redirect` 없이는 secret 출력을 거부한다.
- password 입력은 interactive TTY에서 2회 확인하고, 실패한 강도 조건을 secret을 재출력하지 않고 설명한다.
- credential scope를 schema와 화면에 명시한다. project scope로 바꾸지 않는다면 `state-db global`임을 항상 표시하고 ID 충돌을 사전 경고한다.
- JSON 결과와 오류, progress event, debug report에 secret redaction golden test를 둔다.

### 4.9 삭제와 artifact 회수

초기 감사 시 branch destroy는 host artifact 파일을 남기면서 SQLite artifact index 행을 지워 탐색이 끊겼다. 현재 v15 immutable provenance와 plan-bound destroy는 VM/media만 제거하고 branch instance, snapshot/materialization, artifact index와 receipt를 보존한다. 아래 artifact 전용 list/export/prune UX는 별도 후속 범위다.

기대 UX:

- destroy 전에 `destroy plan` 또는 `--dry-run`으로 VM/media/state/artifact 각각의 처리와 회수 예상 용량을 표시한다.
- artifact는 branch record와 함께 삭제하지 않고 immutable archive/tombstone으로 이동한다.
- artifact 경로는 재사용 가능한 branch ID가 아니라 immutable branch instance ID 또는 run ID를 포함한다.
- `artifact list|verify|export|prune` 명령을 제공한다.
- collect는 최종 파일을 먼저 truncate하지 말고 같은 filesystem의 temporary path에 복사·hash 검증한 뒤 atomic rename한다.
- destroy 성공 후 cursor가 사라졌다면 다음 선택 후보와 `use` 명령을 출력한다.

## 5. 목표 정보 구조

### 5.1 lifecycle과 operation 분리

branch와 base의 지속 상태, 일시 작업 상태, capability 상태를 분리한다.

```mermaid
flowchart LR
    L["Lifecycle\nPLANNED / READY / NEEDS_USER_ACTION / FAILED / DRIFTED"]
    O["Operation\nPENDING / RUNNING / CANCEL_REQUESTED / SUCCEEDED / FAILED / INTERRUPTED"]
    C["Capabilities\ndebug / agent TCP / artifact / power"]
    R["Recovery\nlast checkpoint / safe state / next actions"]
    L --> R
    O --> R
    C --> R
```

규칙:

- debug, collect, screenshot, file exchange, power transition은 lifecycle을 임의로 바꾸지 않는다.
- operation에는 `previous_lifecycle`, `attempt`, `checkpoint`, `heartbeat`, `cancellable`, `retryable`, `safe_state`, `error_code`를 저장한다.
- lifecycle 변경은 명시된 state transition 함수 하나를 통해서만 수행하고, operation 성공/실패가 어떤 lifecycle을 만들 수 있는지 표로 검증한다.
- `NEEDS_USER_ACTION`은 오류 문자열이 아니라 해결 ticket이다. reason, choices, 승인 fingerprint, next actions가 있어야 한다.

### 5.2 제안 command 구조

기존 명령은 deprecation 기간 동안 alias로 유지한다.

```text
winbranch doctor
winbranch project list|current|use
winbranch base validate|plan|create|resume|status|destroy
winbranch branch create|resume|start|stop|status|identity|destroy
winbranch operation list|show|watch|cancel|resume|recover
winbranch kb candidates|select|reject|status
winbranch debug prepare
winbranch debug guest enable|disable|status
winbranch debug host start|stop|status
winbranch artifact list|verify|export|prune
winbranch credential status|set|reveal
```

`doctor`는 mutation 없이 다음만 검사한다: 현재 권한, workspace/state DB 경로, VirtualBox/API, Guest Additions ISO, agent binary, debugger path, 등록 ISO drift, memory 정책의 최종값, 실행 중 operation/lock. 고치는 작업은 별도 `--fix` 없이는 하지 않는다.

## 6. 단계별 실행 계획

### Phase 0 — 상태 무결성과 계약 정합성

목표: 잘못된 성공 상태와 회수 불가능 상태를 먼저 제거한다.

- [x] lifecycle/operation/capability 상태를 분리하는 migration과 transition API 설계 — DB v13 operation identity와 lifecycle compare-and-update 포함
- [x] debug/collect/driver/file/screenshot/power 각 작업의 “변경 가능한 상태” 표 작성 — UX 가이드라인 3장
- [x] debug 완료가 `NEEDS_USER_ACTION`/`FAILED`/`DRIFTED` lifecycle을 보존하도록 변경
- [x] collect 실패·재시도에서 시작 전 lifecycle을 보존하고 partial artifact를 격리
- [x] `tasks`와 `resource_locks`를 실제 CLI mutation 진입점에 연결하고 heartbeat/owner/attempt 저장
- [x] process crash와 Ctrl+C 이후 operation을 `INTERRUPTED`로 판별하고 resume/recover 경로 제공
- [x] schema에서 제거 기능을 삭제하고 모든 sample recipe를 Rust parser와 schema 양쪽으로 검증
- [x] memory reserve의 최종 정책과 precedence를 단일화; status와 VM 시작 결과에 적용값과 출처 표시
- [x] ISO와 agent binary 등 recipe 상대 경로 기준을 recipe 디렉터리로 통일하고 legacy source fallback을 오류에 표시
- [x] Microsoft Update Catalog의 HTTPS download host를 *.download.windowsupdate.com과 *.dl.delivery.mp.microsoft.com의 정확한 suffix allowlist로 검증
- [x] branch PowerShell에서 정확한 bcdedit /enum "{current}"와 bcdedit /dbgsettings만 허용하고 BCD mutation은 계속 차단

Phase 0 종료 조건:

- 모든 mutation fault point에서 lifecycle을 잃지 않는다.
- 동일 branch에 두 mutation을 동시에 시작하면 두 번째가 부수효과 전에 구조화된 `BUSY`로 끝난다.
- 저장소의 모든 sample recipe가 schema와 runtime validation 결과가 동일하다.
- 설정된 memory reserve가 모든 VM start path에 적용되거나, 미적용 설정은 validation에서 거부된다.

### Phase 1 — 복구 가능한 operation UX

목표: 사용자가 중단·실패 후 제품 명령만으로 다음 행동을 찾고 실행한다.

- [x] `operation list/show/watch/cancel/resume/recover` 구현
- [x] base create와 branch create의 주요 side-effect checkpoint를 operation에 연결
- [x] `branch resume`을 1급 명령으로 제공하고 “create 재실행”의 암묵적 resume 제거/안내 — 기존 non-`READY` branch는 side effect 전 `BRANCH_RESUME_REQUIRED`와 canonical resume 명령을 반환하고, `READY` idempotent verification만 receipt에 표시되는 호환성 경로로 유지
- [x] KB 후보 조회·선택·기각과 승인 fingerprint 구현
- [x] 모든 tracked mutation 실패에 `safe_state`, `retryable`, `next_actions`를 저장
- [x] status 기본 요약에 last successful checkpoint, operation age, 마지막 오류, 다음 명령 표시
- [x] Ctrl+C 1회/2회 및 host process 강제 종료 인수 테스트 추가 — 실제 child owner가 operation/lock/heartbeat를 보유한 상태에서 live recovery 거부, 강제 종료, exit FILETIME 기반 `NOT_RUNNING`, stale recovery와 lock 해제를 검증

Phase 1 종료 조건:

- 처음 보는 사용자가 `NEEDS_USER_ACTION` 출력만 보고 SQLite를 직접 열지 않고 KB 흐름을 해결하거나 안전하게 포기할 수 있다.
- base 설치 중 host CLI가 종료되어도 새 CLI에서 operation을 찾아 중복 VM 없이 재개할 수 있다.
- `status`만으로 “진행 중/멈춤/사용자 입력 대기/재시도 가능/수동 복구 필요”를 구분한다.

### Phase 2 — 대상·권한·위험 동작 UX

목표: 잘못된 대상과 잘못된 터미널에서의 시행착오를 줄인다.

- [ ] `project list/current/use`와 선택 출처 표시
- [ ] `--explicit` mutation에서 `--project`와 `--branch` 모두 필수화
- [ ] 사람 모드 mutation preflight에 resolved target과 전원/파일 부수효과 표시
- [ ] branch 생성의 cursor 변경을 명시하고 opt-out(`--no-use`) 제공
- [ ] `debug prepare`, guest/host command namespace와 권한 handoff 출력 제공
- [ ] destroy/force/overwrite에 공통 `plan -> confirm -> execute -> receipt` 패턴 적용
- [ ] destructive 명령의 `--dry-run`과 machine-readable plan 지원
- [ ] 조회 명령을 `pure read`, `live probe`, `refresh-and-persist`로 명명·분리

Phase 2 종료 조건:

- 모든 mutation 결과에 target, 선택 출처, 실제 변경, 변경되지 않은 것, 최종 전원 상태가 나온다.
- 관리자/일반 터미널이 바뀌어야 하는 debug 흐름에서 매 단계 정확한 다음 명령을 복사할 수 있다.
- force stop과 destroy는 실행 전에 정확한 VM UUID, branch instance, 보존/삭제 artifact를 확인할 수 있다.

### Phase 3 — 출력·도움말·민감정보 계약

목표: 사람과 자동화가 같은 의미를 안정적으로 소비한다.

- [ ] 모든 성공 응답에 간결한 human renderer 제공; `--verbose`와 `--json`을 명확히 분리
- [ ] 모든 runtime 오류에 안정적인 code와 JSON envelope 제공
- [ ] error catalog 작성: 의미, retryability, safe state, exit code, next actions
- [ ] TTY progress와 `--events jsonl` streaming protocol 분리
- [ ] help에 option 의미, 기본값 출처, 부수효과, 예시, 성공 시 상태 추가
- [ ] credential 공개를 별도 reveal 동사와 TTY/redirect guard로 분리
- [ ] README 명령을 help 또는 command metadata에서 생성·검증해 drift 방지
- [ ] 영어 상태 코드와 사용자 문구를 분리하고 용어집을 고정; 향후 한국어 locale을 넣어도 machine field는 불변 유지

Phase 3 종료 조건:

- `--json` 호출의 stdout에는 성공 또는 오류 JSON 외의 텍스트가 없다.
- 공개 문서의 모든 명령 예제가 CLI parser smoke test를 통과한다.
- root/subcommand help만으로 첫 base plan과 branch create의 필수 인자·부수효과·복구법을 찾을 수 있다.
- secret이 기본 출력, error chain, progress event, JSON snapshot에 나타나지 않는다.

### Phase 4 — artifact·삭제·장기 보존 UX

목표: VM을 지워도 결과물의 provenance와 회수 가능성을 유지한다.

- [ ] immutable branch instance/run ID 기반 artifact namespace 도입
- [ ] branch tombstone/archive record와 artifact index 보존
- [ ] `artifact list/verify/export/prune` 및 manifest schema 제공
- [ ] collect/download의 temp-copy/hash/atomic-rename 표준화
- [ ] destroy receipt에 reclaimed bytes, preserved artifact, archive ID, cursor 변화 표시
- [ ] 같은 표시용 branch ID 재사용 시 과거 archive와 혼동되지 않는 UI 제공

Phase 4 종료 조건:

- branch 삭제 후에도 CLI로 artifact 목록, 원본 VM UUID, recipe hash, KB 상태를 조회·검증할 수 있다.
- artifact copy 중 강제 종료해도 이전 정상 파일과 DB hash가 깨지지 않는다.
- 같은 branch 이름을 재사용해도 새 결과와 옛 결과가 다른 instance로 보인다.

## 7. 사용자 여정별 인수 시나리오

| 여정 | 반드시 검증할 변형 | 합격 기준 |
|---|---|---|
| 첫 실행 | state DB 없음/기존 DB/구 schema, 일반/관리자 PowerShell | `doctor`가 변경 없이 준비 상태와 정확한 다음 명령을 제공 |
| recipe 준비 | schema valid/invalid, unknown field, 상대/절대 경로, 누락 binary/ISO | schema와 runtime 결과가 동일하고 field/path 단위 오류 제공 |
| ISO 등록 | 단일/복수/대용량/손상 ISO, scan 취소 | 현재 파일·개수·진행을 표시하고 부분 성공/실패를 개별 보고 |
| base 생성 | 정상, setup 대기, timeout, CLI 종료, host reboot, snapshot 직전 실패 | 같은 base/operation을 중복 생성하지 않고 checkpoint부터 재개 |
| branch 생성 | control/KB, 기존 동일 branch, recipe drift, VM clone 후 실패 | reused/new가 명확하며 cursor 변화와 recovery command 제공 |
| KB 조치 | 0/1/복수 후보, prerequisite 실패, download 다중 MSU, 승인 후 identity 변경 | 승인 가능한 선택지를 보여주고 stale 승인을 재사용하지 않음 |
| start/stop | cursor 명시/생략, Running/PoweredOff/Saved/Aborted, 정상/force | target과 최종 power state를 명시하고 Saved는 보존 |
| debug | guest on/off, host start/stop, 권한 전환, stale PID, VM off | guest/host/connection 상태를 동시에 잃지 않고 다음 터미널 명령 제공 |
| 파일 교환 | file/dir, parent 없음, overwrite 충돌, hash mismatch, 중단 | 기존 파일을 보존하고 재시도 가능한 temporary state 제공 |
| collect | READY/NEEDS_USER_ACTION/FAILED에서 시작, copy 중 실패, 재시도 | 원 lifecycle 보존, partial artifact 비노출, manifest 원자성 보장 |
| 동시 조작 | 같은 branch, 같은 VM의 다른 branch, base destroy와 branch create | 한 작업만 mutation하고 나머지는 operation owner가 있는 `BUSY` 반환 |
| 삭제 | running/saved/aborted, debugger active, artifact 있음, cursor 대상 | dry-run과 실제 receipt가 일치하고 artifact index 유지 |
| 자동화 | `--explicit --json`, stdout redirect, stderr capture, Ctrl+C | target이 결정적이고 JSON/error/exit code 계약이 안정적 |

상태 조합 테스트는 최소 다음 축을 pairwise 이상으로 조합한다.

- project: 없음 / 1개 / 복수
- branch selection: 명시 / 유효 cursor / cursor 없음 / stale cursor
- lifecycle: READY / NEEDS_USER_ACTION / FAILED / DRIFTED
- operation: 없음 / RUNNING / FAILED / INTERRUPTED / stale heartbeat
- VM: Running / PoweredOff / Saved / Aborted / 미등록
- 권한: medium / high / 다른 Windows user SID
- transport: Guest Control 정상 / 지연 / 끊김 / agent TCP enabled
- output: TTY human / non-TTY / JSON / JSONL events

## 8. 테스트 전략

### 8.1 상태와 복구

- transition table 기반 unit/property test: 허용되지 않은 lifecycle 변경은 컴파일된 API 밖에서 불가능하게 한다.
- orchestrator의 각 외부 부수효과 전후 fault injection: VM 생성, clone, boot, guest call, shutdown, UART write, copy, hash, snapshot, DB commit.
- process kill test: operation 각 checkpoint에서 CLI를 종료하고 새 process가 `status`, `resume`, `recover`를 수행한다.
- 두 process concurrency test: lock 획득 전에는 부수효과가 0이어야 하고 lock owner만 heartbeat를 갱신한다.

### 8.2 CLI 계약

- root 및 모든 leaf command의 help golden test.
- 모든 report/error의 human, JSON, non-TTY golden test.
- parser test뿐 아니라 exit code, stdout, stderr를 검증하는 binary contract test.
- README의 fenced PowerShell command를 추출해 placeholder 정규화 후 parser smoke test.

### 8.3 설정 계약

- 저장소의 모든 `recipes/*.yaml`을 JSON schema와 Rust parser 양쪽에 통과시키는 differential test.
- default/override precedence test: CLI, recipe, product default가 동일한 resolved plan을 만든다.
- relative path test: 실행 CWD가 달라도 같은 recipe가 같은 canonical resource를 가리킨다.

### 8.4 보안과 데이터 회수

- secret canary를 credential/connection/error/progress/JSON/artifact 로그 전체에서 검색하는 redaction test.
- artifact atomicity test: copy/hash/rename 각 지점 실패 후 이전 정상 파일과 index가 일치한다.
- destroy/archive test: VM 제거 후 tombstone과 artifact provenance 조회가 가능하다.

## 9. UX 측정 지표

외부 telemetry를 전제로 하지 않는다. 인수 테스트와 선택적 로컬 익명 통계만으로 다음을 측정한다.

- 첫 실행부터 `base plan` 성공까지 필요한 실패 횟수
- 실패 출력 후 문서 검색 없이 올바른 next action을 선택한 비율
- interrupt/failure 뒤 중복 VM·중복 download 없이 resume에 성공한 비율
- 잘못된 cursor/project 대상 mutation이 preflight에서 차단된 건수
- `NEEDS_USER_ACTION` 진입 후 resolve/abandon까지 걸린 명령 수
- unknown/stale operation 상태의 비율
- 기본 출력과 로그의 평문 secret 노출 건수: 목표 0
- 삭제된 branch 중 artifact provenance를 CLI로 검증할 수 있는 비율: 목표 100%

## 10. 호환성과 migration 원칙

- 기존 script를 즉시 깨지 않는다. 새 canonical command를 추가하고 기존 command는 최소 한 번의 명시된 deprecation cycle 동안 alias로 유지한다.
- `--json`의 기존 payload가 소비되고 있다면 schema version을 올리고 `--output-version` 또는 새 envelope opt-in 기간을 둔다.
- cursor 자동 선택은 사람 모드에서 유지할 수 있지만 자동화 모드 mutation에는 허용하지 않는다.
- 기존 DB의 단일 state를 새 lifecycle/operation/capability로 변환할 때 원본 state와 `last_error`를 migration evidence로 보존한다.
- migration 전 DB backup 경로와 rollback 가능 여부를 출력하고, migration 자체도 operation receipt를 남긴다.
- artifact는 migration 중 삭제하거나 재배치하지 않는다. 새 index가 기존 파일을 먼저 읽기 전용으로 catalog한 뒤 선택적으로 이동한다.

## 11. 의도적으로 제외하는 범위

- GUI/TUI 신규 개발
- KDNET/host-only network 등 transport 기능 재도입
- VirtualBox ownership 안전장치 완화
- Saved state의 암묵적 discard
- KB 후보의 “첫 항목 자동 선택” 또는 검증 우회
- 비밀번호를 일반 로그나 artifact에 남기는 편의 기능
- unrelated VM/파일을 자동 정리하는 광범위 cleanup

## 12. 최종 완료 정의

UX 리팩토링은 다음 조건을 모두 만족할 때 완료로 본다.

1. 사용자는 모든 명령에서 대상, 선택 출처, 부수효과, 최종 상태를 확인할 수 있다.
2. 실패·Ctrl+C·host reboot·동시 실행 뒤에도 lifecycle과 artifact를 잃지 않는다.
3. 모든 `NEEDS_USER_ACTION` 상태에는 조회 가능한 선택지와 실행 가능한 resolve/abandon 명령이 있다.
4. status는 last checkpoint, operation 상태, safe state, retryability와 next action을 사람용 기본 출력에 보여준다.
5. `--explicit --json`은 target, stdout, stderr, error code, exit code가 결정적이다.
6. schema, sample recipe, runtime validator와 실제 적용 정책이 같은 값을 말한다.
7. 일반/관리자 PowerShell 전환이 필요한 debug 흐름은 한 단계도 문서 추측에 의존하지 않는다.
8. secret은 명시적 reveal 경로 외에는 출력되지 않으며 redirect 시 추가 승인이 필요하다.
9. branch/VM을 삭제해도 artifact provenance는 CLI로 조회·검증 가능하다.
10. 위 사용자 여정 매트릭스와 fault/concurrency/contract 테스트가 release gate에 포함된다.

## 13. P0 완료 현황 — 2026-08-04

**판정: P0 CLOSED.** Phase 0 종료 조건 네 항목을 코드 gate와 실제 Windows 11 23H2/KB5073455 VM 인수로 모두 확인했다. 상세 사용법과 복구 순서는 [UX 가이드라인](UX_GUIDELINES.md), 실제 인수 핵심은 [가이드라인 12장](UX_GUIDELINES.md#12-2026-08-04-p0-실제-인수-요약)에 보존한다.

| P0 계약 | 완료 근거 |
|---|---|
| lifecycle/operation/capability 분리 | KB branch `READY`에서 release inspection과 debug enable/disable을 수행해도 lifecycle과 `installed_kb_reused_and_verified` checkpoint 유지, drift 0 |
| persistent operation/atomic lock | 실제 branch 생성 중 동일 process 경합을 주입해 두 번째 명령이 side effect 전 structured `BUSY`; 성공·실패 경계 뒤 active lock 0 |
| schema/runtime/sample 정합성 | 전체 workspace 89 tests, all-target clippy `-D warnings`, release CLI/agent build 통과; stale 22621 KB recipe를 지정 22631.6276 입력으로 수정 |
| memory/경로 계약 | VM 4096 MiB + command override reserve 2048 MiB가 base/branch/debug reboot 경로에 적용; recipe 기준 ISO/agent 경로로 실제 생성 성공 |
| KB 사용자 출구와 멱등성 | KB5073455 x64 후보를 결정적으로 선택·설치, DISM 3010, reboot persistence, `hotfix_found=true`, UBR 6491, 재실행은 `VERIFIED_REUSED`이며 재설치 없음 |

실제 리소스 결과는 base `SEALED`와 KB branch `READY`까지 확인한 뒤 정상 stop/destroy했다. branch 10,367,189,765 bytes와 base 17,929,344,379 bytes를 회수했으며 최종 상태는 bases 0, branches 0, active locks 0, WinBranch registered/running VM 및 HDD 0이다. 9개 persistent operation은 감사 이력으로 보존했고 원본 ISO와 unrelated Kali VM은 유지했다.

P0 이후 범위 중 실제 외부 process 강제 종료 인수는 Phase 1에서 완료했다. `branch abandon --keep-vm`과 전체 JSON 오류 envelope는 Phase 1~3 후속 작업이며, 현재 지원되는 crash 복구 명령과 안전 경계는 [가이드라인 13장](UX_GUIDELINES.md#13-phase-1-recoverykb-수직-단위)을 따른다.
