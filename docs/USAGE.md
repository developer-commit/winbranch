# WinBranch 사용 및 자동화 가이드

기준: 2026-08-06 현재 구현

이 문서는 사람과 AI agent가 WinBranch CLI를 안전하게 운용하기 위한 규범적 사용 설명서다. 공개 명령, 인수, 기본값, 대상 선택 규칙, 권한 경계, 저장 효과와 복구 절차는 현재 `crates/cli`, `crates/orchestrator`, `crates/state`, `crates/domain` 구현을 기준으로 작성했다. 내부 구조와 안전 불변식은 [IMPLEMENTATION.md](IMPLEMENTATION.md), 검증 명령과 최신 실환경 결과는 [TESTING.md](TESTING.md)를 함께 참조한다.

문서에서 `<project>`, `<branch>`, `<snapshot>`, `<operation-id>`, `<backup-id>` 같은 표기는 실제 값으로 치환해야 하는 자리표시자다. `<snapshot>`에는 해당 branch에서 유일하게 해석되는 snapshot 이름, 전체 UUID 또는 UUID prefix를 사용할 수 있다. 자동화에서는 이름보다 응답에 기록된 전체 UUID를 권장한다.

## 1. 먼저 지켜야 하는 계약

WinBranch를 실행하는 agent는 다음 규칙을 예외 없이 적용해야 한다.

1. VirtualBox를 사용하는 명령은 관리자 PowerShell이 아닌 동일한 일반 사용자 Medium-integrity PowerShell에서 실행한다.
2. 자동화는 `--explicit --project <project>`를 사용하고 branch-scoped 명령에는 `--branch <branch>` 또는 명령이 요구하는 positional branch ID를 반드시 제공한다.
3. 판정에는 human 문장이 아니라 `--json`의 영문 machine code, `target_selection`, `output_context.read_semantics`, operation 상태와 receipt를 사용한다.
4. `--dry-run`을 지원하는 위험 작업은 dry-run 응답의 전체 blocker set과 `plan_hash`를 검사한 뒤, 상태를 바꾸지 않고 즉시 같은 명령을 `--confirm-plan <hash>`로 다시 실행한다.
5. `PLAN_STALE`이면 이전 hash를 재사용하지 않는다. 새 dry-run부터 반복한다.
6. `PENDING` 또는 `DRIFTED` materialization에서 guest-dependent 명령을 우회하지 않는다. `snapshot current --live`, `snapshot reconcile`, `snapshot verify`의 안내를 따른다.
7. 실패한 create/resume 작업을 동일 create 명령으로 다시 만들지 않는다. persisted resource와 operation evidence를 확인한 뒤 `base resume`, `branch resume` 또는 지원되는 `operation resume`을 사용한다.
8. snapshot, VM, medium, artifact, backup을 SQLite 행이나 filesystem 조작으로 직접 회수하지 않는다. 공개 plan/confirm 명령만 사용한다.
9. 첫 번째 `Ctrl+C`는 cooperative cancellation 요청이다. 즉시 성공으로 간주하지 말고 operation terminal 상태를 기다린다. 두 번째 중단 뒤에는 stale 조건을 검증한 `operation recover`가 필요할 수 있다.
10. WinBranch는 host KD/WinDbg 프로세스를 실행·감시·종료하지 않는다. `debug connection`이 출력한 명령을 실행하고 실제 연결을 확인하는 책임은 사용자 또는 상위 자동화에 있다.
11. Host 제공 executable은 `payload stage`로 hash/materialization binding을 만든 뒤 `payload run`으로 실행한다. `file put`이나 제한된 PowerShell을 payload 실행 우회 수단으로 사용하지 않는다.
12. 명시적 `unrestricted-user` 또는 `unrestricted-system` 실행은 내용을 이유로 차단하지 않는다. 대신 exact project, branch, branch instance, materialization, payload ID, entry SHA-256, argv, timeout, identity와 plan hash가 모두 일치해야 한다.
13. 동일한 clean snapshot 상태에서 한 번만 실행하고 자동 revert·destroy해야 하는 재현 테스트는 일반 `payload run`이 아니라 `snapshot payload-test`를 사용한다. 일반 run의 materialization binding은 실행 전 origin을 식별할 뿐, 이미 변경된 working guest를 clean하다고 보증하지 않는다.

### 1.1 AI agent의 표준 실행 루프

아래 순서를 한 명령 단위 transaction처럼 취급한다.

```text
1. Discover  : privilege status, doctor, project/current/status의 JSON을 읽는다.
2. Bind      : workspace, state DB, project, branch 또는 resource ID를 명시한다.
3. Classify  : output_context.read_semantics와 이 문서의 권한 표를 확인한다.
4. Preflight : lifecycle, materialization, power/Saved state, lock, disk/memory blocker를 확인한다.
5. Plan      : 지원되는 destructive/overwrite 작업은 --dry-run으로 fresh plan을 얻는다.
6. Execute   : 정확한 plan_hash로 --confirm-plan을 한 번만 실행한다.
7. Observe   : stderr progress와 stdout final JSON을 분리 수집한다.
8. Verify    : operation/receipt, live state, materialization 또는 artifact hash를 확인한다.
9. Recover   : 실패 code의 next_actions를 우선하고 임의 재시도하지 않는다.
```

성공 exit code만으로 guest 결과를 추정하지 않는다. 예를 들어 snapshot checkout 자체가 성공해도 새 materialization은 `PENDING`이며, 후속 `snapshot verify`가 성공해야 guest-dependent 작업을 재개할 수 있다.

## 2. 지원 환경, 빌드와 workspace

구현 기준 host는 Windows x86_64이고 hypervisor 경계는 VirtualBox 7.2 API 7002다. 제품 실행 경로는 VirtualBox COM API를 사용하며 `VBoxManage`, VDI/XML 직접 편집, VirtualBox registry 조작을 사용하지 않는다. Snapshot은 `PoweredOff`이고 Saved state가 아닌 cold point만 지원한다.

Rust workspace의 `rust-version`은 1.92다. 일반 PowerShell에서 다음과 같이 release binary를 빌드한다.

```powershell
cargo build --release --workspace --jobs 1
$wb = (Resolve-Path ".\target\release\winbranch.exe").Path
& $wb --version
```

기본 workspace는 현재 디렉터리 `.`이고 기본 state DB는 workspace 아래 `state\winbranch.db`다. 작업 디렉터리에 따라 상태가 바뀌지 않도록 자동화에서는 둘 다 고정하는 편이 안전하다.

```powershell
$workspace = (Resolve-Path ".").Path
$stateDb = Join-Path $workspace "state\winbranch.db"
& $wb doctor --workspace $workspace --state-db $stateDb --json
```

경로 해석 규칙은 다음과 같다.

| 입력 | 상대 경로 기준 | 추가 제약 |
|---|---|---|
| `--workspace` | 현재 프로세스 디렉터리 | 내부에서 absolute path로 변환 |
| `--state-db` | workspace | absolute path도 허용 |
| `base create --spec`, `base resume --spec` | workspace | recipe 내부의 ISO/agent 상대 경로는 recipe 파일 디렉터리 기준 |
| `iso register <path>` | workspace | 파일 fingerprint와 inspection 저장 |
| `branch powershell --script`, file host path | workspace | 실제 파일/디렉터리 존재 및 정책 검증 |
| `artifact export --destination` | 해당 없음 | absolute parent directory 필수 |
| `snapshot test --results` | 해당 없음 | absolute external path 필수 |
| `snapshot backup create --destination` | 해당 없음 | existing 또는 생성 가능한 absolute user-selected root 필수 |

### 2.1 최초 진단

```powershell
& $wb privilege status --json
& $wb doctor --workspace $workspace --state-db $stateDb --json
& $wb project list --workspace $workspace --state-db $stateDb --json
```

`privilege status`는 DB를 열지 않고 현재 Windows identity, integrity와 제품 책임 경계를 보여준다. `doctor`는 workspace, DB, VirtualBox, tool path, capacity와 active lock을 live-probe하지만 고치지 않는다. `project list`는 저장 상태만 읽는다.

`doctor` 성공은 특정 branch가 실행 가능하다는 보장이 아니다. 이후에도 명령별 ownership, materialization, memory, disk, cold-state preflight가 적용된다.

## 3. 공통 옵션과 대상 선택

공통 옵션은 root 명령 앞이나 마지막 subcommand 뒤에 둘 수 있다.

| 옵션 | 기본값 | 정확한 의미 |
|---|---:|---|
| `--workspace <PATH>` | `.` | workspace root |
| `--state-db <PATH>` | `state/winbranch.db` | relative이면 workspace 기준 SQLite 경로 |
| `--project <PROJECT_ID>` | 없음 | 명시 project |
| `--explicit` | false | project 및 branch cursor fallback 금지 |
| `--safe <FREE_MIB>` | recipe 값 | 이번 invocation의 host free-memory reserve override, 최소 1024 MiB |
| `--json` | false | complete machine-readable JSON만 stdout에 출력 |
| `--verbose` | false | concise human 결과 뒤에 complete payload 출력; `--json`과 상호 배타 |
| `--events jsonl` | 없음 | schema-versioned progress를 stderr에 JSONL로 출력 |
| `--locale en\|ko` | `en` | human message locale; code와 JSON field는 영문 유지 |

모든 VM start 경로는 다음 admission을 사용한다.

```text
available_memory_mb >= vm.memory_mb + resolved_reserve_mb
```

`resolved_reserve_mb` 우선순위는 현재 invocation의 `--safe`, recipe의 `resources.min_host_free_after_start_mb`, 기본 4096 MiB다. `--safe`는 영구 설정을 수정하지 않는다.

### 3.1 project 선택

Project가 필요한 명령에서 다음 순서로 선택한다.

1. 명시한 `--project`
2. `--explicit`이 아니고 유효한 workspace current-project cursor가 있으면 해당 project
3. `--explicit`이 아니고 DB에 project가 정확히 하나면 unique project 자동 선택
4. 그 외에는 오류

`doctor`, 모든 `project`, `privilege`, `credential`, `iso`, `base create`, `operation show|watch|cancel|recover|resume`은 project 선택이 필요하지 않다. 특히 `base create`는 recipe의 `project`와 `base_id`를 사용하고, resource ID 자체가 project를 포함하는 operation control 명령은 source operation에서 project를 해석한다.

사람용 cursor 조작은 다음과 같다.

```powershell
& $wb project list --workspace $workspace --state-db $stateDb
& $wb project current --workspace $workspace --state-db $stateDb
& $wb project use <project> --workspace $workspace --state-db $stateDb
& $wb current --project <project> --workspace $workspace --state-db $stateDb
& $wb use <branch> --project <project> --workspace $workspace --state-db $stateDb
```

`project use`와 `use`는 단순 조회가 아니라 cursor를 저장하는 tracked mutation이다. AI agent는 다른 세션의 대상을 바꿀 수 있으므로 cursor를 조작하지 말고 explicit mode를 사용하는 것이 기본이다.

### 3.2 branch 선택

Branch-scoped 명령에서 `--branch`가 없고 explicit mode가 아니면 project cursor를 사용한다. `--explicit`이면 branch-scoped 명령은 `--branch`가 필요하다. 다음 명령은 별도 규칙을 사용한다.

| 명령 | branch 해석 |
|---|---|
| `branch resume|abandon|destroy|history <branch-id>` | positional ID가 명시 대상 |
| top-level `use|destroy <branch-id>` | positional ID가 명시 대상 |
| `branch clone --source-branch <id>` | source branch가 명시 대상 |
| `branch create --base ...` | 새 target ID는 `--name` 또는 결정적 기본 이름; source branch 없음 |
| `operation show|watch|cancel|recover|resume <op-id>` | operation row에서 해석; `--project` 불필요 |
| `artifact verify|export <artifact-id>` | artifact row에서 project/branch instance 해석; explicit mode에서는 project만 명시 |
| `snapshot backup verify|unbind|delete <backup-id>` | backup row에서 source branch instance 해석; explicit mode에서는 project만 명시 |
| `snapshot test-recover <test-run-id>` | test run에서 source instance 해석; explicit mode에서는 project만 명시 |
| `operation list --branch <id>` | 선택적 filter이며 omission해도 explicit branch 오류가 아님 |

자동화 호출의 표준형은 다음과 같다.

```powershell
& $wb status --explicit --workspace $workspace --state-db $stateDb `
  --project <project> --branch <branch> --json
```

응답의 `target_selection`에서 `project_source`와 `branch_source`를 반드시 검사한다. 가능한 source는 `argument`, `workspace-project-cursor`, `unique-project-auto`, `project-cursor`, `project-cursor-missing`, `resolved-resource`, `not-applicable` 등이다. AI agent는 의도하지 않은 cursor 또는 unique-auto 선택을 성공으로 받아들이면 안 된다.

## 4. Windows 권한과 실행 identity

VirtualBox 제어 명령은 관리자 elevation을 거부한다. 이는 관리자 권한이 부족해서가 아니라 일반 사용자 VBoxSVC와 관리자 VBoxSVC가 분리되어 ownership 및 session lock이 엇갈리는 것을 막기 위한 제품 계약이다. 같은 state DB를 제어할 때는 처음 claim한 동일 Windows user SID와 Medium-integrity context를 유지한다.

### 4.1 반드시 일반 사용자 PowerShell에서 실행하는 명령

- `iso register|scan`
- `base create|resume|destroy` — dry-run 포함
- `branch create|clone|resume|abandon|stop|start|identity|screenshot|powershell|destroy`
- `status`
- `snapshot create|checkout|verify|reconcile|delete|test|payload-test`
- `snapshot list|tree|current|show --live`
- `snapshot backup create|verify|delete` — backup delete dry-run 포함
- 모든 `agent` 명령
- `debug guest enable|disable|status`, 공개 `debug status`
- 모든 `driver`, `collect`
- `file put|get` — overwrite dry-run 포함
- `payload stage`; confirm된 `payload run|run-recover|delete`
- `operation resume`
- top-level compatibility `destroy`

### 4.2 elevation과 관계없이 실행 가능한 명령

여기서 “가능”은 부수효과가 없다는 뜻이 아니다. 일부 명령은 DB, cursor 또는 host 파일을 변경한다.

- `doctor`, `project *`, `privilege status`, `credential *`
- `iso list|inspect`, `base status`
- `operation list|show|watch|cancel|recover`
- `kb candidates|status|select|reject`
- `use`, `current`, `branch history`
- `artifact list|verify|export|prune`
- stored-only snapshot view, `snapshot protect|protections|unprotect`
- `snapshot backup unbind`, `snapshot test-recover`
- `debug prepare|connection`
- `file root`
- `payload list|show|runs|run-show`; `payload run --dry-run`

Agent가 privilege 오류를 만났을 때 elevation을 추가하는 방식으로 해결하면 안 된다. 일반 PowerShell을 새로 열고 같은 사용자, workspace와 DB를 명시해 재실행한다. 반대로 host debugger가 elevation을 필요로 하면 WinBranch가 아니라 사용자가 `debug connection` 출력 명령을 적절한 별도 host shell에서 실행한다.

## 5. 출력, progress, 오류와 종료 코드

### 5.1 성공 출력

Human mode는 간결한 summary를 출력한다. `--verbose`는 같은 summary 뒤에 전체 JSON을 붙인다. 자동화는 `--json`만 사용한다. 성공 object에는 CLI가 다음 필드를 추가한다.

```json
{
  "target_selection": {
    "project_id": "...",
    "project_source": "argument",
    "branch_id": "...",
    "branch_source": "argument"
  },
  "output_context": {
    "schema_version": 1,
    "read_semantics": "mutation",
    "locale": "en",
    "human_mode": "concise"
  }
}
```

원래 payload가 object일 때 이 필드가 삽입된다. Agent는 command 이름만 보고 read-only 여부를 추정하지 말고 `output_context.read_semantics`도 대조한다.

| `read_semantics` | 의미 |
|---|---|
| `pure-state-read` | 저장 DB 또는 결정적 안내만 읽고 live backend를 변경하지 않음 |
| `live-probe-no-persist` | live backend나 host 파일을 관찰하지만 그 관찰을 DB에 persist하지 않음 |
| `refresh-and-persist` | live/host 관찰 결과를 저장하거나 append함 |
| `mutation` | DB, VM, guest, cursor 또는 host filesystem 상태를 변경할 수 있음 |

`branch identity`는 실행 중 guest를 조회하면 identity를 DB에 저장하고 `branch.identity.refresh` operation을 남기므로 `refresh-and-persist`다. PoweredOff일 때 stored identity를 반환하더라도 명령 계약은 동일하다.

`payload list|show|runs|run-show`와 `payload run --dry-run`은 VM에 접속하지 않는 pure state read다. `payload run-recover|delete --dry-run`은 liveness·manifest를 확인하는 live probe이고 DB를 변경하지 않는다. `payload stage`, confirm된 `payload run|run-recover|delete`, `snapshot payload-test`가 VirtualBox/guest side effect를 수행한다.

### 5.2 progress stream

장시간 작업은 다음 패턴으로 실행한다.

```powershell
& $wb branch resume <branch> --explicit --project <project> `
  --workspace $workspace --state-db $stateDb --json --events jsonl
```

- progress: stderr의 한 줄당 하나인 JSON object
- final success 또는 `--json` error envelope: stdout
- progress `kind`: `winbranch_progress`
- 주요 필드: `schema_version`, `operation_id`, `source`, `checkpoint`, `status`, `stage`, `payload`, `emitted_at`
- `password`, `secret`, `token` 및 `*_password`, `*_secret` 값은 progress에서 `[REDACTED]` 처리된다. Hash와 credential/request ID는 증거이므로 유지될 수 있다.

stdout과 stderr를 한 파일로 합치면 final JSON parser가 깨진다. 두 stream을 분리 보관하고, secret reveal 결과는 어느 로그에도 남기지 않는다.

### 5.3 오류 envelope와 exit code

`--json` 오류는 stdout에 다음 envelope로 출력된다.

```json
{
  "schema_version": 1,
  "kind": "winbranch_error",
  "code": "PLAN_STALE",
  "category": "precondition",
  "locale": "en",
  "message_key": "error.plan_stale",
  "message": "...",
  "technical_message": "...",
  "retryable": false,
  "safe_state": "NO_UNCONFIRMED_SIDE_EFFECTS",
  "operation_id": "op-...",
  "target": {},
  "details": {},
  "next_actions": []
}
```

Human 오류는 stderr로 출력된다. Machine 판단은 `code`, `category`, `retryable`, `safe_state`, `operation_id`, `next_actions`를 사용하고 번역 가능한 `message` text를 분기 조건으로 사용하지 않는다.

| category | exit | 처리 원칙 |
|---|---:|---|
| `usage` | 2 | 인수/대상 명시 수정, 재시도 전 help 확인 |
| `precondition` | 3 | 상태를 다시 읽고 blocker 해결; blind retry 금지 |
| `busy` | 4 | owner operation을 show/watch; lock 강탈 금지 |
| `user-action` | 5 | `next_actions`와 보존된 evidence에 따라 명시 조치 |
| `transient` | 6 | `status`와 operation checkpoint 확인 후 제한 재시도 |
| `invariant` | 70 | 상태·DB·artifact를 보존하고 mutation 중단 |
| 그 외 | 1 | 일반 실패 |

현재 retryable code는 `ENVIRONMENT_BLOCKED`, `GUEST_CONTROL_UNAVAILABLE`, `HOST_MEMORY_BLOCKED`, `OPERATION_TIMEOUT`, `TRANSPORT_UNAVAILABLE`이다. `retryable=true`도 즉시 같은 create를 반복하라는 뜻이 아니다. source operation과 persisted resource가 있으면 resume 경로를 사용한다.

## 6. 공개 명령의 효과 분류

아래 표는 현재 `command_read_semantics` 구현과 일치하는 전체 분류다. 옵션에 따라 의미가 달라지는 명령을 구분했다.

| 분류 | 명령 |
|---|---|
| `pure-state-read` | `privilege status`; `project list|current`; `credential status|reveal`; `iso list|inspect`; `base status`; `operation list|show|watch`; `kb candidates|status`; `current`; `branch history`; `artifact list`; `snapshot list|tree|current|show` without `--live`; `snapshot protections`; `debug prepare|connection`; `file root`; `payload list|show|runs|run-show`; `payload run --dry-run` |
| `live-probe-no-persist` | `doctor`; `status`; snapshot views with `--live`; `agent tcp status|active|journal`; `agent diagnostics`; `debug guest status`; `debug status`; `artifact verify`; `artifact prune --dry-run`; `base destroy --dry-run`; `branch abandon --dry-run`; `branch stop --force --dry-run`; overwrite `file put|get --dry-run`; `snapshot checkout|delete|unprotect --dry-run`; `snapshot backup unbind|delete --dry-run` |
| `refresh-and-persist` | `iso register|scan`; `branch identity`; `snapshot reconcile` |
| `mutation` | 위 표의 나머지 공개 명령 및 confirm 실행 |

이 분류는 위험도와 동일하지 않다. 예를 들어 `credential reveal`은 pure read지만 secret을 노출하고, `artifact export`는 VirtualBox를 쓰지 않지만 host filesystem을 변경한다. 반대로 `snapshot backup delete --dry-run`은 저장 상태를 바꾸지 않지만 정확한 live VM/ownership/path 검사를 위해 VirtualBox 일반 사용자 context가 필요하다.

## 7. Credential, ISO와 base 준비

### 7.1 Guest administrator credential

Recipe는 password를 직접 포함하지 않고 `windows.credential_id`를 참조한다.

```powershell
& $wb credential set <credential-id> --username <guest-user> `
  --workspace $workspace --state-db $stateDb
& $wb credential status <credential-id> `
  --workspace $workspace --state-db $stateDb --json
```

`credential set`은 terminal에서 password를 대화식으로 읽는다. Password는 최소 15자이며 ASCII uppercase, lowercase, digit, symbol을 각각 하나 이상 포함해야 한다.

현재 제품 정책상 guest credential은 Windows Credential Manager가 아니라 SQLite `plaintext_credentials` table에 평문으로 저장된다. Scope는 project/branch가 아닌 global guest-admin이다. 따라서 다음을 적용한다.

- state DB와 그 backup을 secret material로 취급한다.
- filesystem ACL, BitLocker 또는 동등한 disk protection을 적용한다.
- DB, `credential reveal`, `debug connection --show-credential` 출력물을 CI artifact나 일반 log에 남기지 않는다.
- 서로 다른 신뢰 영역이 같은 state DB를 공유하지 않게 한다.

Credential이 없을 때 base provisioning의 `ensure_credential`은 strong random password를 생성해 같은 plaintext store에 저장할 수 있다. 미리 `credential set`을 실행하면 사용자가 정한 secret을 사용한다. 어느 경우든 `credential status`의 `present`, `username`, `scope`, `store_target`, `secret_revealed=false`를 확인한다.

의도적으로 password를 확인해야 할 때만 reveal을 사용한다.

```powershell
& $wb credential reveal <credential-id> `
  --workspace $workspace --state-db $stateDb
```

stdout이 interactive terminal이 아니면 `SECRET_REDIRECT_BLOCKED`가 발생한다. 보호된 목적지로 redirect할 책임을 명시적으로 수용한 경우에만 `--allow-redirect`를 추가한다.

### 7.2 Windows ISO

```powershell
& $wb iso scan --workspace $workspace --state-db $stateDb --json
& $wb iso register <iso-path> --workspace $workspace --state-db $stateDb --json
& $wb iso list --workspace $workspace --state-db $stateDb --json
& $wb iso inspect <iso-id> --workspace $workspace --state-db $stateDb --json
```

`register`와 `scan`은 path, 크기, SHA-256, inspection 결과를 저장한다. `list`와 `inspect`는 재검사하지 않는다. 같은 path의 내용이 바뀌었다면 과거 record를 신뢰하지 말고 다시 register하여 fresh ID/evidence를 사용한다. WinBranch는 원본 ISO를 이동·수정·삭제하지 않는다.

### 7.3 Base recipe v2

최소 출발점은 `recipes/base-minimal.example.yaml`이다. 현재 schema의 핵심 제약은 다음과 같다.

| 필드 | 제약/기본값 |
|---|---|
| `schema_version` | 정확히 `2` |
| `project`, `base_id` | `[A-Za-z0-9_-]+` |
| `snapshot_name` | `frozen-base`만 허용, 기본값 동일 |
| `iso` | `id` 또는 `path` 중 정확히 하나 |
| `vm.name` | `[SEALED] ` prefix 필수 |
| `vm.cpu` | 1–32, 기본 1 |
| `vm.memory_mb` | 2048–131072, 기본 2048 |
| `vm.disk_gb` | 32–2048, 기본 32 |
| `vm.firmware` | `bios` 또는 `efi`, 기본 `bios` |
| `vm.group` | `/WinBranch/Templates` |
| `windows.username`, `windows.credential_id` | 필수 |
| `windows.hostname` | 있으면 최대 15자 |
| `windows.install_guest_additions` | `true`만 허용 |
| `guest_agent.service_name` | `WinBranchAgent` |
| `timeouts.install_seconds` | 양수, 기본 7200 |
| `timeouts.guest_control_seconds` | 양수, 기본 900 |
| `resources.max_running_branches` | 1–16, 기본 1; project 안에서 동시에 Running인 branch 상한 |
| `resources.min_host_free_after_start_mb` | 최소 1024, 기본 4096 |

Unknown field는 거부된다. `edition`, `image_index`, locale/language/country/keyboard/time zone, product key는 필요할 때 명시한다. Product key가 포함된 recipe 역시 secret material로 취급한다.

### 7.4 Base create, resume와 status

```powershell
& $wb base create --spec <recipe.yaml> `
  --workspace $workspace --state-db $stateDb --json --events jsonl
& $wb base status <base-id> --explicit --project <project> `
  --workspace $workspace --state-db $stateDb --json
```

`base create`는 recipe에서 project/base target을 읽으므로 `--project`가 필수가 아니다. Pipeline은 ISO fingerprint, VM resource와 ownership, unattended Windows 설치, Guest Additions, LocalSystem agent, update/recovery policy, guest BCD serial target, 정상 종료, cold `frozen-base` snapshot과 seal을 checkpoint별로 기록한다.

중단된 base를 같은 `base create`로 재생성하지 않는다.

```powershell
& $wb base resume <base-id> --explicit --project <project> `
  --workspace $workspace --state-db $stateDb --json --events jsonl
```

Persisted recipe를 쓰는 것이 기본이다. 호환되는 recipe를 다시 명시해야 할 때만 `--spec <recipe.yaml>`을 추가한다. `base status`는 stored record만 읽으므로 실제 VM drift 판단에는 `status --json`과 `doctor`도 사용한다.

## 8. Branch lifecycle와 KB workflow

### 8.1 Control/update branch 생성

```powershell
& $wb branch create --base <base-id> --name control `
  --explicit --project <project> --workspace $workspace --state-db $stateDb `
  --json --events jsonl
& $wb branch create --base <base-id> --kb KB5008212 --name kb5008212 `
  --explicit --project <project> --workspace $workspace --state-db $stateDb `
  --json --events jsonl
```

`--name`을 생략하면 control은 `<base>-control`, KB branch는 `<base>-<lowercase-kb>` 형태의 결정적 ID를 만든다. Branch는 stored sealed-base snapshot UUID에서 `MachineState + Link` linked clone으로 생성되며 새 VM UUID/MAC, ownership, differencing-medium ancestry를 확인한다.

같은 ID의 incomplete branch가 있으면 새 clone을 만들지 않고 `BRANCH_RESUME_REQUIRED`로 중단한다. 이때 다음을 사용한다.

```powershell
& $wb branch resume <branch> --explicit --project <project> `
  --workspace $workspace --state-db $stateDb --json --events jsonl
```

### 8.2 `branch resume`의 정확한 의미

`branch resume`은 read-only 명령이 아니라 cancellable `branch.resume` mutation이다. 인수는 branch ID 하나뿐이며, 저장된 branch의 base/recipe/requested KB/VM와 operation evidence를 이용한다. 다음 중 필요한 checkpoint부터 재개할 수 있다.

- clone 또는 VM ownership 확인
- guest boot, Guest Additions와 LocalSystem agent 준비
- control branch의 verification과 `READY` 전환
- KB candidate 재조회와 persisted decision 소비
- prerequisite 또는 main update download/install/reboot/verify

따라서 `kb select|reject` 다음의 `branch resume`은 단순히 결정을 “확정”하는 명령이 아니다. 실제 network, package, guest와 reboot side effect가 시작될 수 있다. 실행 전에 `kb status --json`, `status --json`, active operation/lock, host memory를 확인한다.

### 8.3 Power와 identity

```powershell
& $wb branch start --branch <branch> --explicit --project <project> --json
& $wb branch stop --branch <branch> --explicit --project <project> --json
& $wb branch identity --branch <branch> --explicit --project <project> --json
```

`branch start`는 `VERIFIED` materialization과 memory policy를 요구한다. `branch stop`은 정상 shutdown을 우선하며 lifecycle intent를 변경하지 않는다. 정상 종료가 불가능하고 강제 전원을 명시적으로 수용할 때만 다음 2단계를 사용한다.

```powershell
& $wb branch stop --branch <branch> --force --dry-run `
  --explicit --project <project> --json
& $wb branch stop --branch <branch> --force --confirm-plan <plan-hash> `
  --explicit --project <project> --json
```

`branch identity`는 Running VM에서는 LocalSystem agent를 통해 live Windows release/build/edition/architecture를 읽고 stored branch identity를 갱신한다. PoweredOff VM은 시작하지 않고 `source=stored_branch` 또는 `source=stored_sealed_base`, `live=false`와 stale warning을 반환한다. 이 명령의 read semantics가 `refresh-and-persist`인 이유다.

### 8.4 KB candidate와 사용자 결정

```powershell
& $wb kb candidates --branch <branch> --explicit --project <project> --json
& $wb kb status --branch <branch> --explicit --project <project> --json
```

Selector는 requested KB, recipe hash, guest identity, 정렬된 Microsoft Catalog candidate set을 fingerprint로 묶는다. OS family/release/build/UBR, architecture, package type, product, preview/dynamic/.NET 제외와 GUID를 검사하며 정확히 한 candidate만 남으면 자동 선택한다. 0개 또는 여러 개면 durable diagnostics를 남기고 `NEEDS_USER_ACTION`에서 멈춘다.

Candidate별 diagnostics를 확인한 뒤 operator override가 필요하면 정확한 GUID를 사용한다.

```powershell
& $wb kb select --branch <branch> --guid <catalog-guid> `
  --explicit --project <project> --json
& $wb kb reject --branch <branch> --guid <catalog-guid> --reason <reason> `
  --explicit --project <project> --json
```

Select/reject는 package를 다운로드하거나 설치하지 않는다. 둘 다 현재 fingerprint에 결정과 receipt를 저장하는 DB mutation이며 safe state는 `NO_PACKAGE_DOWNLOADED_OR_INSTALLED`다.

- select는 GUID를 `USER_SELECTED`로 저장하며 다음 resume에서 동일 fingerprint와 fresh candidate set을 통과하면 `selection_source=user_approval`로 사용한다.
- reject는 해당 fingerprint에 GUID와 reason을 저장하고 selection을 비운다. 다음 resume은 reject된 GUID를 제외하고 결정적 filter를 다시 적용한다.
- recipe, guest identity 또는 candidate set이 변해 fingerprint가 달라지면 기존 select/reject 결정은 사용하지 않는다.

결정 후 실제 진행 명령은 `branch resume`이다.

```powershell
& $wb branch resume <branch> --explicit --project <project> `
  --json --events jsonl
```

Resume의 KB 단계는 다음 순서다.

1. 현재 materialization, branch/VM ownership, memory policy를 검사한다.
2. 요청 KB가 이미 설치되었는지 확인하고, 있으면 package side effect 없이 `VERIFIED_REUSED`로 끝낸다.
3. required prerequisite가 있으면 main KB 선택 결정을 적용하기 전에 prerequisite를 결정적으로 선택하고 download/install, 필요한 reboot, verify까지 수행할 수 있다.
4. Fresh identity와 candidate set으로 approval fingerprint를 다시 계산한다.
5. 동일 fingerprint의 select 또는 reject 결정을 적용하거나 결정적 selector를 실행한다.
6. main candidate가 정확히 하나로 확정된 뒤에만 정확히 하나의 MSU를 다운로드하고 expected size와 SHA-256을 확인한 뒤 설치한다.
7. Installer가 요구하면 agent를 통해 reboot하고 Guest Additions/agent를 다시 검증한다.
8. 마지막으로 HotFix/package 증거와 guest identity를 확인하고 KB `VERIFIED`, branch `READY`를 기록한다.

“side effect 없음”을 판단할 때는 요청한 main KB package와 prerequisite를 구분해야 한다. Main candidate가 아직 모호해도 guest가 요구하는 prerequisite는 먼저 설치될 수 있다. `kb status --json`, operation checkpoint와 receipt를 함께 읽는다.

| 결과 | main KB side effect | Agent의 다음 행동 |
|---|---|---|
| 이미 설치됨 | 없음 | `VERIFIED_REUSED`, branch `READY` 확인 |
| fresh candidate가 정확히 하나 | download/install 및 필요 시 reboot 가능 | 최종 verify와 receipt 확인 |
| candidate 0개/여러 개 | 없음 | diagnostics 검토 후 select/reject 또는 recipe/guest 수정 |
| 승인 GUID가 fresh set에 없음 | 없음 | `KB_APPROVAL_INVALID`; 새 candidate와 fingerprint 검토 |
| download/install/reboot/verify 중 실패 | checkpoint에 따라 일부 가능 | source operation show 후 documented resume 사용 |

### 8.5 Incomplete branch abandon

재개하지 않을 incomplete branch는 resource retention을 명시한다.

```powershell
& $wb branch abandon <branch> --policy keep --reason <reason> --dry-run `
  --explicit --project <project> --json
& $wb branch abandon <branch> --policy keep --reason <reason> `
  --confirm-plan <plan-hash> --explicit --project <project> --json
```

Policy 의미는 다음과 같다.

- `keep`: 현재 power/resource를 보존하고 abandon evidence를 남긴다.
- `archive`: VM/media/evidence를 보존하지만 cold PoweredOff를 요구한다.
- `delete`: branch destroy policy로 연결되어 owned VM/media를 회수한다.

Reason은 operation evidence에 영구 기록된다. Plan을 만든 뒤 power, ownership, dependency가 변하면 confirm은 `PLAN_STALE`로 거부된다.

## 9. Operation 관찰, 취소와 복구

주요 mutation은 side effect 전에 durable operation을 생성하고 resource keys를 한 transaction에서 lock한다. Cursor 변경, credential/ISO, base/branch/snapshot/agent/file/artifact 작업도 해당된다. `operation cancel|recover`는 새 작업을 만드는 대신 기존 operation의 상태를 제어한다.

Operation은 owner PID, process creation time, SID, attempt, request, previous lifecycle, checkpoint, heartbeat, cancellable, safe state, error와 terminal receipt를 저장한다.

### 9.1 조회와 대기

```powershell
& $wb operation list --explicit --project <project> --json
& $wb operation list --branch <branch> --explicit --project <project> --json
& $wb operation show <operation-id> --workspace $workspace --state-db $stateDb --json
& $wb operation watch <operation-id> --interval-ms 1000 --timeout-seconds 600 `
  --workspace $workspace --state-db $stateDb --json
```

`operation list`는 project가 필요하지만 `show|watch`는 operation ID에서 target을 해석한다. `watch`의 polling 최소값은 100 ms, 기본값은 1000 ms다. `--timeout-seconds`를 생략하면 terminal 상태까지 기다린다. Watch timeout은 source mutation을 취소하지 않는다.

Agent는 성공을 다음처럼 판정한다.

- operation `status`가 terminal인지 확인한다.
- `SUCCEEDED`이면 receipt의 `outcome`, `subject_status`, before/after/changes와 hash를 확인한다.
- `FAILED` 또는 `INTERRUPTED`이면 error code, checkpoint, `safe_state`, `next_actions`를 확인한다.
- resource lock이 terminal operation에 남아 있다고 추정해 직접 DB를 수정하지 않는다. `operation show`와 recover 조건을 따른다.

### 9.2 Cooperative cancel

```powershell
& $wb operation cancel <operation-id> `
  --workspace $workspace --state-db $stateDb --json
```

Cancel은 같은 owner user SID만 요청할 수 있고 cancellable operation에만 유효하다. 상태는 `CANCEL_REQUESTED`가 되며 실행 owner는 persisted safe checkpoint에서 멈춘다. Cancel 응답 직후 VM이 원상 복귀했다고 가정하지 말고 `operation watch`로 terminal 상태와 receipt를 확인한다.

### 9.3 Stale lock recover

```powershell
& $wb operation recover <operation-id> --stale-after-seconds 30 `
  --workspace $workspace --state-db $stateDb --json
```

최소 stale threshold는 15초, 기본값은 30초다. Recover는 다음을 모두 검증한다.

- source가 `RUNNING` 또는 `CANCEL_REQUESTED`
- 현재 사용자 SID가 owner와 동일
- heartbeat age가 threshold 이상
- owner PID와 process creation time이 더 이상 같은 live process를 가리키지 않음

Owner가 살아 있거나 process 정보를 안전하게 읽을 수 없으면 lock을 회수하지 않는다. 성공한 recover는 operation을 interrupted terminal 상태로 만들고 lock을 해제하지만 side effect를 replay하거나 rollback하지 않는다.

### 9.4 Workflow resume과 operation resume의 차이

- `base resume <base-id>`: persisted base workflow를 이어간다.
- `branch resume <branch-id>`: persisted branch/KB workflow를 이어간다.
- `operation resume <operation-id>`: FAILED/INTERRUPTED source operation의 journal과 live evidence를 이용해 새 tracked recovery attempt를 만든다.

```powershell
& $wb operation resume <operation-id> `
  --workspace $workspace --state-db $stateDb --json --events jsonl
```

현재 `operation resume`이 지원하는 source operation은 다음뿐이다.

- `base.create`, `base.resume`
- `branch.create`, `branch.resume`
- `snapshot.create`, `snapshot.checkout`, `snapshot.verify`, `snapshot.reconcile`, `snapshot.delete`
- `branch.clone.snapshot`
- `snapshot.backup.create`, `snapshot.backup.verify`

다른 mutation은 `OPERATION_RESUME_UNSUPPORTED`다. Policy/confirm 작업은 fresh dry-run으로 다시 계획하고, snapshot test cleanup은 `snapshot test-recover`를 사용한다.

## 10. Snapshot 모델과 조회

### 10.1 핵심 모델

WinBranch snapshot은 cold `PoweredOff`, non-Saved point만 관리한다. 다음 상태를 분리한다.

- managed snapshot tree: 이름/UUID/parent와 availability가 있는 immutable point
- working-state node: 현재 snapshot 아래의 수정 가능한 head
- materialization: checkout/clone 결과가 branch instance에 적용된 기록
- verification: materialization의 `PENDING`, `VERIFIED`, `DRIFTED`
- observation: stored state와 live VirtualBox topology의 append-only 비교 증거
- lifecycle: update workflow의 장기 상태
- capability: debug, optional agent TCP 등 독립 기능 상태

Power, debug, collect, driver, file 작업 성공은 `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED` lifecycle을 자동으로 `READY`로 올리지 않는다. `PENDING`/`DRIFTED` materialization은 guest-dependent mutation을 공통 차단한다.

Snapshot 이름은 1–64자의 ASCII letter, digit, `.`, `_`, `-`만 허용한다. 이름은 case-insensitive이며 삭제 후 tombstone에 남아 재사용되지 않는다. 하나의 tree는 최대 200 node이며 mutation evidence를 조용히 truncate하지 않는다.

### 10.2 Stored view와 live view

```powershell
& $wb snapshot list --branch <branch> --explicit --project <project> --json
& $wb snapshot tree --branch <branch> --explicit --project <project> --json
& $wb snapshot current --branch <branch> --explicit --project <project> --json
& $wb snapshot show <snapshot> --branch <branch> --explicit --project <project> --json
```

위 명령은 기본적으로 SQLite만 읽는다. `--live`를 추가하면 VirtualBox topology를 stable double-read하여 current pointer, modified bit, power/session, attachment chain과 drift를 비교하지만 persist하지 않는다.

```powershell
& $wb snapshot tree --branch <branch> --live `
  --explicit --project <project> --json
```

용도는 다음처럼 나눈다.

- `list`: managed records와 availability 중심
- `tree`: parent/child와 별도 working node 시각화
- `current`: materialization head, verification/assurance와 next actions
- `show`: 한 snapshot의 state bundle, attachments와 문맥

외부에서 만든 snapshot은 자동 adopt/rename/delete하지 않는다. Live 결과가 `foreign`, `external drift`, `missing`, `orphaned marker`, backend unknown을 보이면 mutation을 멈추고 reconcile evidence를 남긴다.

```powershell
& $wb snapshot reconcile --branch <branch> `
  --explicit --project <project> --json
```

`reconcile`은 observation을 append하고 안전한 drift/materialization 상태만 persist한다. 외부 resource ownership을 추정하지 않는다.

## 11. Snapshot 생성, checkout, verify와 clone

### 11.1 Create

```powershell
& $wb snapshot create <name> --description <description> --branch <branch> `
  --explicit --project <project> --json --events jsonl
```

VM은 cold여야 한다. Running owned VM을 정상 종료하고 계속하려면 `--stop`을 추가한다. Saved state는 자동 폐기하지 않는다. Create는 live tree/ownership/disk headroom을 검증하고 state bundle과 attachment chain을 저장한다. Secret/token/private key material은 snapshot state bundle에 넣지 않는다.

### 11.2 Checkout과 working-state 보호

먼저 side-effect-free plan을 읽는다.

```powershell
& $wb snapshot checkout <snapshot> --branch <branch> --dry-run `
  --explicit --project <project> --json
```

Working state가 수정되지 않았다면 cold 상태에서 직접 checkout할 수 있다. 수정되었다면 둘 중 하나를 명시한다.

보존:

```powershell
& $wb snapshot checkout <snapshot> --branch <branch> `
  --preserve-current-as <new-snapshot-name> `
  --explicit --project <project> --json --events jsonl
```

폐기 승인:

```powershell
& $wb snapshot checkout <snapshot> --branch <branch> `
  --discard-working-state --confirm-plan <plan-hash> `
  --explicit --project <project> --json --events jsonl
```

`--dry-run`은 `--stop`과 함께 쓸 수 없다. 실행 시 Running VM을 정상 종료하려면 실제 checkout에 `--stop`을 붙인다. Preserve와 discard는 상호 배타다. Plan hash에는 branch instance, target UUID, working fingerprint/modified bit, 보존/폐기 선택과 disk evidence가 포함된다.

Checkout은 target을 restore한 뒤 UART, NAT redirect, agent transport를 다시 격리하고 materialization을 `PENDING`으로 기록한다. Checkout 성공만으로 guest identity, KB, debug 또는 transport가 신뢰되는 것이 아니다.

### 11.3 Verify

```powershell
& $wb snapshot verify --branch <branch> `
  --explicit --project <project> --json --events jsonl
```

일반 checkout materialization은 cold structural/transport 검증만으로 verify할 수 있다. Guest까지 boot하여 identity, KB policy, Guest Additions, agent를 검증하고 원래 stable power 상태로 되돌리려면 다음을 사용한다.

```powershell
& $wb snapshot verify --branch <branch> --start-and-return `
  --explicit --project <project> --json --events jsonl
```

Clone-origin materialization은 `--start-and-return`이 필수다. `DRIFTED` materialization은 같은 head에서 verify로 되살리지 않는다. Managed snapshot을 checkout하여 새 `PENDING` materialization을 만든 뒤 검증한다.

### 11.4 Snapshot branch clone

Immutable snapshot에서 clone:

```powershell
& $wb branch clone --source-branch <source-branch> `
  --source-snapshot <snapshot> --name <target-branch> --mode linked `
  --explicit --project <project> --json --events jsonl
```

현재 working state를 visible checkpoint로 먼저 남겨 clone:

```powershell
& $wb branch clone --source-branch <source-branch> --source-working `
  --checkpoint <checkpoint-name> --name <target-branch> --mode full `
  --explicit --project <project> --json --events jsonl
```

- `--source-snapshot`과 `--source-working`은 상호 배타다.
- `--source-working`은 `--checkpoint`를 반드시 요구하며 protected clone anchor를 만든다.
- Source가 Running이면 actual clone에 `--stop`을 명시할 수 있다.
- `linked`가 기본값이며 source snapshot에 dependency를 남긴다. Linked chain depth는 최대 8이고 자동 full 변환은 없다.
- `full`은 independent medium capacity와 source medium/path 독립성을 확인한다.
- 기본적으로 새 `PENDING` target을 project cursor로 선택한다. Cursor를 유지하려면 `--no-use`를 사용한다.
- Target은 `snapshot verify --start-and-return` 전까지 guest-dependent 작업이 차단된다.

## 12. Snapshot protection과 delete

### 12.1 Protection 조회와 추가

```powershell
& $wb snapshot protections <snapshot> --branch <branch> `
  --explicit --project <project> --json
& $wb snapshot protect <snapshot> --branch <branch> `
  --explicit --project <project> --json
```

`snapshot protect`는 unscoped `USER` reason을 추가한다. `--require-backup <backup-id>`를 함께 쓰면 해당 snapshot의 hash-verified 및 restore-drilled backup인지 확인한 뒤 `BACKUP_REQUIRED:<backup-id>`도 추가한다. 한 번의 protect가 USER와 BACKUP_REQUIRED를 함께 만들 수 있다는 점에 주의한다.

Delete blocker에는 다음 종류가 있다.

- `USER`
- snapshot role
- child/current/current ancestor 관계
- `CLONE_DEPENDENCY`
- `BACKUP_REQUIRED:<backup-id>`

### 12.2 USER reason 제거

```powershell
& $wb snapshot unprotect <snapshot> --branch <branch> --dry-run `
  --explicit --project <project> --json
& $wb snapshot unprotect <snapshot> --branch <branch> `
  --confirm-plan <plan-hash> --explicit --project <project> --json
```

이 명령은 정확히 unscoped `USER` reason만 제거한다. Role, clone dependency, `BACKUP_REQUIRED`는 제거하지 않는다.

### 12.3 Snapshot delete

```powershell
& $wb snapshot delete <snapshot> --branch <branch> --dry-run `
  --explicit --project <project> --json
& $wb snapshot delete <snapshot> --branch <branch> `
  --confirm-plan <plan-hash> --explicit --project <project> --json
```

삭제 대상은 managed, available, non-current leaf여야 하며 child/dependency/protection blocker가 없어야 한다. Confirm은 stable live tree, current/modified state, attachment chain, blocker set과 plan freshness를 다시 검사한 뒤 VirtualBox snapshot/medium merge를 수행한다.

삭제 후 DB row는 지우지 않고 `DELETED` tombstone과 receipt를 남긴다. 이름은 계속 예약된다. Host artifact는 삭제되거나 rewind되지 않는다. Recursive/range delete는 지원하지 않는다.

## 13. Snapshot test

### 13.1 제한된 PowerShell profile test

```powershell
& $wb snapshot test <snapshot> --branch <branch> `
  --profile <test-profile.ps1> --results C:\absolute\results-root `
  --explicit --project <project> --json --events jsonl
```

Test는 source VM에서 in-place로 실행하지 않는다. Snapshot-derived disposable branch를 만들고 allowlisted profile을 실행한 뒤 결과를 외부 absolute root에 atomic commit한다. 이어서 disposable branch 내부의 test return point로 복원·검증한 뒤 disposable VM을 파기한다. Source branch와 source snapshot은 시작하거나 변경하지 않는다.

### 13.2 Clean snapshot payload test

같은 immutable snapshot에서 매번 새 guest를 만들고 host executable을 한 번만 실행하려면 다음 명령을 사용한다.

```powershell
& $wb snapshot payload-test <snapshot> `
  --source C:\tests\afd-race-review.exe `
  --name afd-race-review.exe `
  --arg 4444 --arg 1000 `
  --timeout-seconds 900 `
  --execution-profile unrestricted-system `
  --results C:\absolute\results-root `
  --branch <branch> --explicit --project <project> `
  --safe 1536 --json --events jsonl
```

Directory payload에는 `--entry <root-relative-executable>`을 추가한다. `restricted` profile은 낮은 권한 runner가 아직 없으므로 사용할 수 없다. `unrestricted-user`와 `unrestricted-system`의 권한·content policy는 일반 `payload run`과 동일하다.

이 명령은 한 operation 안에서 다음 순서를 수행한다.

1. Host source의 전체 regular-file manifest와 SHA-256을 고정한다.
2. Source snapshot에서 고유 linked disposable branch를 만들고 `VERIFIED` 상태까지 검증한다.
3. Disposable branch에 test return point를 만든 뒤 VM을 memory admission을 거쳐 시작한다.
4. Payload를 disposable exchange에만 stage하고 guest에서 manifest와 entry hash를 다시 확인한다.
5. Exact argv, working directory, identity와 timeout으로 한 번 실행한다.
6. Captured stdout/stderr bytes를 `<test-run-id>.stdout.bin`과 `<test-run-id>.stderr.bin`으로 `--results` 아래에 atomic write한다.
7. Result bundle/manifest를 외부 root에 commit한 뒤 VM을 정상 정지하고 test return point로 복원·검증한다.
8. Disposable branch/VM/media를 파기하고 receipt를 남긴다.

`plan.state_assurance`는 `CLEAN_EPHEMERAL_SNAPSHOT_CLONE_SINGLE_WORKLOAD`이다. 이것은 source snapshot으로부터 생성된 disposable guest에서 WinBranch가 stage한 payload를 한 번 실행했다는 보증이다. Payload가 background child를 남기거나 guest를 crash/reboot/disconnect하면 완전한 output을 얻지 못할 수 있으며, cleanup은 revert/destroy 경계로 회수된다.

정상 process exit와 exit code 0일 때 test가 `SUCCEEDED`다. Non-zero exit는 payload process 결과로는 정상 종료지만 snapshot test 판정은 `TEST_FAILED`이며, 외부 result evidence와 cleanup 결과를 남긴 뒤 오류를 반환한다.

실패 시 result export, revert 또는 cleanup 상태에 따라 run이 quarantined될 수 있다. Error envelope의 `details.run`, disposable branch/instance, result/recovery 경로와 `next_actions`를 보존한다.

```powershell
& $wb snapshot test-recover <test-run-id> `
  --explicit --project <project> --workspace $workspace --state-db $stateDb --json
```

`test-recover`는 disposable instance가 verifiably destroyed된 뒤 quarantined run을 terminalize한다. 아직 resource가 남아 있으면 안내된 branch destroy plan을 먼저 수행한다. Generic `operation resume`으로 test cleanup을 대체하지 않는다.

## 14. Snapshot backup, binding 해제와 실제 회수

### 14.1 Backup 생성

```powershell
& $wb snapshot backup create <snapshot> --branch <branch> `
  --destination C:\WinBranchBackupRoot `
  --explicit --project <project> --json --events jsonl
```

Destination은 사용자가 입력한 absolute root다. 제품은 그 아래 생성 operation 전용 `winbranch-backups/<operation-id>` 경로를 만들고 snapshot을 cold full-copy VM으로 export한다. Backup VM은 `/WinBranch/Backups` ownership/group과 operation marker로 식별된다.

한 개의 fixed filesystem이 C:뿐이어도 `--destination C:\...`처럼 별도 사용자 경로를 선택할 수 있다. 이때 계약은 “사용자가 입력한 경로”라는 logical failure domain이다. Source와 destination volume이 모두 C:이면 응답의 `physical_volume_separation=false`이며, 물리 disk/volume 장애 격리는 제공되지 않는다. Agent는 user-selected path와 physical separation을 같은 의미로 보고해서는 안 된다.

Create 성공은 export와 manifest 생성 성공이지 복구 가능성 검증 완료가 아니다. `verified_at`과 restore drill evidence는 아직 없을 수 있다.

### 14.2 Hash verify와 restore drill

```powershell
& $wb snapshot backup verify <backup-id> `
  --explicit --project <project> --json --events jsonl
& $wb snapshot backup verify <backup-id> --restore-drill `
  --explicit --project <project> --json --events jsonl
```

첫 명령은 manifest/payload를 독립 re-hash하고 evidence를 저장한다. `--restore-drill`은 isolated disposable full-copy target을 boot하여 guest를 검증하고 정상 종료한 뒤 제거한다. Restore drill은 cancellable이며 memory admission을 적용한다. Source backup 자체는 cold 상태를 유지하고 UART/NAT redirect가 없어야 한다.

`snapshot protect <snapshot> --require-backup <backup-id>`는 backup이 같은 snapshot에 속하고 hash verification과 restore drill evidence를 모두 가진 경우에만 허용된다.

### 14.3 `BACKUP_REQUIRED` binding 해제

`snapshot unprotect`는 USER reason만 제거하므로 `BACKUP_REQUIRED`를 없앨 수 없다. Exact backup binding은 다음 별도 명령을 사용한다.

```powershell
& $wb snapshot backup unbind <backup-id> --dry-run `
  --explicit --project <project> --json
& $wb snapshot backup unbind <backup-id> --confirm-plan <plan-hash> `
  --explicit --project <project> --json
```

Dry-run은 backup/snapshot/branch-instance identity, manifest/evidence hash, restore drill hash, exact binding 존재 여부와 전체 blocker set을 `snapshot-backup-unbind-v1` plan hash에 묶는다. Confirm은 정확히 일치하는 `BACKUP_REQUIRED:<backup-id>` 한 건만 CAS로 제거한다.

`unbind`는 backup record·사용자가 선택한 backup 경로의 파일·source snapshot을 삭제하지 않는다. 또한 함께 생성되었을 수 있는 USER reason도 제거하지 않는다. 별도 snapshot delete plan이 source snapshot medium 회수를 담당하며, USER reason이 남아 있다면 먼저 `snapshot unprotect`를 수행해야 한다.

Unbind는 binding 대상 source branch instance가 active이고 source snapshot이 available일 때 실행한다. Snapshot을 먼저 tombstone하거나 branch를 파기하면 binding 해제 precondition을 만족하지 못할 수 있으므로 회수 순서를 지킨다.

### 14.4 Backup VM/files 회수

Binding 해제만으로 backup resource는 회수되지 않는다. Exact full-copy VM과 owned payload를 삭제하려면 다음을 실행한다.

```powershell
& $wb snapshot backup delete <backup-id> --dry-run `
  --explicit --project <project> --json
& $wb snapshot backup delete <backup-id> --confirm-plan <plan-hash> `
  --explicit --project <project> --json
```

Dry-run은 `snapshot-backup-delete-v1` plan hash에 다음을 고정한다.

- project, branch instance, backup ID와 source snapshot UUID
- manifest SHA-256
- user root와 exact operation-owned destination root
- backup VM UUID/name과 ownership marker
- registered/live cold state
- estimated reclaimed bytes
- exact `BACKUP_REQUIRED` binding 존재 여부와 blocker set

Binding이 남아 있으면 delete는 차단된다. Saved VM도 삭제하지 않으며, registered VM과 payload path가 어긋나는 drift에서는 추정 삭제를 하지 않는다. Confirm 직전에 plan을 다시 계산하여 hash가 달라지면 side effect 전에 `PLAN_STALE`로 멈춘다.

성공하면 full-clone VM/media와 exact `winbranch-backups/<operation-id>` directory만 제거한다. 사용자가 선택한 최상위 destination root는 보존한다. 이때 backup row에 `deleted_at`, delete operation/receipt를 tombstone으로 남긴다. 이미 삭제된 backup ID의 재삭제는 거부한다.

Source snapshot이 이미 tombstone이어도 unbound backup delete는 독립 실행될 수 있다. 그러나 앞서 설명한 이유로 `BACKUP_REQUIRED` binding은 source가 active/available할 때 먼저 해제해야 한다.

### 14.5 권장 전체 회수 순서

Source snapshot과 backup을 모두 회수할 때는 다음 순서를 사용한다.

```text
1. snapshot protections <snapshot>
2. snapshot backup unbind <backup-id> --dry-run
3. snapshot backup unbind <backup-id> --confirm-plan <fresh-hash>
4. snapshot unprotect <snapshot> --dry-run          # USER가 있을 때
5. snapshot unprotect <snapshot> --confirm-plan <fresh-hash>
6. snapshot backup delete <backup-id> --dry-run
7. snapshot backup delete <backup-id> --confirm-plan <fresh-hash>
8. snapshot delete <snapshot> --dry-run
9. snapshot delete <snapshot> --confirm-plan <fresh-hash>
10. snapshot protections/tree --live와 backup delete receipt 재확인
```

Backup만 회수하고 source snapshot은 보존하려면 1–3, 6–7만 수행한다. Source snapshot만 삭제하면서 backup은 보존하려면 binding을 해제하고 USER/dependency blocker를 해결한 뒤 snapshot delete를 수행하되 backup delete는 생략한다.

## 15. Kernel debug 책임 경계

Transport는 VirtualBox UART1 serial named pipe만 지원한다. KDNET, UDP relay, host-only kernel-debug network는 지원하지 않는다.

### 15.1 Guest 준비

Side-effect-free stored preflight:

```powershell
& $wb debug prepare --branch <branch> --explicit --project <project> --json
```

Guest BCD와 UART를 구성:

```powershell
& $wb debug guest enable --branch <branch> `
  --explicit --project <project> --json --events jsonl
& $wb debug status --branch <branch> --explicit --project <project> --json
```

Enable pipeline은 verified materialization/ownership/memory를 확인하고, Guest Additions/agent를 준비하고, guest BCD `debug on` 및 COM1/115200을 설정·검증하고, 정상 shutdown 뒤 cold UART1 IRQ 4/I/O `0x3F8` server named pipe를 구성하고, 재시작 검증 후 capability와 pipe를 저장한다.

끄려면 다음을 사용한다.

```powershell
& $wb debug guest disable --branch <branch> `
  --explicit --project <project> --json --events jsonl
```

Disable은 guest BCD off와 cold UART disable을 검증한다. Saved state를 암묵적으로 버리지 않는다. `debug guest status`와 `debug status`는 live probe이며 lifecycle을 승격하지 않는다.

### 15.2 Host debugger handoff

```powershell
& $wb debug connection --branch <branch> `
  --explicit --project <project> --json
```

`debug connection`은 backend나 process를 호출하지 않는 pure state read다. Stored pipe가 아직 없으면 branch ID에서 예정 pipe를 계산해 KD/WinDbg 명령 preview를 제공한다. 다음 필드를 구분한다.

- `ready_to_connect=false`: guest/UART 구성이 미완료이며 enable next action이 필요
- `ready_to_connect=true`: 제품 소유 guest BCD/UART/pipe 준비가 완료
- debugger 연결 검증: 항상 `USER_VERIFIES_IN_KD_OR_WINDBG`

`ready_to_connect=true`는 host debugger가 실행 중이거나 target에 연결되었다는 뜻이 아니다. WinBranch는 debugger executable을 spawn하지 않고 process/PID를 열거·저장·감시하지 않으며 `taskkill`하지 않는다. 사용자 또는 상위 agent가 출력된 classic `kd.exe`/`windbg.exe` command를 필요한 host context에서 실행하고 연결 상태를 확인하고 종료한다.

Guest credential을 connection payload에 의도적으로 포함할 때만 다음 옵션을 사용한다.

```powershell
& $wb debug connection --branch <branch> --show-credential `
  --explicit --project <project>
```

Redirect라면 `--allow-redirect`가 추가로 필요하며 secret 보관 책임은 호출자에게 있다. Serial debugger 자체를 위한 TCP password는 존재하지 않는다.

과거 `debug start|stop`, `debug host start|stop|status`는 숨김 compatibility input일 뿐 canonical 기능이 아니다. 실행하면 `HOST_DEBUGGER_EXTERNAL`과 `debug connection` next action을 반환한다.

## 16. Agent TCP, file, PowerShell, driver와 artifact

### 16.1 Optional agent TCP

기본 guest 작업은 VirtualBox Guest Control을 사용하며 guest TCP port가 필요 없다. Optional TCP transport는 명시적으로만 활성화한다.

```powershell
& $wb agent tcp enable --branch <branch> --host-port 24921 --guest-port 49821 `
  --explicit --project <project> --json --events jsonl
& $wb agent tcp status --branch <branch> --explicit --project <project> --json
```

기본 host/guest port는 각각 24921/49821이다. Host endpoint는 loopback에만 bind되고 branch-owned mutual TLS와 token으로 보호되며 existing NAT NIC의 WinBranch-owned rule을 사용한다. LAN address로 NAT/firewall rule을 재구성하지 않는다.

```powershell
& $wb agent tcp active --branch <branch> --explicit --project <project> --json
& $wb agent tcp journal <request-id> --branch <branch> `
  --explicit --project <project> --json
& $wb agent tcp cancel <request-id> --branch <branch> `
  --explicit --project <project> --json
& $wb agent diagnostics --branch <branch> --explicit --project <project> --json
& $wb agent tcp disable --branch <branch> `
  --explicit --project <project> --json --events jsonl
```

Diagnostics는 TCP/NAT/TLS 문제 자체를 진단할 수 있도록 Guest Control 경로를 사용한다. Disable은 owned guest firewall/listener/NAT rule을 정상 shutdown 경계에서 제거하지만 idempotent re-enable을 위한 host mTLS material과 SQLite plaintext token은 남긴다.

### 16.2 Bounded file exchange

```powershell
& $wb file root --branch <branch> --explicit --project <project> --json
```

Guest root는 다음처럼 project/branch에 고정된다.

```text
C:\ProgramData\WinBranch\exchange\<project>\<branch>
```

Source/destination의 guest 인수는 이 root 아래의 상대 경로여야 한다. Absolute path, traversal, reparse/symlink escape와 금지 path class를 거부한다.

```powershell
& $wb file put <host-source> <guest-relative-destination> --create-dirs `
  --branch <branch> --explicit --project <project> --json
& $wb file get <guest-relative-source> <host-destination> --create-dirs `
  --branch <branch> --explicit --project <project> --json
```

새 파일/디렉터리에는 overwrite 승인이 필요 없다. 기존 regular file을 바꾸려면 content evidence에 묶인 2단계를 사용한다.

```powershell
& $wb file put <host-source> <guest-relative-destination> --overwrite --dry-run `
  --branch <branch> --explicit --project <project> --json
& $wb file put <host-source> <guest-relative-destination> --overwrite `
  --confirm-plan <plan-hash> --branch <branch> `
  --explicit --project <project> --json
```

`file get` overwrite도 같은 구조다. Overwrite dry-run은 VM을 start하거나 agent를 upgrade하지 않으므로 branch가 이미 Running이어야 한다. Directory transfer는 manifest와 각 file SHA-256을 확인한다.

### 16.3 Host payload staging과 명시적 실행

테스트 executable 실행에는 `payload` namespace를 사용한다. 이 경로는 PowerShell AST policy를 느슨하게 만들지 않는다. Host source를 bounded exchange data plane 아래의 고유 directory에 stage하고, 그 payload에 기록된 정확한 entry만 직접 실행한다.

Single-file payload:

```powershell
$staged = & $wb payload stage C:\tests\afd-race-review.exe `
  --name afd-race-review.exe --branch <branch> `
  --explicit --project <project> --json | ConvertFrom-Json
$payloadId = $staged.payload.payload_id
```

Directory payload는 entry를 반드시 명시한다. Entry는 directory root 기준 상대 경로이며 traversal, absolute path와 reparse point는 허용하지 않는다.

```powershell
$staged = & $wb payload stage C:\tests\afd-race-suite `
  --name afd-race-suite --entry bin\afd-race-review.exe `
  --branch <branch> --explicit --project <project> --json |
  ConvertFrom-Json
$payloadId = $staged.payload.payload_id
```

`payload stage`는 다음을 수행한다.

1. Host source의 regular file tree를 reparse point 없이 열거하고 각 file의 SHA-256과 크기를 계산한다.
2. `C:\ProgramData\WinBranch\exchange\<project>\<branch>\payloads\<payload-id>\` 아래로 복사하고 guest에서 다시 hash한다.
3. active `branch_instance_id`와 현재 `VERIFIED materialization_id`에 payload를 영속적으로 묶는다.
4. Exact entry path/hash, 전체 manifest/hash, host source, byte/file count, operation과 receipt를 기록한다.

Stage는 mutation이며 powered-off branch를 시작할 수 있고 agent를 현재 binary로 준비할 수 있다. 빈 directory는 payload가 될 수 없다. Single file의 `--name`은 실제 staged filename이고, directory의 `--name`은 표시 이름이다.

먼저 실행 계획만 계산한다. Dry-run은 VM에 접속하거나 run row를 만들지 않는다. 계획은 현재 recipe hash, credential identity/update 시각, WinBranch Agent binary hash, exact working directory, working fingerprint도 포함한다.

```powershell
$plan = & $wb payload run $payloadId `
  --execution-profile unrestricted-user `
  --arg 4444 --arg 1000 --timeout-seconds 900 --dry-run `
  --branch <branch> --explicit --project <project> --json |
  ConvertFrom-Json

$plan.blockers
$plan.risks
$plan.plan_hash
```

`--arg` 하나가 argv element 하나다. 공백이 든 값은 PowerShell에서 하나의 quoted argument로 전달한다. Leading hyphen 값은 `--arg=-value` 형태를 사용할 수 있다. WinBranch는 `cmd.exe` 또는 PowerShell command line으로 합치지 않고 배열 그대로 entry process에 전달한다. 최대 256개, 각 32,767 bytes, timeout은 1~86,400초다.

계획의 `payload_id`, `payload_manifest_sha256`, `entry_guest_path`, `entry_sha256`, `argv`, `timeout_seconds`, `execution_profile`, recipe/credential/agent identity, working directory, branch instance/materialization/VM identity와 전체 risk/blocker가 의도와 일치할 때만 같은 명령을 confirm한다. 일반 run의 `state_assurance`는 `MUTABLE_WORKING_STATE_BOUND_TO_MATERIALIZATION_ORIGIN`이다. Materialization binding은 payload가 어느 verified origin에서 stage됐는지를 증명하지만 실행 시점의 working guest가 clean하다는 뜻은 아니다.

```powershell
& $wb payload run $payloadId `
  --execution-profile unrestricted-user `
  --arg 4444 --arg 1000 --timeout-seconds 900 `
  --confirm-plan $plan.plan_hash `
  --branch <branch> --explicit --project <project> `
  --json --events jsonl
```

Stage와 confirm run은 convenience/cursor mode를 지원하지 않는다. `--explicit`, `--project`, `--branch`가 모두 필수다. Confirm run은 VM을 암묵적으로 start/resume하지 않으므로 이미 Running이어야 한다. 시작이 필요하면 별도로 다음을 실행하고 새 dry-run부터 반복한다.

```powershell
& $wb branch start --branch <branch> --explicit --project <project> --json
```

Execution profile의 의미는 다음과 같다.

| profile | identity와 policy |
|---|---|
| `restricted` | 낮은 권한의 제한 runner가 설치된 경우를 위한 예약 profile이다. 현재 build에는 그런 runner가 없으므로 plan에 `PAYLOAD_RESTRICTED_RUNNER_UNAVAILABLE` blocker가 생기고 confirm은 `PAYLOAD_RUN_BLOCKED`로 거부된다. |
| `unrestricted-user` | Recipe가 참조하는 guest credential로 exact file을 VirtualBox Guest Control에서 직접 실행한다. Executable 내용, command, service/reboot 행위를 검사하거나 차단하지 않는다. 이 credential이 administrator이면 payload도 그 권한을 가진다. |
| `unrestricted-system` | WinBranch Agent가 exact file/hash를 다시 검증한 뒤 LocalSystem으로 직접 실행한다. AST/content allowlist가 없으며 guest 전체를 변경할 수 있다. |

따라서 사용자가 exact unrestricted profile과 plan hash를 명시하면 `exit`, service control, reboot, crash test, WinBranch data-plane file 읽기 같은 payload 동작을 사전 내용 검사로 막지 않는다. 그러나 parent traversal, symlink/reparse escape, manifest/hash drift, 과거 materialization의 payload ID 재사용, 다른 branch instance/VM으로의 재지정과 stale plan은 계속 차단한다.

Confirm 직전에 전체 guest manifest를 다시 hash한다. Snapshot checkout/reconcile로 current materialization이 바뀌거나 staged file이 변하면 이전 payload/plan을 실행하지 않는다. 새 materialization에서는 새 `payload stage`가 필요하다.

정상 응답은 `run.status`, `termination_kind`, unsigned `exit_code`, `exit_code_hex`, stdout/stderr metadata, process/transport evidence와 receipt를 포함한다. Payload의 non-zero return code도 “요청한 process가 종료되어 결과를 수집함”이라는 WinBranch operation 관점에서는 성공 응답이며 실제 테스트 판정은 `exit_code`로 한다.

Stdout/stderr 계약은 다음과 같다.

- 각 stream은 최대 8 MiB를 capture하되 pipe는 EOF까지 drain한다. 초과분은 저장하지 않고 `truncated=true`로 표시한다.
- `run.result_json.stdout|stderr`에는 `artifact_id`, captured `size_bytes`, SHA-256, 최대 4 KiB의 `preview_utf8_lossy`, `truncated`만 저장한다. 전체 output text를 SQLite나 JSON 응답에 중복 저장하지 않는다.
- Captured bytes는 성공 조건의 일부로 immutable `payload-runs/<run-id>/stdout.bin`과 `stderr.bin` artifact에 정확히 저장된다. Binary/NUL/invalid UTF-8도 변환하지 않는다.
- Exact artifact 저장에 실패하면 process가 종료됐더라도 run은 `FAILED/EVIDENCE_PERSIST_FAILED`가 된다. Hash, size와 짧은 preview만 receipt에 남을 수 있으므로 성공으로 간주하지 않는다.
- `unrestricted-system`의 guest 임시 output과 terminal journal은 host artifact와 terminal run/receipt가 먼저 durable해진 뒤 삭제한다. Cleanup 실패는 warning으로 남고 `payload delete`가 다시 시도한다.

Timeout, guest crash/reboot, agent/Guest Control 단절에서는 완전한 return code나 output을 얻지 못할 수 있다. `unrestricted-system`은 `taskkill /T /F`로 process tree 종료를 시도하고, `unrestricted-user`는 VirtualBox `IGuestProcess::Terminate`로 직접 process 종료를 요청한다. Child process까지 종료됐다고 추정하지 않는다. WinBranch는 `TIMED_OUT` 또는 `CONTROL_LOST` run과 실패 receipt를 먼저 기록한다. 이런 경우 동일 payload를 즉시 반복하지 말고 `operation show`, `status`, guest 상태를 확인한다. Payload가 WinBranch Agent나 Guest Additions를 중단·변경한 결과 자체는 unrestricted 실행의 허용된 결과일 수 있다.

`operation cancel <operation-id>`은 cooperative cancellation을 요청한다. System profile은 agent cancel token과 process-tree terminate를, user profile은 `IGuestProcess::Terminate`를 사용한다. 결과가 확인되면 run은 `CANCELED`; transport가 먼저 끊기면 `CONTROL_LOST`일 수 있다.

Payload와 실행 조회는 VM에 접속하지 않는다.

```powershell
& $wb payload list --branch <branch> --explicit --project <project> --json
& $wb payload show $payloadId --branch <branch> `
  --explicit --project <project> --json
& $wb payload runs $payloadId --branch <branch> `
  --explicit --project <project> --json
& $wb payload run-show <payload-run-id> --branch <branch> `
  --explicit --project <project> --json
```

`run-show`는 stored plan/result뿐 아니라 source operation과 receipt도 함께 반환한다.

Host process가 terminal response 저장 전에 종료되어 run만 `RUNNING`으로 남았다면 blind retry하거나 DB를 직접 수정하지 않는다. 먼저 liveness/result recovery plan을 만든다.

```powershell
$recovery = & $wb payload run-recover <payload-run-id> --dry-run `
  --branch <branch> --explicit --project <project> --json |
  ConvertFrom-Json

& $wb payload run-recover <payload-run-id> `
  --confirm-plan $recovery.plan_hash `
  --branch <branch> --explicit --project <project> --json
```

Recovery는 source operation이 terminal이고 run이 정확히 `RUNNING`일 때만 허용한다. Powered-off VM은 재실행 없이 `CONTROL_LOST`로 terminalize할 수 있다. Running system-profile run은 같은 stable agent request ID의 terminal response/journal이 있을 때만 raw output을 회수한다. Running user-profile process는 VirtualBox process liveness를 안전하게 증명할 durable request contract가 없으므로 recovery가 차단된다. 어떤 경우에도 recovery가 payload를 다시 실행하지 않는다. Raw evidence 복원에 실패하면 `EVIDENCE_RECOVERY_FAILED`다.

Guest stage resource를 회수하려면 history를 지우지 않는 plan-bound delete를 사용한다.

```powershell
$delete = & $wb payload delete $payloadId --dry-run `
  --branch <branch> --explicit --project <project> --json |
  ConvertFrom-Json

& $wb payload delete $payloadId --confirm-plan $delete.plan_hash `
  --branch <branch> --explicit --project <project> --json
```

Delete dry-run은 VM power state와 exact live presence/manifest를 확인하므로 pure state read가 아닌 live probe다. Payload가 이미 `DELETED`, VM이 Running이 아님, manifest가 drift됨, 또는 `RUNNING` run이 하나라도 있으면 차단한다. Confirm은 plan을 재계산하고 exact `payloads/<payload-id>` tree만 no-reparse/leaf-first 방식으로 삭제한다. 이전 confirm이 guest delete 직후 중단되어 exact root가 이미 없다면 `live_payload_present=false` plan으로 DB tombstone/receipt만 idempotent하게 완료한다. 모든 payload/run/receipt/artifact history는 보존하며 status만 `DELETED` tombstone으로 바뀐다. Host source와 immutable host output artifact는 삭제하지 않는다.

### 16.4 제한된 PowerShell

```powershell
& $wb branch powershell --script <script.ps1> --timeout-seconds 900 `
  --branch <branch> --explicit --project <project> --json --events jsonl
```

Script는 host에서 읽어 SHA-256 evidence와 함께 guest로 stage되고 LocalSystem allowlist 경로에서 실행된다. AST policy는 power/reboot/shutdown, service control, nested shell, dynamic invocation, 임의 `bcdedit`, WinBranch/Guest Additions control resource 변경 등을 차단한다. 이것은 unrestricted remote shell이 아니다. Timeout 기본값은 900초다.

### 16.5 Driver와 system artifact

```powershell
& $wb driver inventory --branch <branch> --explicit --project <project> --json
& $wb driver collect --service <service-name> --branch <branch> `
  --explicit --project <project> --json
& $wb collect --branch <branch> --explicit --project <project> --json
```

Driver inventory는 installed driver evidence를 immutable provenance로 기록한다. Collect는 exact Windows service name과 상관된 active driver binary/package만 수집한다. Top-level `collect`는 allowlisted system profile을 수집한다. 이 작업들의 성공은 branch lifecycle을 `READY`로 승격하지 않는다.

### 16.6 Screenshot과 artifact

```powershell
& $wb branch screenshot --branch <branch> `
  --explicit --project <project> --json
```

`--output <host-path>`를 생략하면 immutable artifact namespace에 저장한다. 명시하면 해당 host path로 쓴다.

```powershell
& $wb artifact list --branch <branch> --explicit --project <project> --json
& $wb artifact verify <artifact-id> --explicit --project <project> --json
& $wb artifact export <artifact-id> --destination C:\absolute\export-parent `
  --explicit --project <project> --json
```

Artifact는 `branch_instance_id`, `materialization_id`, optional snapshot UUID, operation ID, provenance namespace를 가진다. 같은 branch display ID가 destroy 후 재사용되어도 instance history가 섞이지 않는다.

- `artifact verify`는 indexed immutable path를 re-hash하며 DB를 바꾸지 않는다.
- `artifact export`는 absolute parent 아래 새 `<artifact-id>` child directory와 schema-versioned manifest를 만든다. Child가 이미 있으면 overwrite하지 않는다.
- Snapshot checkout/delete나 branch destroy는 host artifact를 rewind/delete하지 않는다.

Prune은 indexed evidence를 지우지 않고 한 시간보다 오래된 unindexed `.partial`만 대상으로 한다.

```powershell
& $wb artifact prune --branch <branch> --dry-run `
  --explicit --project <project> --json
& $wb artifact prune --branch <branch> --confirm-plan <plan-hash> `
  --explicit --project <project> --json
```

## 17. Branch/base 파기와 감사 이력

### 17.1 Branch destroy

```powershell
& $wb branch destroy <branch> --dry-run `
  --explicit --project <project> --json
& $wb branch destroy <branch> --confirm-plan <plan-hash> `
  --explicit --project <project> --json
```

Plan은 VM identity, ownership, state, attached/owned medium, snapshot/dependency, estimated reclaimed bytes와 freshness를 묶는다. Foreign 또는 ambiguous resource는 삭제하지 않는다. VM/media deletion이 성공하기 전에 durable ownership/audit row를 지우지 않는다.

Top-level `destroy <branch>`는 compatibility alias다. Canonical 문서와 자동화는 `branch destroy`를 사용한다. `--confirm`도 compatibility acknowledgement이므로 새 automation은 항상 dry-run/confirm-plan을 사용한다.

파기 후 같은 display ID를 다시 사용할 수 있어도 과거 instance와 artifact/receipt는 보존된다.

```powershell
& $wb branch history <branch> --explicit --project <project> --json
```

### 17.2 Base destroy

```powershell
& $wb base destroy <base-id> --dry-run `
  --explicit --project <project> --json
& $wb base destroy <base-id> --confirm-plan <plan-hash> `
  --explicit --project <project> --json
```

Dependent active branch/clone, ownership 또는 live-state blocker를 plan에서 확인한다. Base를 먼저 지우기 위해 dependency 기록이나 VirtualBox medium을 수동 수정하지 않는다.

### 17.3 Artifact와 backup은 별도 수명

Branch/base destroy는 immutable host artifact와 user-selected backup을 자동 삭제하지 않는다. Artifact는 export/verify/prune 정책으로, snapshot backup은 `snapshot backup unbind|delete` 정책으로 각각 다룬다. 리소스 회수 성공 판정에는 VM unregister뿐 아니라 medium/path 제거, tombstone/receipt와 live recheck를 포함한다.

## 18. 공개 CLI 빠른 참조

이 절은 현재 공개 help의 leaf command를 빠짐없이 요약한다. `[...]`은 선택 인수, `A|B`는 값 선택, `(--dry-run | --confirm-plan HASH)`는 canonical 2단계 실행을 뜻한다.

### 18.1 Global과 discovery

| 명령 | 구문/목적 |
|---|---|
| doctor | `doctor` — 환경/live lock 진단, 수정 없음 |
| privilege status | `privilege status` — token/integrity/책임 경계 |
| project list | `project list` — project와 cursor 목록 |
| project current | `project current` — workspace project cursor |
| project use | `project use <project-id>` — workspace cursor mutation |
| use | `use <branch-id> --project <project>` — project branch cursor mutation |
| current | `current --project <project>` — branch cursor 조회 |
| status | `status [--branch <id>] --project <project>` — lifecycle/capability/materialization/live VM/operation 요약 |

### 18.2 Credential, ISO와 base

| 명령 | 구문/목적 |
|---|---|
| credential set | `credential set <credential-id> [--username <name>]` — 대화식 plaintext secret 저장/교체 |
| credential status | `credential status <credential-id>` — secret 미노출 metadata |
| credential reveal | `credential reveal <credential-id> [--allow-redirect]` — 의도적 secret 공개 |
| iso register | `iso register <path>` — 한 ISO inspect/register |
| iso scan | `iso scan` — configured host scope scan/persist |
| iso list | `iso list` — stored catalog |
| iso inspect | `iso inspect <iso-id>` — stored record |
| base create | `base create --spec <yaml>` — recipe project에 sealed base 생성 |
| base resume | `base resume <base-id> [--spec <yaml>] --project <project>` |
| base status | `base status <base-id> --project <project>` |
| base destroy | `base destroy <base-id> (--dry-run | --confirm-plan HASH) --project <project>` |

### 18.3 Operation과 KB

| 명령 | 구문/목적 |
|---|---|
| operation list | `operation list [--branch <id>] --project <project>` |
| operation show | `operation show <op-id>` |
| operation watch | `operation watch <op-id> [--interval-ms 1000] [--timeout-seconds N]` |
| operation cancel | `operation cancel <op-id>` |
| operation recover | `operation recover <op-id> [--stale-after-seconds 30]` |
| operation resume | `operation resume <op-id>` — 지원 source만 recovery attempt |
| kb candidates | `kb candidates [--branch <id>] --project <project>` |
| kb status | `kb status [--branch <id>] --project <project>` |
| kb select | `kb select [--branch <id>] --guid <guid> --project <project>` |
| kb reject | `kb reject [--branch <id>] --guid <guid> --reason <text> --project <project>` |

### 18.4 Branch

| 명령 | 구문/목적 |
|---|---|
| branch create | `branch create --base <base> [--kb <KB>] [--name <id>]` |
| branch clone | `branch clone --source-branch <id> (--source-snapshot <ref> | --source-working --checkpoint <name>) --name <target> [--mode linked|full] [--stop] [--no-use]` |
| branch resume | `branch resume <branch-id>` |
| branch abandon | `branch abandon <branch-id> --policy keep|archive|delete --reason <text> (--dry-run | --confirm-plan HASH)` |
| branch stop | `branch stop [--branch <id>]`; force는 `--force (--dry-run | --confirm-plan HASH)` |
| branch start | `branch start [--branch <id>]` |
| branch identity | `branch identity [--branch <id>]` |
| branch screenshot | `branch screenshot [--branch <id>] [--output <path>]` |
| branch powershell | `branch powershell --script <path> [--branch <id>] [--timeout-seconds 900]` |
| branch destroy | `branch destroy <branch-id> (--dry-run | --confirm-plan HASH)` |
| branch history | `branch history <branch-id>` |

### 18.5 Snapshot와 backup

| 명령 | 구문/목적 |
|---|---|
| snapshot list | `snapshot list [--branch <id>] [--live]` |
| snapshot tree | `snapshot tree [--branch <id>] [--live]` |
| snapshot current | `snapshot current [--branch <id>] [--live]` |
| snapshot show | `snapshot show <ref> [--branch <id>] [--live]` |
| snapshot create | `snapshot create <name> [--branch <id>] [--description <text>] [--stop]` |
| snapshot checkout | `snapshot checkout <ref> [--branch <id>] [--stop] [--preserve-current-as <name> | --discard-working-state] [--dry-run | --confirm-plan HASH]` |
| snapshot verify | `snapshot verify [--branch <id>] [--start-and-return]` |
| snapshot reconcile | `snapshot reconcile [--branch <id>]` |
| snapshot delete | `snapshot delete <ref> [--branch <id>] (--dry-run | --confirm-plan HASH)` |
| snapshot protect | `snapshot protect <ref> [--branch <id>] [--require-backup <backup-id>]` |
| snapshot protections | `snapshot protections <ref> [--branch <id>]` |
| snapshot unprotect | `snapshot unprotect <ref> [--branch <id>] (--dry-run | --confirm-plan HASH)` |
| snapshot test | `snapshot test <ref> [--branch <id>] --profile <ps1> --results <absolute-path>` |
| snapshot payload-test | `snapshot payload-test <ref> --source <host-path> --name <name> [--entry <relative-path>] [--arg <value>] --timeout-seconds 900 --execution-profile unrestricted-user\|unrestricted-system --results <absolute-path> --branch <id> --explicit` |
| snapshot test-recover | `snapshot test-recover <test-run-id>` |
| snapshot backup create | `snapshot backup create <ref> [--branch <id>] --destination <absolute-root>` |
| snapshot backup verify | `snapshot backup verify <backup-id> [--restore-drill]` |
| snapshot backup unbind | `snapshot backup unbind <backup-id> (--dry-run | --confirm-plan HASH)` |
| snapshot backup delete | `snapshot backup delete <backup-id> (--dry-run | --confirm-plan HASH)` |

### 18.6 Debug, agent, file, payload, driver와 artifact

| 명령 | 구문/목적 |
|---|---|
| debug prepare | `debug prepare [--branch <id>]` |
| debug guest enable | `debug guest enable [--branch <id>]` |
| debug guest disable | `debug guest disable [--branch <id>]` |
| debug guest status | `debug guest status [--branch <id>]` |
| debug status | `debug status [--branch <id>]` |
| debug connection | `debug connection [--branch <id>] [--show-credential [--allow-redirect]]` |
| agent tcp enable | `agent tcp enable [--branch <id>] [--host-port 24921] [--guest-port 49821]` |
| agent tcp status | `agent tcp status [--branch <id>]` |
| agent tcp disable | `agent tcp disable [--branch <id>]` |
| agent tcp active | `agent tcp active [--branch <id>]` |
| agent tcp cancel | `agent tcp cancel <request-id> [--branch <id>]` |
| agent tcp journal | `agent tcp journal <request-id> [--branch <id>]` |
| agent diagnostics | `agent diagnostics [--branch <id>]` |
| file root | `file root [--branch <id>]` |
| file put | `file put <host-source> <guest-relative-destination> [--branch <id>] [--create-dirs] [--overwrite [--dry-run | --confirm-plan HASH]]` |
| file get | `file get <guest-relative-source> <host-destination> [--branch <id>] [--create-dirs] [--overwrite [--dry-run | --confirm-plan HASH]]` |
| payload stage | `payload stage <host-source> --name <name> [--entry <relative-path>] --branch <id> --explicit` |
| payload list | `payload list [--branch <id>]` |
| payload show | `payload show <payload-id> [--branch <id>]` |
| payload runs | `payload runs <payload-id> [--branch <id>]` |
| payload run-show | `payload run-show <run-id> [--branch <id>]` |
| payload run | `payload run <payload-id> [--arg <value>] [--timeout-seconds 900] --execution-profile restricted\|unrestricted-user\|unrestricted-system (--dry-run \| --confirm-plan HASH) --branch <id> --explicit` |
| payload run-recover | `payload run-recover <run-id> (--dry-run \| --confirm-plan HASH) --branch <id> --explicit` |
| payload delete | `payload delete <payload-id> (--dry-run \| --confirm-plan HASH) --branch <id> --explicit` |
| branch powershell | `branch powershell --script <path> [--branch <id>] [--timeout-seconds 900]` |
| driver inventory | `driver inventory [--branch <id>]` |
| driver collect | `driver collect --service <name> [--branch <id>]` |
| collect | `collect [--branch <id>]` |
| artifact list | `artifact list [--branch <id>]` |
| artifact verify | `artifact verify <artifact-id>` |
| artifact export | `artifact export <artifact-id> --destination <absolute-parent>` |
| artifact prune | `artifact prune [--branch <id>] (--dry-run | --confirm-plan HASH)` |

CLI help가 이 표보다 우선하는 임시 source가 되어서는 안 된다. Release 시 공개 help와 이 문서의 shell 예제는 parser test로 함께 검증된다. 다만 binary와 문서 version이 다를 수 있으므로 agent는 실행 중인 binary의 `--version`과 `<command> --help`도 기록한다.

## 19. 오류별 runbook

### `PAYLOAD_RUN_BLOCKED`

`restricted` profile의 blocker를 confirm으로 우회하지 않는다. Executable의 실제 권한을 명시적으로 수용한다면 `unrestricted-user` 또는 `unrestricted-system`을 지정해 새 dry-run을 만들고 risk, identity와 exact argv를 다시 검토한다.

### `PAYLOAD_MATERIALIZATION_STALE`, `PAYLOAD_CONTENT_DRIFT`

과거 plan hash나 payload ID를 재사용하지 않는다. 현재 materialization을 verify한 뒤 host source를 새 payload로 stage한다. Guest exchange path를 수동 수정하여 stored manifest에 맞추려고 하지 않는다.

### `PAYLOAD_VM_NOT_RUNNING`

Confirm run은 숨은 VM start를 하지 않는다. Exact branch를 `branch start --explicit`로 시작한 뒤 payload dry-run부터 다시 수행한다.

### `PAYLOAD_EXECUTION_FAILED`

Run ID와 실패 receipt가 생성되어 있다. Payload가 guest를 재부팅·crash·disconnect했을 수 있으므로 `operation show`, `status`, 필요하면 `agent diagnostics`를 먼저 수행한다. Guest 상태를 판정하기 전 같은 payload를 blind retry하지 않는다.

### `PAYLOAD_EVIDENCE_PERSIST_FAILED`, `EVIDENCE_RECOVERY_FAILED`

Process 실행 자체와 evidence 보존을 분리해서 판단한다. 이 상태는 exact raw stdout/stderr artifact가 durable하지 않으므로 테스트 성공이 아니다. `payload run-show`에서 hash/size/preview와 source receipt를 보존하고 host workspace 여유 공간·권한을 점검한다. Run이 이미 terminal이면 `run-recover`로 성공 상태로 바꾸지 않는다.

### `PAYLOAD_RUN_RECOVERY_BLOCKED`

Plan의 `blockers`, VM state, execution profile과 source operation status를 확인한다. 살아 있을 수 있는 user-profile process를 추정 terminalize하지 않는다. System profile도 stable terminal agent response가 없으면 재실행하지 않는다. Guest가 확실히 종료된 뒤 새 dry-run으로 `CONTROL_LOST` terminalization이 가능한지 다시 확인한다.

### `PAYLOAD_DELETE_BLOCKED`, `PAYLOAD_CONTENT_DRIFT`

`payload delete --dry-run`의 `running_run_ids`, `machine_state`, expected/live manifest를 확인한다. Orphan `RUNNING`은 먼저 `run-recover`로 terminalize하고 powered-off branch는 명시적으로 start한 뒤 새 delete plan을 만든다. Guest path를 수동 수정하거나 parent directory를 통째로 삭제하지 않는다.

### `PLAN_STALE`

대상, power state, working fingerprint, blocker, path 또는 ownership이 plan 이후 바뀌었다. 이전 hash를 다시 보내지 말고 동일 `--dry-run`을 반복해 새 plan 전체를 검토한다.

### `RESOURCE_LOCKED`, `OPERATION_LOCKED`, `BUSY`, `*_BUSY`

`operation show`와 `operation watch`로 현재 owner를 확인한다. 살아 있는 owner의 lock을 recover하려 하지 않는다. Owner가 사라졌고 heartbeat threshold를 넘은 뒤에만 `operation recover`를 사용한다.

### `MATERIALIZATION_PENDING`

```powershell
& $wb snapshot current --branch <branch> --explicit --project <project> --json
& $wb snapshot verify --branch <branch> --explicit --project <project> --json
```

Clone이면 `--start-and-return`을 사용한다.

### `MATERIALIZATION_DRIFTED`, `MATERIALIZATION_HEAD_CHANGED`

```powershell
& $wb snapshot current --branch <branch> --live `
  --explicit --project <project> --json
& $wb snapshot reconcile --branch <branch> `
  --explicit --project <project> --json
```

Reconcile로 자동 소유/adopt하지 않는다. Drift evidence를 보존하고 managed point checkout으로 새 materialization을 만든다.

### `NEEDS_USER_ACTION`

KB workflow라면 `kb status|candidates --json`의 candidate별 diagnostics, fingerprint, decision, prerequisite와 operation checkpoint를 확인한다. 임의 GUID를 선택하지 않는다.

### `SNAPSHOT_DELETE_PROTECTED` 또는 dependency blocker

`snapshot protections`를 조회한다. USER는 `snapshot unprotect`, exact backup reason은 `snapshot backup unbind`, clone dependency는 dependent clone 수명 정책으로 해결한다. Role/dependency를 DB에서 삭제하지 않는다.

### `SNAPSHOT_BACKUP_BOUND`

동일 backup ID로 `snapshot backup unbind --dry-run`, fresh confirm을 먼저 수행한다. Unbind가 source inactive/unavailable로 막혔다면 이미 파괴한 resource를 추정 복구하지 말고 evidence를 보존한다.

### `FILE_OVERWRITE_PLAN_REQUIRES_RUNNING`

Verified branch를 `branch start`한 뒤 overwrite dry-run을 다시 수행한다. 이전 plan hash는 없다거나 stale한 것으로 처리한다.

### `SECRET_REDIRECT_BLOCKED`

Interactive terminal에서 다시 실행한다. 보호된 redirect가 명시 요구사항일 때만 `--allow-redirect`를 추가한다.

### `HOST_DEBUGGER_EXTERNAL`

`debug connection`으로 handoff를 받고 외부 host shell에서 debugger를 직접 실행한다. WinBranch 명령을 바꾸어 host process start를 시도하지 않는다.

### `OPERATION_RESUME_UNSUPPORTED`

`operation show`로 checkpoint와 receipt를 보존한다. Snapshot test는 `snapshot test-recover`, destructive/overwrite policy 작업은 fresh dry-run, 일반 workflow는 해당 base/branch resume을 사용한다.

### Invariant category 또는 exit 70

DB, VM, media, artifact와 operation log를 그대로 보존하고 추가 mutation을 중단한다. `VBoxManage`, SQLite update/delete, 파일 수동 삭제로 “정리”하지 않는다.

## 20. AI agent 완료 판정 체크리스트

명령 또는 workflow를 완료로 보고하기 전에 다음을 모두 확인한다.

- 실행 binary version, workspace와 state DB absolute path를 기록했다.
- VirtualBox 명령은 동일 일반 사용자 Medium-integrity context에서 실행했다.
- `--explicit` target과 응답 `target_selection`이 의도한 project/branch/resource와 일치한다.
- `output_context.read_semantics`가 예상 분류와 일치한다.
- stdout final JSON과 stderr progress를 분리했다.
- tracked mutation은 terminal operation과 receipt를 확인했다.
- snapshot/clone/checkout 후 materialization이 `VERIFIED`인지 확인했다.
- destructive 작업은 fresh plan hash를 사용했고 reclaimed resource를 live/path 양쪽에서 재검증했다.
- backup 보고에는 user-selected path와 `physical_volume_separation`을 별도로 기록했다.
- artifact/backup/source snapshot의 독립 수명을 혼동하지 않았다.
- 오류 시 machine `code`, `safe_state`, checkpoint와 `next_actions`를 보존했다.
- secret을 command log, progress, CI artifact, shell history에 남기지 않았다.
- Host KD/WinDbg 연결 여부를 WinBranch가 검증했다고 주장하지 않았다.

## 21. 의도적으로 지원하지 않는 동작

다음은 누락된 사용법이 아니라 현재 제품의 의도적 비범위다.

- GUI/TUI
- online snapshot, Saved-state snapshot/restore
- foreign snapshot 자동 adopt
- recursive/range snapshot delete
- source VM에서 in-place automated snapshot test
- linked clone의 암묵적 full-clone 변환
- snapshot checkout에 따른 host artifact rewind
- KDNET, UDP relay, host-only kernel-debug network
- host debugger process 실행·감시·종료
- VDI/XML 직접 편집, VirtualBox registry 조작, `VBoxManage` 기반 우회

이 경계를 우회하는 절차는 WinBranch의 ownership, operation, plan hash, materialization 및 audit 계약 밖에 있으므로 이 문서의 안전한 복구 경로로 취급하지 않는다.
