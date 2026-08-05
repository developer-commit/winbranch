# WinBranch UX 가이드라인

이 문서는 `UX_REFACTORING_PLAN.md`의 Phase 0과 Phase 1 recovery 수직 단위 구현 이후 WinBranch가 사용자에게 약속하는 현재 UX 계약을 설명한다. 구현되지 않은 미래 명령을 현재 기능처럼 안내하지 않으며, CLI·state DB·artifact 경계를 함께 다루는 운영 기준으로 사용한다.

## 1. 적용 범위

이번 리팩터링에서 확정한 범위는 다음과 같다.

- branch의 장기 상태인 lifecycle과 debug 같은 capability 상태를 출력과 갱신 경로에서 분리한다.
- `debug enable|disable`, `collect`, `driver inventory|collect`는 branch lifecycle을 변경하지 않는다.
- artifact는 임시 파일에 먼저 기록하고 hash 검증과 flush가 끝난 뒤 최종 경로로 교체한다.
- 모든 VM 시작 경로는 host memory reserve를 반드시 적용한다.
- base recipe의 상대 경로는 recipe 파일이 있는 디렉터리를 기준으로 해석한다.
- JSON schema, Rust runtime validation, 저장소의 sample recipe가 같은 설정 계약을 사용한다.
- 모든 CLI mutation은 부수효과 전에 persistent operation을 만들고 base/branch/VM resource lock을 원자적으로 획득한다.
- operation은 owner PID와 process creation time, owner SID, attempt, 이전 lifecycle, checkpoint, heartbeat, safe state와 오류 정보를 저장한다.
- `operation list|show|watch|cancel|resume|recover`, Ctrl+C 협조 취소와 owner 검증 stale lock 회수를 제공한다.
- base/branch 생성은 저장된 recipe와 리소스를 재사용하는 `base resume`, `branch resume` 경로를 제공한다.
- KB 모호성은 저장된 후보 집합을 벗어나지 않는 `kb candidates|status|select|reject`와 approval fingerprint로 해결한다.
- lifecycle write는 명시적인 transition table과 compare-and-update를 통과해야 한다.

다음 항목은 의도적으로 이번 범위에 포함하지 않았다.

- `branch abandon --keep-vm`과 prerequisite 수동 지정
- branch tombstone과 장기 artifact archive
- 모든 runtime 오류의 JSON envelope와 세분화된 exit code
- 임의 catalog URL 또는 package path를 직접 주입하는 KB 우회 경로

`operation resume`은 현재 `base.create|base.resume|branch.create|branch.resume`에서 끝난 `FAILED` 또는 `INTERRUPTED` operation만 지원한다. 저장된 리소스와 recipe로 idempotent orchestration을 다시 진입하며, 임의 remote command를 재전송하거나 lifecycle을 성공 상태로 강제 복원하지 않는다. `operation.resume` 자체의 실패를 다시 재귀적으로 resume하지 말고 원래 base/branch ID의 1급 resume 명령을 사용한다.

`branch create`는 새 branch 생성 진입점이다. 같은 ID의 기존 branch가 `READY`가 아니면 operation과 lock을 만든 뒤 VM/guest 부수효과 전에 `BRANCH_RESUME_REQUIRED`로 종결하고 safe state `NO_VM_OR_GUEST_SIDE_EFFECT_STARTED`와 정확한 `branch resume <branch-id> --project <project>`를 operation `next_actions`에 저장한다. 이미 `READY`인 branch의 멱등 검증 재실행만 호환성 경로로 유지하며, receipt의 `invocation`, `execution_mode=VERIFY_EXISTING_COMPATIBILITY`, `compatibility_warning`으로 암묵적 재사용을 드러낸다. 명시적 `branch resume` receipt는 `execution_mode=RESUME`이다.

## 2. 상태를 읽는 기준

### 2.1 lifecycle

`status`의 `lifecycle.state`는 branch가 update 실험 흐름에서 장기간 유지하는 상태다. 대표적으로 `READY`, `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED`가 해당한다. 기존 호환성을 위해 같은 값이 `record.state`에도 남아 있다.

다음 필드는 lifecycle 진단 정보다.

| 필드 | 의미 |
|---|---|
| `lifecycle.state` | branch의 지속 상태 |
| `lifecycle.last_verified_step` | 마지막으로 검증된 lifecycle checkpoint |
| `lifecycle.last_error` | lifecycle을 변경한 흐름의 마지막 오류 |
| `lifecycle.retryable` | 저장된 lifecycle 오류의 재시도 가능 여부 |
| `lifecycle.legacy_transient_state` | 과거 버전이 operation을 lifecycle에 기록했는지 여부 |
| `lifecycle.warning` | 자동 추론을 하지 않는 이유와 보존 지침 |

`debug`, artifact 수집, driver 조회가 성공하더라도 `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED`는 그대로 유지된다. 이 동작은 “도구 실행 성공”을 “KB 실험 성공”으로 오인하지 않게 하기 위한 핵심 계약이다.

### 2.2 capabilities

`status`의 `capabilities`는 lifecycle과 독립적으로 바꿀 수 있는 기능 상태다.

```json
{
  "capabilities": {
    "guest_debug": {
      "enabled": true,
      "pipe": "\\\\.\\pipe\\branch-kd"
    },
    "host_debugger": {
      "state": "STOPPED",
      "pid": null
    }
  }
}
```

`debug enable`은 guest BCD와 VirtualBox UART 설정을 검증한 뒤 `guest_debug` capability만 갱신한다. `debug start|stop`은 host debugger 상태만 갱신한다. 어느 경로도 KB lifecycle을 정상 상태로 승격하지 않는다.

### 2.3 operation

현재 build는 모든 CLI mutation을 시작하기 전에 `tasks`에 persistent operation을 만들고, 같은 SQLite transaction에서 정렬·중복 제거한 resource key 전체를 획득한다. resource key는 작업에 따라 base, branch, VM UUID, cursor, ISO registry 또는 credential을 포함한다. 이미 하나라도 잠겨 있으면 두 번째 명령은 부수효과 전에 `BUSY`로 끝나며 기존 operation ID, 명령, owner PID, 시작 시각과 마지막 heartbeat를 반환한다.

operation에는 다음 정보가 저장된다.

| 필드 | 의미 |
|---|---|
| `operation_id` | `op-...` 형식의 지속 식별자 |
| `status` | `RUNNING`, `CANCEL_REQUESTED`, `SUCCEEDED`, `FAILED`, `INTERRUPTED` 등 일시 작업 상태 |
| `attempt` | 같은 project/branch/operation의 시도 번호 |
| `previous_lifecycle` | 작업 시작 전 base/branch lifecycle |
| `checkpoint` | 마지막 persisted host checkpoint; `accepted` 뒤 base/branch side-effect 경계마다 갱신 |
| `owner_pid` | 작업을 시작한 host CLI process ID |
| `owner_process_started_at` | PID 재사용을 구분하는 Windows process creation FILETIME |
| `owner_user_sid` | 취소·복구를 요청할 수 있는 Windows 사용자 SID |
| `heartbeat_at` | 별도 DB connection이 5초 간격으로 갱신하는 생존 시각 |
| `safe_state` | 실패 후 확인해야 할 안전 상태 |
| `error_code`, `error_message`, `retryable`, `next_actions` | 실패와 후속 행동 계약 |

조회 명령:

```powershell
winbranch operation list --project <project>
winbranch operation list --project <project> --branch <branch>
winbranch operation show <operation-id>
winbranch operation watch <operation-id> --timeout-seconds 300
winbranch operation cancel <operation-id>
winbranch operation resume <operation-id>
winbranch operation recover <operation-id> --stale-after-seconds 30
```

정상 성공과 처리된 오류는 operation을 종결하고 lock을 해제한다. Rust unwind처럼 session guard가 정상 종결 없이 drop되면 `INTERRUPTED`로 기록하고 lock을 해제한다. `abort`·전원 차단·강제 process kill처럼 drop이 실행되지 않는 crash는 마지막 heartbeat와 `RUNNING` lock을 그대로 남겨 새 mutation을 차단한다.

취소와 crash 복구 절차:

1. `operation show <id>`와 `status --project <project> --branch <branch> --json`으로 checkpoint, heartbeat, lifecycle, live VM과 lock을 함께 확인한다.
2. 정상 실행 중 취소는 `operation cancel <id>` 또는 해당 CLI의 Ctrl+C 1회를 사용한다. 둘 다 `CANCEL_REQUESTED`만 기록하고 lock을 유지하며, owner는 다음 persisted checkpoint에서 `OPERATION_CANCELLED`를 소비해 `INTERRUPTED`로 종결한다.
3. Ctrl+C 2회째는 WinBranch handler가 소비하지 않아 Windows 기본 종료 처리가 가능하다. 명령 시작 시 stderr에 출력된 operation ID를 보존하고 새 CLI에서 1번부터 확인한다.
4. owner CLI가 죽은 뒤 heartbeat가 기본 30초 이상 오래되었을 때만 같은 owner SID의 일반 PowerShell에서 `operation recover <id>`를 실행한다. 최소 허용값은 15초다.
5. recover는 PID와 process creation time을 함께 비교한다. 같은 process가 살아 있거나 process 조회가 access denied이면 `BUSY` 또는 `OWNER_PROCESS_INACCESSIBLE`로 거부한다. process 종료 또는 안전하게 확인된 PID 재사용인 경우에만 operation을 `INTERRUPTED`로 바꾸고 lock을 해제한다.
6. 회수 뒤 `operation resume <id>`, `branch resume <branch>`, `base resume <base>` 중 저장된 대상에 맞는 명령을 사용한다. resume은 새 operation과 새 lock을 만들며 현재 lifecycle/live resource를 다시 검증한다.

heartbeat TTL만 보고 `resource_locks`를 직접 삭제하지 않는다. stale lock 회수는 lifecycle을 복원하지 않으며 safe state는 `CHECK_STATUS_BEFORE_RETRY`로 남는다. `legacy_transient_state=true` 또는 v13 이전 owner identity가 없는 record는 DB를 백업하고 자동 회수를 시도하지 않는다.

### 2.4 KB 후보 승인

KB 흐름이 `NEEDS_USER_ACTION`이면 SQLite를 직접 열지 않고 다음 순서로 해결한다.

```powershell
winbranch kb candidates --project <project> --branch <branch>
winbranch kb select --project <project> --branch <branch> --guid <catalog-guid>
# 또는
winbranch kb reject --project <project> --branch <branch> --guid <catalog-guid> --reason "검토 사유"
winbranch branch resume <branch> --project <project>
```

`kb status`는 `kb candidates`와 같은 저장 상태를 출력한다. `select`와 `reject`는 branch가 `NEEDS_USER_ACTION`이고 GUID가 저장된 candidate set에 있을 때만 성공하며, package를 다운로드하거나 설치하지 않는다. 출력 safe state는 `NO_PACKAGE_DOWNLOADED_OR_INSTALLED`다.

approval fingerprint는 requested KB, immutable branch recipe hash, 설치 호환성에 영향을 주는 guest identity, GUID로 정렬한 전체 catalog candidate set을 묶는다. `branch resume`은 guest identity와 catalog를 다시 조회해 fingerprint가 같은 경우에만 선택·기각 결정을 재사용한다. identity, recipe 또는 후보 내용이 바뀌면 이전 decision은 사용하지 않고 새 `NEEDS_USER_ACTION` 증거를 저장한다. 임의 URL이나 package path로 이 gate를 우회할 수 없다.

## 3. 명령별 상태 변경 경계

| 명령 또는 작업 | lifecycle 변경 | capability 변경 | VM/파일 부수효과 |
|---|---:|---:|---|
| `branch create` | 예 | identity/KB metadata | clone 생성, VM 시작 가능 |
| `branch resume` | 예 | identity/KB metadata | 저장된 clone/recipe를 검증하고 중단 checkpoint 이후 재진입 |
| KB 적용 흐름 | 예 | 아니요 | package 설치와 reboot 가능 |
| `kb select|reject` | 아니요 | KB decision metadata | DB decision만 기록; download/install 없음 |
| `branch start|stop` | 아니요 | 아니요 | VM 전원 상태 변경 |
| `debug enable|disable` | 아니요 | `guest_debug` | guest BCD, cold UART 설정, 정상 reboot |
| `debug start|stop` | 아니요 | `host_debugger` | host `kd.exe` process 변경 |
| `debug status` | 아니요 | 아니요 | Running VM이면 live guest probe |
| `driver inventory` | 아니요 | 아니요 | agent 호출, artifact 교체 |
| `driver collect` | 아니요 | 아니요 | guest staging, artifact 교체 |
| `collect` | 아니요 | 아니요 | system artifact와 manifest 교체 |
| screenshot/file exchange | 아니요 | 아니요 | 명시한 host 파일 변경 가능 |
| `branch destroy` | active record 제거, instance audit 보존 | target linked dependency만 해제 | plan/hash 확인 후 VM/media만 삭제; snapshot/materialization/artifact/receipt 보존 |

`branch destroy --dry-run`의 snapshot tree, dependency와 보존 예정 행을 확인하고 `--confirm-plan HASH`로 실행한다. artifact 파일과 immutable provenance row는 destroy와 branch ID 재사용 뒤에도 유지한다.

## 4. status 사용법

사람이 읽는 기본 요약:

```powershell
winbranch status --project <project> --branch <branch>
```

기본 요약에는 lifecycle, live VM state, KB 상태, guest debug 상태, memory 정책, drift 수와 현재 active operation이 함께 나온다. `memory=4096+4096MiB(recipe_resolved)`는 VM RAM 4096 MiB와 시작 후 남겨야 할 reserve 4096 MiB를 뜻한다. `--json`에는 최근 operation 20개와 현재 resource lock도 포함된다.

전체 상태 계약:

```powershell
winbranch status --project <project> --branch <branch> --json
```

자동화에서는 `record.state` 대신 새 구조인 `lifecycle.state`를 우선 사용하고, debug 상태는 `capabilities.guest_debug.enabled`를 사용한다. `record.*`는 현재 호환성 필드이며 향후 migration 이후 축소될 수 있다.

현재 `--json`은 성공 응답을 JSON으로 출력하지만 모든 runtime 오류를 JSON envelope로 변환하지는 않는다. 오류 JSON과 안정적인 exit code 구분은 Phase 3 완료 전까지 자동화 계약으로 간주하지 않는다.

## 5. host memory 정책

### 5.1 결정 순서

모든 VM 시작 직전 적용값은 다음 순서로 결정한다.

1. 전역 CLI override `--safe <MiB>`
2. recipe의 `resources.min_host_free_after_start_mb`
3. recipe에서 생략했을 때 제품 기본값 `4096 MiB`

runtime에는 2번과 3번이 하나의 해석된 recipe 값으로 전달되므로 출력 source는 `recipe_resolved`다. CLI override를 사용하면 source는 `command_override`다.

### 5.2 허용 조건

VM 시작 전 host available memory가 다음 조건을 만족해야 한다.

```text
available_memory_mb >= vm.memory_mb + resolved_reserve_mb
```

조건을 만족하지 못하면 VM을 시작하기 전에 명령이 실패한다. `branch start`뿐 아니라 base 설치·resume, branch clone 첫 boot, debug 설정 reboot, agent TCP 설정 reboot, 내부 `ensure_branch_running` 경로에도 동일한 gate가 적용된다.

예시:

```powershell
# recipe 값 또는 기본 4096 MiB 사용
winbranch branch start --project lab --branch kb5073455

# 이번 invocation에서 reserve만 6144 MiB로 강화
winbranch branch start --project lab --branch kb5073455 --safe 6144
```

`--safe`는 검사를 켜는 스위치가 아니다. 검사는 항상 켜져 있으며 이 옵션은 reserve 값만 덮어쓴다. 일시적으로 검사를 끄는 0 값은 지원하지 않고, recipe 값은 최소 1024 MiB여야 한다.

## 6. recipe 계약

### 6.1 상대 경로 기준

`iso.path`와 `guest_agent.host_binary`의 상대 경로는 모두 recipe 파일의 디렉터리를 기준으로 해석한다.

```text
workspace/
├─ recipes/base.yaml
├─ images/windows.iso
└─ target/release/winbranch-agent.exe
```

`recipes/base.yaml`에서는 다음처럼 쓴다.

```yaml
iso:
  path: ../images/windows.iso

guest_agent:
  host_binary: ../target/release/winbranch-agent.exe
```

실행 CWD는 해석 결과에 영향을 주지 않는다. 과거 DB에 `spec_source_path`가 없을 때만 호환성을 위해 `workspace/recipes`와 workspace 기준을 순서대로 확인하며, 실패 메시지에 legacy fallback 사용 사실이 포함된다.

### 6.2 schema와 runtime 공통 제약

- `schema_version`은 `2`다.
- `snapshot_name`은 `frozen-base`다.
- `iso.id`와 `iso.path` 중 정확히 하나만 지정한다.
- VM 이름은 `[SEALED] `로 시작한다.
- CPU는 1~4, memory는 2048~4096 MiB, disk는 정확히 32 GiB다.
- VM group은 `/WinBranch/Templates`다.
- Guest Additions 설치는 반드시 활성화한다.
- agent service 이름은 `WinBranchAgent`다.
- `resources.max_running_branches`는 현재 정확히 `1`이다.
- memory reserve는 최소 1024 MiB다.
- 제거된 `classic_debug_tools` 필드는 validation error다.

저장소 테스트는 모든 `recipes/*.yaml`을 JSON schema와 Rust `BaseSpec::validate_contract` 양쪽으로 검증한다. 새 sample recipe를 추가할 때 이 테스트를 통과하지 않으면 공개 가능한 예제로 간주하지 않는다.

## 7. artifact 기록과 실패 복구

artifact 수집은 다음 순서로 동작한다.

1. 최종 파일과 같은 디렉터리에 고유한 `.partial` sibling을 만든다.
2. guest 파일 또는 JSON을 partial에 기록한다.
3. guest가 제공한 SHA-256과 host hash를 비교한다.
4. JSON은 flush와 `sync_all`을 완료한다.
5. 검증된 partial을 최종 경로로 rename한다.
6. 최종 파일이 확정된 뒤 SQLite artifact index를 갱신한다.
7. 마지막에 manifest를 같은 방식으로 교체한다.

hash mismatch나 copy 중단 시 기존의 정상 최종 파일을 truncate하지 않는다. 실패한 partial은 원인 조사와 회수를 위해 index에 등록하지 않은 채 격리된다. 오류 메시지에 partial 경로가 있으면 그 파일을 정상 artifact로 사용하지 않는다.

현재 보장은 파일 단위다. 여러 파일을 수집하는 operation에서 앞 파일의 검증·commit이 끝난 뒤 뒤 파일이 실패할 수 있으며, 이 경우 앞 파일은 정상 artifact로 남고 manifest 생성은 완료되지 않을 수 있다. 전체 artifact set과 SQLite index를 하나의 commit으로 묶는 기능은 Phase 4의 batch receipt/index transaction 범위다. 따라서 multi-file 수집 실패 후에는 일부 파일을 임의 삭제하지 말고 같은 명령을 재실행해 manifest를 완성한다.

재시도 절차:

1. branch lifecycle과 live VM 상태를 `status --json`으로 확인한다.
2. 같은 수집 명령을 다시 실행한다. 기존 정상 파일은 새 파일 검증이 끝날 때까지 유지된다.
3. 성공한 뒤 manifest의 hash와 SQLite index가 최종 파일을 가리키는지 확인한다.
4. 남은 `.partial`은 provenance를 확인한 뒤에만 수동 정리한다. 현재 `artifact prune`은 구현되지 않았다.

## 8. debug와 NEEDS_USER_ACTION 예시

KB 후보가 모호해 lifecycle이 사용자 입력 대기인 branch에서도 debug 진단은 가능하다.

```powershell
winbranch status --project lab --branch kb5073455 --json
winbranch debug enable --project lab --branch kb5073455
winbranch status --project lab --branch kb5073455 --json
```

두 번째 status에서 기대할 값은 다음과 같다.

```text
lifecycle.state: NEEDS_USER_ACTION      # 보존
capabilities.guest_debug.enabled: true # 독립 변경
```

debug 성공 후 lifecycle이 `READY` 또는 `AGENTREADY`로 바뀌면 회귀다. 동일 원칙이 `collect`와 `driver` 명령에도 적용된다.

## 9. legacy transient lifecycle

과거 build는 `COLLECTING`과 `CONFIGURING_DEBUG`를 branch lifecycle에 직접 기록했다. 이전 작업이 실패하거나 process가 종료되면 이 값만 남아 원래 lifecycle을 확정할 수 없다.

Phase 0A는 이런 값을 임의로 `READY`로 바꾸지 않는다. `status`는 대신 다음을 표시한다.

```json
{
  "legacy_transient_state": true,
  "warning": "This record was written by a legacy build ..."
}
```

자동 복구가 안전하려면 이전 lifecycle, operation checkpoint, heartbeat와 safe state가 필요하다. 이 데이터가 없는 record는 DB 백업을 유지하고 Phase 0B migration/recovery 도구가 제공될 때까지 수동 SQL로 수정하지 않는다.

## 10. 변경 검증과 release gate

개발 중 최소 검증:

```powershell
cargo fmt --all -- --check
cargo check -p winbranch-domain -p winbranch-orchestrator -p winbranch-cli --jobs 1
cargo test -p winbranch-domain --jobs 1
cargo test -p winbranch-orchestrator --jobs 1
cargo test -p winbranch-cli --jobs 1
```

release 전에는 host memory 여유를 확인하고 `cargo test --workspace --jobs 1`을 추가한다. VM을 사용하는 인수 테스트에서는 다음 항목을 별도로 확인한다.

- `NEEDS_USER_ACTION`에서 debug/collect 성공·실패 후 lifecycle 보존
- 기존 artifact가 있는 상태에서 copy/hash fault 후 기존 파일 보존
- recipe reserve와 `--safe` override가 모든 start/reboot 경로에서 같은 값으로 적용됨
- 다른 CWD에서 같은 recipe가 같은 ISO와 agent binary를 가리킴
- schema와 runtime이 제거 필드, 양쪽 ISO selector, 낮은 reserve를 모두 거부함

## 11. 후속 작업 진입 조건

Phase 0B와 현재 Phase 1 recovery 수직 단위에서 다음을 완료했다.

- DB v13 migration: task lifecycle/checkpoint/heartbeat/오류 정보, owner PID, process creation time, owner SID 저장
- branch/VM/base 등 resource lock의 atomic acquire와 structured `BUSY`
- CLI mutation 공통 진입점의 operation 시작·heartbeat·성공·실패·취소 종결
- base/branch 주요 side-effect 경계의 persisted checkpoint와 cancellation probe
- `operation list|show|watch|cancel|resume|recover`, `base resume`, `branch resume`
- 미완료 branch의 `branch create` 재실행을 side effect 전에 `BRANCH_RESUME_REQUIRED`로 차단하고, `READY` 재검증 호환 경로를 receipt에 명시
- Ctrl+C 1회 협조 취소와 2회 기본 종료 handoff
- 실제 외부 owner process 강제 종료에서 exit FILETIME 기반 종료 판정, stale recovery와 lock 해제 검증
- lifecycle transition validation과 compare-and-update
- status의 최근/active operation, age, checkpoint, error, safe state, next action 표시
- KB candidate 조회·선택·기각, identity/catalog/recipe-bound approval fingerprint와 fresh resume 검증

다음 수직 단위는 `branch abandon`, base/branch 각 세부 checkpoint의 사용자용 progress 명칭, 모든 오류의 JSON envelope/exit code를 다룬다. 현재 구현이 지원하지 않는 operation 종류에 resume을 일반화하거나 단순 TTL 만료로 lock을 자동 삭제해서는 안 된다.

## 12. 2026-08-04 P0 실제 인수 요약

### 12.1 입력과 안전 경계

P0 최종 인수는 다음 고정 입력으로 수행했다.

~~~text
ISO: 22631.6276.251120-0437.23H2_NI_RELEASE_SVC_PROD3_CLIENTPRO_OEMRET_X64FRE_EN-US.ISO
ISO SHA-256: EF1BA55D6FC897743749167F5AEDDE670FC1057FC7BD0565B7467F26E6202AAD
base: winbranch-w11-22631-base
branch: winbranch-w11-22631-base-kb5073455
project: winbranch-integration-w11-23h2-kb-tests
~~~

VirtualBox와 guest control은 state DB owner인 원래 Windows 일반 사용자(`medium`, `elevated=false`)에서만 실행했다. 원본 ISO, unrelated `kali-linux-2026.1-virtualbox-amd64`, 사용자 소스는 변경하지 않았고 동시에 실행한 WinBranch VM은 최대 1개였다. VM RAM 4096 MiB와 `--safe 2048`을 모든 start/reboot 경로에 적용했으며 Cargo 병렬도는 `--jobs 2`로 제한했다.

### 12.2 코드·계약 게이트

- `cargo test --workspace --offline --jobs 2`: 89 passed
- `cargo clippy --workspace --all-targets --offline --jobs 2 -- -D warnings`: passed
- `cargo build --release -p winbranch-cli -p winbranch-guest-agent --offline --jobs 2`: passed
- 저장소 recipe schema/runtime differential test와 memory precedence test: 위 workspace gate에 포함

인수 시작 전 `integration-windows11-kb5073455.yaml`이 파일명과 달리 22621 base/ISO를 가리키는 계약 결함을 발견했다. project, base ID, VM 이름, hostname과 ISO 경로를 모두 22631.6276 입력으로 맞춘 뒤 같은 release gate를 통과시켰다. 제품 소스 수정은 필요하지 않았다.

### 12.3 base와 KB5073455 결과

| 항목 | 검증 결과 |
|---|---|
| base operation | `op-a662f7a4bf2849919b56d60fe8558cff`, `SUCCEEDED`, checkpoint `base_sealed` |
| base identity | Windows 11 Pro 23H2, build 22631.6276, x64, `SEALED`, cold `frozen-base` snapshot |
| branch operation | `op-38c15163f4ed4ad7b55c3ed4bd25b5b1`, `SUCCEEDED`, checkpoint `branch_complete` |
| catalog 선택 | x64 GUID `7dfdd366-8a81-486b-9775-b2a119f40cd9` |
| package | 998,908,764 bytes, SHA-256 `48DDFADDA159A38F8F27CBEA5E4E0B27F270BE7C0BB14C75481801D2A08AF632` |
| install/reboot | DISM 3010, reboot 수행 및 persistence 확인 |
| 최종 identity | Windows 11 Pro 23H2, build 22631.6491, `hotfix_found=true`, lifecycle `READY` |
| guest agent | `NT AUTHORITY\SYSTEM` / `S-1-5-18`, release binary hash 일치 |

동일 `branch create` 재실행은 48.5초 안에 `reused=true`, `clone=null`, `VERIFIED_REUSED`로 끝났고 download/install을 반복하지 않았다.

### 12.4 P0 불변식 실제 증거

- primary branch 생성이 base/branch/VM lock을 보유한 동안 동일 명령을 다른 process에서 실행했다. 두 번째 명령은 기존 operation ID, PID와 heartbeat를 포함한 `BUSY`로 side effect 전에 끝났고 추가 operation·VM은 생기지 않았다.
- KB 성공 후 `branch powershell`로 release inspection을 실행해도 lifecycle은 `READY`, 마지막 KB checkpoint는 유지됐다. guest 결과는 23H2/22631.6491/Professional/x64이고 drift와 lock은 0이었다.
- `debug enable`은 BCD `debug Yes`, UART named pipe, stored capability를 함께 확인했다. 이어 `debug disable`은 BCD `debug No`와 UART 비활성화를 확인했다. 두 정상 reboot 전후 모두 lifecycle `READY`와 KB checkpoint를 보존했다.
- base와 branch operation 종료, 멱등 재실행, 운영 명령, debug enable/disable 뒤마다 `resource_locks=0`을 확인했다.

### 12.5 종료와 복구 기준

정상 정리 순서는 다음과 같다.

```powershell
winbranch branch stop --branch winbranch-w11-22631-base-kb5073455 --project winbranch-integration-w11-23h2-kb-tests
winbranch branch destroy winbranch-w11-22631-base-kb5073455 --confirm --project winbranch-integration-w11-23h2-kb-tests
winbranch base destroy winbranch-w11-22631-base --confirm --project winbranch-integration-w11-23h2-kb-tests
```

이번 인수에서는 branch 10,367,189,765 bytes, base 17,929,344,379 bytes를 회수했다. 최종 교차 검증은 `bases=0`, `branches=0`, active locks 0, WinBranch registered/running VM 0, WinBranch HDD 0, base/branch resource directory 없음이었다. persistent operation 9개는 감사 이력으로 남겼고 unrelated Kali VM과 ISO는 보존했다.

중단 또는 `BUSY` 복구는 DB 행을 직접 수정하지 않는다. 2.3절의 `operation show|watch|cancel|recover|resume` 순서를 사용하고, owner PID/creation time/SID와 stale heartbeat 검증이 끝나기 전에는 lock을 삭제하거나 mutation을 우회하지 않는다.

## 13. Phase 1 recovery/KB 수직 단위

### 13.1 구현 계약

- state DB v13은 `owner_process_started_at`과 `owner_user_sid`를 추가한다. Windows FILETIME과 SID를 함께 사용해 PID 재사용과 다른 사용자 컨텍스트를 구분한다.
- `operation recover`는 active status, 같은 owner SID, stale heartbeat, owner PID/creation time과 process exit FILETIME을 모두 검증한다. `OpenProcess`가 성공하더라도 exit FILETIME이 0이 아니면 종료된 owner로 판정하며, live owner와 access denied process는 회수하지 않는다.
- Ctrl+C 1회는 persisted cancel request, 2회는 Windows 기본 handler handoff다. owner는 checkpoint에서 취소를 소비하며 그 전까지 lock은 유지된다.
- lifecycle write는 transition table과 compare-and-update를 사용해 불법 건너뛰기와 동시 상태 변경을 거부한다.
- `operation resume`과 `base|branch resume`은 저장된 target/recipe/resource를 검증한 새 operation이다. 원래 operation record를 다시 RUNNING으로 바꾸지 않는다.
- `branch create`는 기존 non-`READY` lifecycle을 암묵적으로 재개하지 않는다. `READY` branch의 멱등 검증만 compatibility mode로 허용하고 결과에 canonical recovery command를 포함한다.
- KB decision은 candidate set 내부 GUID만 허용한다. decision fingerprint는 recipe, stable guest identity와 정렬된 candidate set에 묶이며 resume에서 fresh fingerprint가 일치할 때만 재사용된다.

### 13.2 지원 명령

```powershell
winbranch operation list --project <project>
winbranch operation show <operation-id>
winbranch operation watch <operation-id> --timeout-seconds 300
winbranch operation cancel <operation-id>
winbranch operation recover <operation-id> --stale-after-seconds 30
winbranch operation resume <operation-id>
winbranch base resume <base-id> --project <project>
winbranch branch resume <branch-id> --project <project>
winbranch kb candidates --branch <branch-id> --project <project>
winbranch kb status --branch <branch-id> --project <project>
winbranch kb select --branch <branch-id> --guid <guid> --project <project>
winbranch kb reject --branch <branch-id> --guid <guid> --reason <text> --project <project>
```

`operation watch`의 최소 polling interval은 100ms이고 기본은 1000ms다. `recover --stale-after-seconds`의 최소값은 15초, 기본값은 30초다. KB select/reject는 DB decision만 바꾸므로 관리자 권한이나 VirtualBox session을 열지 않는다. 실제 install은 일반 권한의 `branch resume`에서 별도 operation/lock으로 수행한다.

### 13.3 현재 crash 복구 절차

1. mutation 시작 시 출력된 operation ID 또는 `operation list`에서 active operation을 찾는다.
2. `operation show`와 `status --json`으로 마지막 checkpoint, heartbeat, lifecycle, VM live state와 lock을 확인한다.
3. owner가 살아 있으면 `operation cancel` 또는 원래 터미널 Ctrl+C 1회 후 `operation watch`로 terminal 상태를 기다린다.
4. owner가 죽었고 heartbeat가 30초 이상 갱신되지 않았으면 같은 Windows owner SID의 일반 PowerShell에서 `operation recover`를 실행한다.
5. recover가 `BUSY` 또는 `OWNER_PROCESS_INACCESSIBLE`이면 lock을 삭제하지 않는다. 같은 process 종료 여부와 실행 integrity를 다시 확인한다.
6. `INTERRUPTED`와 lock 해제를 확인한 뒤 `operation resume`, `branch resume`, `base resume` 중 지원 대상에 맞는 명령을 실행한다.
7. resume 실패 시 새 operation ID를 기준으로 다시 진단한다. `operation.resume` 자체를 재귀 resume하지 않는다.

### 13.4 검증 기준

- 서로 다른 두 SQLite connection의 동일 resource 획득에서 두 번째는 side effect 전에 `BUSY`다.
- operation guard drop은 `INTERRUPTED`, 정상 실패는 `FAILED`, checkpoint 취소는 `INTERRUPTED/STOPPED_AT_PERSISTED_CHECKPOINT`로 종결하고 lock을 해제한다.
- 같은 live PID/creation time의 recovery는 거부하고, 종료가 확인된 owner만 lock을 해제한다.
- 실제 child owner process가 lock과 heartbeat를 보유하는 동안 recovery를 거부하고, 강제 종료 뒤 exit FILETIME으로 `NOT_RUNNING`을 판정해 operation을 `INTERRUPTED`로 종결한다.
- Ctrl+C 첫 신호는 `CANCEL_REQUESTED`를 저장하고 두 번째 신호는 handler가 소비하지 않는다.
- 기존 non-`READY` branch에 대한 `branch create`는 `BRANCH_RESUME_REQUIRED`와 명시적 resume 명령을 남기고 VM/guest side effect를 시작하지 않는다.
- KB command는 저장된 GUID 밖의 선택을 거부하고 rejection reason을 보존한다.
- KB fingerprint는 candidate 순서에는 독립적이지만 recipe, stable identity 또는 candidate 내용이 바뀌면 달라진다.

최종 local verification:

```text
cargo test -p winbranch-domain -p winbranch-state -p winbranch-orchestrator -p winbranch-cli --offline --jobs 2
73 passed; 0 failed
cargo test --workspace --offline --jobs 2
93 passed; 0 failed
cargo clippy --workspace --all-targets --offline --jobs 2 -- -D warnings
passed
```
