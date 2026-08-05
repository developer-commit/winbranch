# WinBranch UX 가이드라인

작성 기준: 2026-08-05 작업 트리

이 문서는 현재 release CLI가 사용자에게 약속하는 동작을 설명한다. 구현되지 않은 명령을 현재 기능처럼 안내하지 않으며, CLI·VirtualBox·SQLite state·artifact의 경계를 함께 다룬다. 향후 개선 순서와 완료 판정은 [UX_REFACTORING_PLAN.md](UX_REFACTORING_PLAN.md), snapshot 구현의 상세 완료 근거는 [SNAPSHOT_IMPLEMENTATION_PLAN.md](SNAPSHOT_IMPLEMENTATION_PLAN.md)와 [SNAPSHOT_TEST_RESULTS.md](SNAPSHOT_TEST_RESULTS.md)를 기준으로 한다.

## 1. 현재 UX 계약

현재 구현은 다음 계약을 제공한다.

- branch의 장기 상태인 lifecycle, debug 같은 capability, 일시 작업인 operation을 분리한다.
- 모든 CLI mutation은 부수효과 전에 persistent operation을 만들고 필요한 resource lock을 원자적으로 획득한다.
- operation은 owner PID/process creation time/SID, attempt, checkpoint, heartbeat, safe state, 오류와 next action을 보존한다.
- `operation list|show|watch|cancel|resume|recover`, Ctrl+C 협조 취소와 검증된 stale-lock 회수를 제공한다.
- base/branch 생성은 저장된 recipe와 resource를 재사용하는 `base resume`, `branch resume` 경로를 제공한다.
- KB 모호성은 저장된 후보 집합 안에서만 `kb candidates|status|select|reject`로 해결한다.
- 모든 VM 시작 경로는 recipe 또는 `--safe`로 해석된 host memory reserve를 적용한다.
- artifact는 immutable branch instance/materialization/operation namespace에 temp → hash → flush/sync → rename 순서로 기록한다.
- branch snapshot은 `PoweredOff`, non-Saved cold point만 지원하며 UUID/parent/current pointer와 attachment chain을 물리적 진실로 사용한다.
- checkout과 clone은 검증 전 `PENDING` materialization을 만들고 guest-dependent 작업을 공통 gate로 차단한다.
- snapshot delete와 branch destroy는 fingerprint-bound plan을 사용하고, artifact와 감사 이력을 보존한다.
- snapshot backup은 사용자가 지정한 절대 경로를 논리 failure domain으로 사용한다.

현재 지원하지 않는 기능은 다음과 같다.

- online snapshot, Saved-state snapshot/restore
- foreign snapshot adopt, recursive/range delete, host artifact rewind
- `branch abandon --keep-vm`과 prerequisite 수동 주입
- namespaced `project list|current|use`, `doctor`, `artifact list|verify|export|prune` (`use`와 `current` root 편의 명령만 현재 지원)
- 모든 runtime 오류의 JSON envelope와 세분화된 exit code
- snapshot 외 mutation 전체의 간결한 사람용 renderer와 JSONL progress protocol

## 2. 대상 선택과 출력

### 2.1 project와 branch

`--workspace`, `--state-db`, `--project`, `--explicit`, `--safe`, `--json`은 global option이며 root command 앞이나 leaf subcommand 뒤에 둘 수 있다.

project 선택 규칙은 다음과 같다.

1. `--project <id>`가 있으면 그 값을 사용한다.
2. 없고 state DB에 project가 정확히 하나면 사람용 convenience mode에서 자동 선택한다.
3. project가 0개 또는 여러 개면 명시적 선택을 요구한다.
4. `--explicit`이면 project 수와 관계없이 `--project`가 필수다.

현재 `--explicit`은 branch까지 강제하지 않는다. branch-scoped 명령에서 `--branch`를 생략하면 project cursor가 사용될 수 있으므로 자동화에서는 항상 `--explicit --project <project> --branch <branch>`를 함께 쓴다. `use <branch-id>`는 cursor를 바꾸고 `current`는 현재 cursor를 조회한다.

### 2.2 사람용 출력과 JSON

기본 출력은 renderer가 구현된 응답만 간결하게 표시하고, 나머지는 pretty JSON을 출력한다. 현재 사람용 요약이 있는 대표 응답은 다음과 같다.

- `status`, `current`, `use`
- `branch identity`
- base/branch 생성의 일부 결과
- 목적별 `snapshot list|tree|current|show`
- snapshot create/checkout/verify/reconcile/delete/protect/unprotect/clone/test/backup 결과와 receipt

`--json`은 성공 응답의 완전한 machine-readable payload를 stdout에 출력한다. 그러나 runtime 오류는 아직 안정된 JSON envelope가 아니며 문자열 stderr와 일반 exit code에 의존한다. 자동화는 성공 JSON schema를 사용할 수 있지만 오류 문자열과 exit code를 장기 호환 계약으로 간주해서는 안 된다.

`snapshot list`는 available snapshot 표와 audit-only tombstone 수, `tree`는 available parent hierarchy와 working node, `current`는 working/materialization/assurance/next action, `show`는 단일 snapshot과 delete blocker를 표시한다. 이 명령들의 `--json` payload는 complete stored/live evidence를 유지하므로 자동화는 사람용 renderer를 parse하지 않는다.

## 3. 상태를 읽는 기준

### 3.1 lifecycle

`status`의 `lifecycle.state`는 branch가 장기간 유지하는 update 실험 상태다. 대표 값은 `READY`, `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED`다. 호환성을 위해 같은 값이 `record.state`에도 남아 있다.

| 필드 | 의미 |
|---|---|
| `lifecycle.state` | branch의 지속 상태 |
| `lifecycle.last_verified_step` | 마지막 검증 checkpoint |
| `lifecycle.last_error` | lifecycle을 변경한 흐름의 마지막 오류 |
| `lifecycle.retryable` | 저장된 lifecycle 오류의 재시도 가능 여부 |
| `lifecycle.legacy_transient_state` | 구 build가 operation을 lifecycle에 기록했는지 여부 |
| `lifecycle.warning` | 자동 추론을 하지 않는 이유와 보존 지침 |

debug, artifact 수집, driver 조회와 power 전환의 성공은 `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED`를 `READY`로 승격하지 않는다.

### 3.2 capability

`status.capabilities`는 lifecycle과 독립적으로 바뀌는 기능 상태다.

```json
{
  "guest_debug": {
    "enabled": true,
    "pipe": "\\\\.\\pipe\\branch-kd"
  },
  "host_debugger": {
    "state": "STOPPED",
    "pid": null
  }
}
```

`debug enable|disable`은 guest BCD와 VirtualBox UART를 검증한 뒤 `guest_debug`만 갱신한다. `debug start|stop`은 host debugger process 상태만 갱신한다.

### 3.3 operation

operation은 일시 작업의 지속 레코드다.

| 필드 | 의미 |
|---|---|
| `operation_id` | `op-...` 형식 식별자 |
| `status` | `RUNNING`, `CANCEL_REQUESTED`, `SUCCEEDED`, `FAILED`, `INTERRUPTED` |
| `attempt` | 같은 project/branch/operation의 시도 번호 |
| `previous_lifecycle` | 작업 시작 전 lifecycle |
| `checkpoint` | 마지막 persisted host checkpoint |
| `owner_pid`, `owner_process_started_at`, `owner_user_sid` | owner process와 Windows 사용자 증거 |
| `heartbeat_at` | 별도 DB connection이 갱신하는 생존 시각 |
| `safe_state` | 실패 후 확인해야 할 안전 상태 |
| `error_code`, `error_message`, `retryable`, `next_actions` | 실패와 후속 행동 |

resource key는 작업에 따라 project, base, branch instance, VM UUID, snapshot tree, destination path, test-results root 등을 포함한다. 하나라도 다른 active operation이 보유하면 두 번째 mutation은 VirtualBox/guest/file 부수효과 전에 `BUSY`로 끝난다.

### 3.4 snapshot materialization

snapshot UUID와 현재 guest 상태를 같은 것으로 취급하지 않는다.

| 개념 | 의미 |
|---|---|
| managed snapshot | WinBranch가 소유권·logical name·captured state를 기록한 immutable cold point |
| working node | 현재 snapshot 아래의 변경 가능한 VirtualBox machine state |
| materialization | snapshot checkout 또는 clone 결과가 현재 branch instance에 구체화된 기록 |
| observation | stored/live 비교를 append-only로 남긴 reconcile 증거 |

materialization 상태는 다음과 같다.

| 상태 | 의미 | 허용 행동 |
|---|---|---|
| `PENDING` | 구조 또는 guest 검증 전 | `branch stop`, snapshot 조회/verify/reconcile, DB-only protect, operation 진단 |
| `VERIFIED` | 현재 head가 선택한 검증 계약을 통과 | 일반 guest-dependent 작업 |
| `DRIFTED` | identity, transport, medium chain, current pointer 등 불일치가 확인됨 | `branch stop`, 진단·reconcile·새 managed checkout |

checkout과 clone 직후 lifecycle과 transport는 신뢰하지 않는다. start, KB, debug, agent, PowerShell, file, collect, artifact write와 topology-changing snapshot/clone은 `MATERIALIZATION_PENDING` 또는 `MATERIALIZATION_DRIFTED`로 차단된다.

top-level `status`는 각 active branch의 materialization ID, origin, verification state, assurance, age와 상태별 exact next action을 표시한다. complete verification evidence와 fingerprint를 확인할 때는 다음 명령을 사용한다.

```powershell
winbranch snapshot current --branch <branch> --project <project> --live
```

### 3.5 KB 사용자 조치

KB 흐름이 `NEEDS_USER_ACTION`이면 SQLite를 직접 열지 않는다.

```powershell
winbranch kb candidates --branch <branch> --project <project>
winbranch kb select --branch <branch> --guid <catalog-guid> --project <project>
# 또는
winbranch kb reject --branch <branch> --guid <catalog-guid> --reason "검토 사유" --project <project>
winbranch branch resume <branch> --project <project>
```

selection fingerprint는 recipe, stable guest identity와 정렬된 candidate set에 묶인다. identity, recipe 또는 후보 내용이 바뀌면 이전 결정을 재사용하지 않는다. select/reject는 package를 다운로드하거나 설치하지 않으며 safe state는 `NO_PACKAGE_DOWNLOADED_OR_INSTALLED`다.

## 4. 명령별 상태 변경 경계

| 명령 | lifecycle | capability/materialization | 주요 부수효과 |
|---|---|---|---|
| `branch create\|resume` | 변경 가능 | identity/KB metadata | clone, boot, install, reboot |
| `branch clone` | target 생성 | target `PENDING` | linked/full VM clone |
| `branch start\|stop` | 보존 | 보존 | VM power 변경 |
| `debug enable\|disable` | 보존 | `guest_debug` | BCD, cold UART, 정상 reboot |
| `debug start\|stop` | 보존 | `host_debugger` | host `kd.exe` |
| `collect`, `driver`, file/screenshot | 보존 | artifact provenance | guest staging과 host file |
| `snapshot create` | 보존 | `VERIFIED` capture materialization | cold snapshot 생성 |
| `snapshot checkout` | captured lifecycle은 verify 전 미적용 | 새 `PENDING` | 선택적 preserve 후 restore, transport 격리 |
| `snapshot verify` | captured stable lifecycle 적용 가능 | `VERIFIED` 또는 `DRIFTED` evidence | 선택적으로 boot/guest probe/normal shutdown |
| `snapshot reconcile` | drift 시 안전 상태 반영 가능 | observation, 필요 시 drift head | stored/live 비교를 DB에 append |
| `snapshot delete` | 보존 | target tombstone | non-current leaf merge/delete |
| `snapshot protect` | 보존 | protection reason 추가 | DB write만 |
| `snapshot protections` | 보존 | 보존 | protection/linked-clone dependency 조회 |
| `snapshot unprotect` | 보존 | unscoped `USER` reason만 제거 | DB plan/confirm write |
| `snapshot test` | source 보존 | disposable materialization/test run | clone, boot, script, result commit, revert, destroy |
| `snapshot backup` | 보존 | backup/verification evidence | user path의 full clone과 선택적 restore drill |
| `branch destroy` | active record 제거, instance `DESTROYED` | target dependency release | VM/media 제거, audit/artifact 보존 |

## 5. Snapshot 사용 계약

### 5.1 조회: stored, live, reconcile

```powershell
winbranch snapshot list --branch <branch> --project <project>
winbranch snapshot tree --branch <branch> --project <project> --live
winbranch snapshot current --branch <branch> --project <project> --live
winbranch snapshot show <name-or-uuid> --branch <branch> --project <project> --live
winbranch snapshot reconcile --branch <branch> --project <project>
```

- 기본 조회는 SQLite stored state만 읽는다.
- `--live`는 VirtualBox tree/current/modified/power/session/attachment chain을 읽어 비교하지만 DB를 갱신하지 않는다.
- `reconcile`은 append-only observation을 저장하는 mutation이다.
- backend failure는 `UNKNOWN` observation만 추가하며 마지막 trusted materialization을 덮어쓰지 않는다.
- foreign 또는 marker가 손상된 snapshot을 자동 adopt/delete/rename하지 않는다.
- snapshot ref는 exact name, full UUID 또는 unique UUID prefix로 해석한다.
- stored 또는 live tree가 200개를 넘으면 자동 truncate하지 않고 `SNAPSHOT_TREE_LIMIT_EXCEEDED`로 거부한다.

### 5.2 create

```powershell
winbranch snapshot create <name> --branch <branch> --project <project> --stop
```

snapshot mutation은 cold `PoweredOff`, non-Saved VM에서만 허용한다. Running VM에 `--stop`을 주면 정상 종료 후 생성하고 최종 상태는 PoweredOff다. Saved state는 암묵적으로 폐기하지 않는다.

이름은 branch instance 안에서 대소문자 무시 unique이며 삭제 tombstone의 이름도 재사용하지 않는다. create는 captured lifecycle과 attachment chain을 기록하고 현재 working state의 `VERIFIED` capture materialization을 만든다.

### 5.3 checkout: working state 보존 또는 명시적 폐기

```powershell
# 권장: 현재 변경분을 새 managed snapshot으로 보존
winbranch snapshot checkout <ref> --branch <branch> --project <project> `
  --preserve-current-as <new-name> --dry-run
winbranch snapshot checkout <ref> --branch <branch> --project <project> `
  --preserve-current-as <new-name> --confirm-plan <hash>

# 변경분을 폐기할 때만: side-effect-free plan을 먼저 확인
winbranch snapshot checkout <ref> --branch <branch> --project <project> `
  --discard-working-state --dry-run
winbranch snapshot checkout <ref> --branch <branch> --project <project> `
  --discard-working-state --confirm-plan <hash>
```

working node가 modified이면 checkout은 자동 폐기하지 않는다.

1. `--preserve-current-as <name>`을 사용하면 현재 working point를 managed snapshot으로 먼저 확정한다.
2. `--dry-run`은 VM을 stop/restore/capture하지 않고 stable live double-read, disk headroom과 working fingerprint에 묶인 plan hash를 반환한다.
3. 상태를 확인한 뒤 같은 live fingerprint에 대해서만 선택한 preserve/discard flag와 `--confirm-plan <hash>`를 실행한다. 전달한 stale hash는 preserve 경로에서도 거부된다.

`--dry-run`은 `--stop`과 함께 쓸 수 없다. VM이 Running이면 먼저 명시적으로 `branch stop`을 실행한 뒤 계획한다. preserve와 discard는 parser 단계에서 함께 지정할 수 없다. 기존 호환성을 위해 modified가 아닌 working state의 직접 checkout과 preserve 실행은 hash 없이도 허용하지만, 위험 동작 검토가 필요한 운영 흐름은 항상 dry-run/confirm을 사용한다.

restore 직후 UART, NAT redirect, host debugger/agent transport는 disabled/untrusted로 재격리되고 materialization은 `PENDING`이다. 성공 receipt의 `next_actions`에 나온 `snapshot verify`를 실행하기 전 guest state를 사용하지 않는다.

### 5.4 verify와 assurance level

```powershell
# cold 구조 검증
winbranch snapshot verify --branch <branch> --project <project>

# cold 구조 + guest identity/KB/debug/Additions/agent + 정상 종료
winbranch snapshot verify --branch <branch> --project <project> --start-and-return
```

일반 checkout은 cold structural verification만으로 `VERIFIED`가 될 수 있다. `--start-and-return`은 VM을 시작해 guest evidence를 확인하고 정상 종료해 PoweredOff로 돌려놓는다. clone materialization은 `--start-and-return`이 필수다.

두 모드는 모두 `VERIFIED`라는 상태를 사용한다. 사람 출력은 `COLD_STRUCTURAL`, `GUEST_START_AND_RETURN`, `CAPTURED_CURRENT_STATE` assurance를 구분하며, delete 같은 후속 topology evidence 뒤에도 보존된 guest/identity evidence로 assurance를 유지한다. 자동화는 complete JSON evidence를 확인한다.

- `cold-structural`: current UUID, modified=false, power/session, controller/port/device/medium root와 transport 격리 검증
- `start-and-return`: 위 항목에 Windows identity, KB state, guest debug, Guest Additions, LocalSystem agent health/hash, transport와 정상 종료를 추가

일시적인 backend/guest 실패는 `PENDING`을 유지하고 retry evidence를 남긴다. 구조·identity·transport 불일치는 append-only `DRIFTED` evidence를 남긴다. `DRIFTED`는 sticky하며 같은 materialization을 재검증해 지우지 않는다. 새 managed snapshot checkout으로 새 `PENDING` materialization을 만든 뒤 다시 검증한다.

### 5.5 branch clone

```powershell
winbranch branch clone --source-branch <source> --source-snapshot <ref> `
  --name <target> --mode linked --stop --project <project>
winbranch snapshot verify --branch <target> --start-and-return --project <project>
```

- source는 immutable managed snapshot UUID로 고정한다.
- `--source-working --checkpoint <name>`은 현재 working state를 protected clone anchor로 먼저 capture한다.
- linked clone은 source snapshot과 parent medium dependency를 기록하며 target destroy 전까지 source delete를 막는다.
- full clone은 source medium UUID/path 비참조를 확인한다.
- target은 새 VM UUID/MAC/ownership을 가지며 local snapshot tree가 없는 `PENDING` materialization으로 시작한다.
- linked chain depth는 최대 8이다. 암묵적으로 full clone으로 전환하지 않는다.

### 5.6 delete와 protect

```powershell
winbranch snapshot delete <ref> --branch <branch> --project <project> --dry-run
winbranch snapshot delete <ref> --branch <branch> --project <project> `
  --confirm-plan <hash>
winbranch snapshot protect <ref> --branch <branch> --project <project>
winbranch snapshot protections <ref> --branch <branch> --project <project>
winbranch snapshot unprotect <ref> --branch <branch> --project <project> --dry-run
winbranch snapshot unprotect <ref> --branch <branch> --project <project> `
  --confirm-plan <hash>
```

delete는 managed, available, non-current leaf만 허용한다. child, current pointer, `USER|ROLE|CLONE_DEPENDENCY|BACKUP_REQUIRED` protection 또는 active linked clone edge가 있으면 거부한다. 실행 시 fresh plan hash를 다시 확인한다.

delete는 VirtualBox snapshot을 merge/delete하고 DB snapshot은 `DELETED` tombstone으로 남긴다. host artifact, materialization, verification, observation과 receipt는 삭제하지 않는다.

`snapshot protect`는 대상과 선택한 backup의 소유권·hash verify·restore drill을 먼저 검증한 뒤 `USER`와 선택적 `BACKUP_REQUIRED:<backup-id>`를 한 transaction으로 추가한다. `protections`는 protection reason과 active linked clone edge를 provenance와 함께 조회한다.

`snapshot unprotect --dry-run`은 현재 blocker 집합에 묶인 plan hash를 반환한다. confirm은 exact blocker 집합을 transaction 안에서 다시 비교하고 **unscoped `USER` reason만** 제거한다. `ROLE`, `CLONE_DEPENDENCY`, `BACKUP_REQUIRED`와 scoped legacy USER reason은 제거하지 않는다. linked clone dependency는 target branch destroy가 성공하면 해당 edge에 한해 자동 해제된다.

### 5.7 disposable snapshot test

```powershell
winbranch snapshot test <ref> --branch <branch> --profile .\profile.ps1 `
  --results C:\winbranch-results --project <project>
winbranch snapshot test-recover <test-run-id> --project <project>
```

`--results`는 절대 경로여야 한다. test는 source VM에서 직접 실행하지 않고 snapshot-derived ephemeral linked clone을 만든다. clean verify, return point, profile 실행, 외부 결과의 atomic commit, return point 복원·검증과 target destroy 순서로 동작한다.

실패 상태에 따라 `RESULT_EXPORT_REQUIRED`, `REVERT_REQUIRED`, `CLEANUP_REQUIRED`로 보존한다. `test-recover`는 운영자가 ephemeral instance를 검증·destroy해 durable status가 `DESTROYED`일 때만 run을 terminal failure로 닫는다. DB row나 VM directory를 직접 지워 복구 조건을 우회하지 않는다.

### 5.8 user-selected-path backup

```powershell
winbranch snapshot backup create <ref> --branch <branch> `
  --destination C:\WinBranchBackupRoot --project <project>
winbranch snapshot backup verify <backup-id> --restore-drill --project <project>
winbranch snapshot protect <ref> --branch <branch> `
  --require-backup <backup-id> --project <project>
```

`--destination`은 사용자가 입력한 기존 또는 생성 가능한 **절대 경로**다. WinBranch는 그 경로 아래 `winbranch-backups\<operation-id>`에 cold full clone과 manifest를 만들고, full-clone VM을 `/WinBranch/Backups` group에 registered resource로 유지한다. 이 backup VM이나 VDI를 일반 branch cleanup 대상으로 삭제하지 않는다.

failure-domain 의미는 다음과 같이 분리한다.

- `destination_failure_domain`: 사용자가 선택한 path 기반 논리 경계
- `source_volume_failure_domain`, `destination_volume_failure_domain`: 실제 volume 식별자
- `physical_volume_separation`: source와 destination volume이 다른지 여부

준비된 fixed filesystem이 `C:` 하나뿐이어도 `C:\WinBranchBackupRoot` 같은 사용자 경로를 사용할 수 있다. 이 경우 backup은 path-level 격리와 독립 full clone/hash evidence를 제공하지만 `physical_volume_separation=false`이며 디스크/장치 장애 격리를 주장하지 않는다.

backup create 직후 상태는 `BACKUP_CREATED_UNVERIFIED`다. `backup verify`는 manifest payload를 독립 re-hash한다. `--restore-drill`은 backup root 아래 disposable full restore target을 만들고 UART/NAT가 격리된 상태로 boot, identity 확인, 정상 종료와 삭제를 수행한다. drill target은 정리하지만 원본 cold backup VM은 보존한다. hash verify와 restore-drill evidence가 모두 있어야 `--require-backup` protection에 연결할 수 있다.

## 6. Operation 중단과 복구

조회·제어 명령:

```powershell
winbranch operation list --project <project>
winbranch operation show <operation-id>
winbranch operation watch <operation-id> --timeout-seconds 300
winbranch operation cancel <operation-id>
winbranch operation recover <operation-id> --stale-after-seconds 30
winbranch operation resume <operation-id>
```

복구 순서:

1. `operation show`와 `status --json`을 확인한다. snapshot 작업이면 `snapshot current --live`와 `snapshot reconcile`의 차이를 인지하고 먼저 read-only live view를 사용한다.
2. owner가 살아 있으면 `operation cancel` 또는 원래 터미널의 Ctrl+C 1회로 `CANCEL_REQUESTED`를 기록하고 `watch`로 persisted checkpoint 종결을 기다린다.
3. Ctrl+C 2회째는 Windows 기본 종료로 handoff된다. 시작 시 stderr에 출력된 operation ID를 보존한다.
4. owner가 죽고 heartbeat가 기본 30초 이상 stale일 때만 같은 owner SID의 PowerShell에서 `operation recover`를 실행한다. 최소 허용값은 15초다.
5. live PID/creation time이 일치하거나 process 조회가 access denied이면 `BUSY` 또는 `OWNER_PROCESS_INACCESSIBLE`로 거부한다. lock을 직접 삭제하지 않는다.
6. source operation이 `FAILED` 또는 `INTERRUPTED`인지 확인하고 `operation resume`을 실행한다. resume은 새 operation/lock을 만들고 journal과 live evidence를 다시 검증한다.

현재 `operation resume` 지원 범위:

- `base.create|base.resume|branch.create|branch.resume`
- `snapshot.create|snapshot.checkout|snapshot.verify|snapshot.reconcile|snapshot.delete`
- `branch.clone.snapshot`
- `snapshot.backup.create|snapshot.backup.verify`

`snapshot.test`, `snapshot.test.recover`, `snapshot.protect`와 임의 remote command는 generic resume 대상이 아니다. snapshot recovery는 side effect를 단순 재호출하지 않는다. durable/live evidence가 충분하면 commit하고, 없으면 보존 대상과 manual next action을 가진 `QUARANTINED_MANUAL_ACTION` receipt를 남긴다.

같은 ID의 non-`READY` branch에 `branch create`를 다시 실행하면 side effect 전에 `BRANCH_RESUME_REQUIRED`로 끝난다. 저장된 `branch resume <branch-id> --project <project>`를 사용한다. 기존 `READY` branch의 멱등 재검증만 compatibility mode로 남아 있으며 receipt가 create와 resume을 구분한다.

## 7. Host memory와 disk headroom

VM start 전 memory reserve 결정 순서:

1. global `--safe <MiB>`
2. recipe `resources.min_host_free_after_start_mb`
3. recipe default가 해석한 제품 기본값 4096 MiB

허용 조건:

```text
available_memory_mb >= vm.memory_mb + resolved_reserve_mb
```

`--safe`는 검사를 켜는 스위치가 아니라 reserve override다. 최소 1024 MiB이며 0으로 검사를 끌 수 없다. branch start뿐 아니라 base/branch create/resume, debug reboot, agent transport reboot, snapshot verify/test/restore-drill의 VM start에도 같은 gate를 적용한다.

snapshot create/checkout/clone/delete/backup/test는 source 또는 destination volume의 disk observation과 plan binding을 기록한다. 현재 snapshot policy는 예상 증가량 8 GiB와 작업 후 최소 여유 20 GiB를 사용하며, 상태가 plan 이후 바뀌면 stale/insufficient-headroom 오류로 중단한다.

## 8. Recipe 계약

- `schema_version`은 `2`다.
- base `snapshot_name`은 `frozen-base`다.
- `iso.id`와 `iso.path` 중 정확히 하나만 지정한다.
- relative `iso.path`와 `guest_agent.host_binary`는 recipe 파일 디렉터리 기준이다.
- CPU 1~4, memory 2048~4096 MiB, disk 32 GiB, group `/WinBranch/Templates`다.
- VM 이름은 `[SEALED] `로 시작하고 Guest Additions를 설치한다.
- agent service 이름은 `WinBranchAgent`다.
- `resources.max_running_branches`는 현재 정확히 1이다.
- 제거된 `classic_debug_tools`는 validation error다.

실행 CWD는 상대 경로 해석에 영향을 주지 않는다. legacy DB에 `spec_source_path`가 없을 때만 workspace fallback을 시도하며 오류에 그 사실을 표시한다.

## 9. Artifact 기록과 보존

새 artifact는 다음 provenance를 필수로 가진다.

- immutable `branch_instance_id`
- 현재 materialization ID
- 해당되는 snapshot UUID
- operation ID와 provenance namespace

파일 기록은 같은 filesystem의 unique partial에 쓴 뒤 hash, flush/sync와 atomic rename을 완료하고 SQLite index를 갱신한다. 실패한 partial은 정상 artifact로 노출하지 않는다.

checkout은 host artifact를 되감지 않는다. snapshot delete와 branch destroy도 artifact file/index, materialization, verification과 receipt를 보존한다. 같은 표시용 branch ID를 다시 사용해도 immutable branch instance가 과거 결과와 새 결과를 구분한다.

현재 `artifact list|verify|export|prune`은 없다. 조회는 `--json` receipt와 state DB evidence에 의존하므로 provenance를 모르는 `.partial`이나 과거 instance directory를 임의 삭제하지 않는다.

## 10. Debug와 snapshot의 상호작용

`debug enable`은 Running 또는 PoweredOff branch를 지원하지만 materialization이 `VERIFIED`여야 한다. Saved state는 폐기하지 않는다. 내부에서 guest BCD를 검증하고 정상 종료, cold UART 설정, 재시작 후 BCD/UART를 다시 확인하며 성공 시 VM은 Running이다.

snapshot capture는 cold point만 허용하므로 debugger를 중지하고 branch를 정상 종료해야 한다. checkout은 snapshot에 저장돼 있던 UART/NAT 설정이 되살아날 수 있음을 전제로 restore 직후 transport를 다시 격리한다. verify 전에는 host debugger를 연결하지 않는다.

debug/collect가 성공해도 KB lifecycle은 보존된다. 예를 들어 `NEEDS_USER_ACTION`에서 debug가 성공하면 기대 결과는 다음과 같다.

```text
lifecycle.state: NEEDS_USER_ACTION
capabilities.guest_debug.enabled: true
operation.status: SUCCEEDED
```

## 11. 변경 검증과 release gate

문서·CLI 변경의 최소 gate:

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --jobs 1
cargo test --workspace --all-targets --jobs 1
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p winbranch-cli -p winbranch-guest-agent --jobs 1
target\release\winbranch.exe --help
target\release\winbranch.exe snapshot --help
```

실제 VirtualBox snapshot 인수는 [SNAPSHOT_TEST_GUIDE.md](SNAPSHOT_TEST_GUIDE.md)의 cold-only, stored/live, materialization, fault/recovery, clone/delete/test/backup matrix를 사용한다. 현재 구현 완료 판정과 fixture 증거를 가이드라인에 중복 기록하지 않고 [SNAPSHOT_TEST_RESULTS.md](SNAPSHOT_TEST_RESULTS.md)에 유지한다.

## 12. 현재 알려진 UX 부채

이번 snapshot UX 수직 단위는 status materialization, 목적별 list/tree/current/show, mutation receipt, checkout dry-run, protection 조회/unprotect, assurance와 backup failure-domain 경고까지 구현했다. 다음 항목은 UX 리팩터링 완료 조건에 남아 있다.

- snapshot test 실패 시 result path, disposable target과 required recovery stage를 한 화면에 유지
- delete precondition 실패를 child/current/protection/clone-edge별 구조화 error로 통일
- `--explicit` branch 강제와 target-selection source 표시
- 모든 runtime 오류의 JSON envelope, 안정된 exit code와 snapshot-specific next action
- snapshot 외 leaf argument/flag의 부수효과·기본값·복구법 help
- artifact 탐색/export/prune와 branch history UX

이 목록의 우선순위와 인수 조건은 [UX_REFACTORING_PLAN.md](UX_REFACTORING_PLAN.md)를 따른다.
