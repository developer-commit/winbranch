# WinBranch 구현 문서

기준: 2026-08-07 현재 작업 트리
상태: branch snapshot 완료 계획 75/75, 장기 CLI/UX와 CLI/application 계층 분리 완료

이 문서는 현재 구현의 단일 기술 기준이다. 사용자 절차는 [USAGE.md](USAGE.md), 자동·실환경 검증 절차와 최신 결과는 [TESTING.md](TESTING.md)를 참고한다. 과거 계획의 체크리스트와 완료 판정은 이 문서의 현행 상태로 통합했다.

## 1. 제품 범위와 결정

WinBranch는 sealed Windows base VM의 cold snapshot에서 격리 branch를 만들고, Windows Update, classic serial kernel debugging, driver와 artifact 실험을 durable operation으로 실행한다.

현재 제품 결정:

- Host와 guest orchestration은 Windows x86_64와 VirtualBox 7.2 API 7002를 기준으로 한다.
- Snapshot은 `PoweredOff`, non-Saved cold point만 지원한다.
- Kernel-debug transport는 UART1 serial named pipe만 지원한다.
- Guest BCD, VirtualBox UART/pipe와 connection guidance는 제품 책임이다.
- Host KD/WinDbg 설치·실행·연결 검증·종료는 사용자 책임이다.
- KDNET, UDP relay, project-owned kernel-debug network와 Store/AppX WinDbg는 active 코드·CLI·state에 없다.
- Network debugging을 다시 도입하려면 기존 serial 계약과 NIC1/agent transport를 재사용하지 않는 독립 capability와 security review가 필요하다.

## 2. 구성과 계층

```text
winbranch CLI adapter
├── Clap parse / terminal·JSON·JSONL rendering / Ctrl+C
└── winbranch-application
    ├── request-local target / read / privilege policy
    ├── operation lifecycle / resource lock / command dispatch
    ├── structured outcome / structured application error
    ├── domain / recipe validation
    ├── orchestrator / ownership / journal / recovery / drift
    ├── SQLite state / operation / snapshot / artifact / credential
    ├── hypervisor-neutral HypervisorBackend
    │   └── VirtualBox backend
    │       └── winbranch-vbox safe façade
    │           └── pinned vbox_raw + VirtualBox 7.2 C API
    └── VirtualBox Guest Control
        └── LocalSystem winbranch-agent
```

| 계층 | 책임 |
|---|---|
| `crates/cli` | Clap command surface, application request 변환, human/JSON/error/progress rendering, Ctrl+C와 process exit |
| `crates/application` | request-local target/read/privilege/tracking 정책, operation lifecycle, 전체 command dispatch, structured outcome/error |
| `crates/domain` | recipe와 입력 정책 검증 |
| `crates/orchestrator` | operation, ownership, VM/guest 흐름, snapshot/materialization/recovery |
| `crates/state` | SQLite migration, durable state, append-only evidence와 transaction |
| `crates/hypervisor` | backend-neutral DTO/trait |
| `crates/vbox-backend` | VirtualBox backend 구현 |
| `crates/winbranch-vbox` | BSTR/SAFEARRAY/interface/progress의 safe façade와 COM lifecycle |
| `crates/guest-agent` | LocalSystem allowlist 작업, journal, update/debug/file 정책 |

VirtualBox 관련 raw pointer, COM interface, BSTR/SAFEARRAY와 그 수명주기 `unsafe`는
`winbranch-vbox` façade 경계에 둔다. Windows process/console/disk API를 호출하는 별도
OS FFI `unsafe`는 각각 application platform, CLI progress, orchestrator disk probe 모듈이
소유한다. Orchestrator와 CLI는 raw COM object나 CLI text scraping에 의존하지 않는다.
`VBoxManage`, VDI/XML 직접 편집과 VirtualBox registry 조작은 구현 경로에 없다.

`HypervisorBackend` 오류는 `HypervisorErrorKind`로 분류한다. VirtualBox adapter가
HRESULT, COM operation과 VERR 상세를 공급자 중립 kind로 변환하며, orchestrator는
공급자 오류 문자열이 아니라 typed kind와 재검증한 live state를 사용해 재시도를 결정한다.

`NativeOrchestrator`는 동작과 journal 순서를 공유하는 단일 타입을 유지하되 구현 소유권은
`context.rs`와 `native/{identity,artifact,payload,guest,agent_runtime,agent_transport,debug,base,branch,lifecycle}.rs`
모듈로 나눈다. 별도 service object나 공통 context trait은 두지 않는다.

### 2.1 Application 진입점과 adapter 경계

`winbranch-application`의 공식 실행 진입점은 `Application::execute(ExecutionRequest, ExecutionObserver)`다.

- `ApplicationRuntime`은 workspace/state path, hypervisor backend factory와 host-context factory를 주입받는다.
- `ExecutionRequest`는 command, requested project, explicit mode, memory reserve, secret-disclosure authorization과 adapter가 수집한 credential input을 전달한다.
- `CommandOutcome`은 payload, resolved target, read semantics, operation ID와 CLI presentation hint를 반환한다.
- `ApplicationError`는 code/category/retryable/safe state, resolved target, operation ID, details와 next actions를 locale이나 stdout 형식 없이 반환한다.
- operation observer는 application이 operation row와 resource lock을 만든 직후 호출된다. CLI observer는 application operation 포트로 progress cursor 조회와 Ctrl+C cancellation relay를 연결한다.
- application crate의 기본 feature에는 Clap이 없다. CLI crate만 `cli` feature를 활성화해 같은 command DTO에 Clap derive를 부착한다.
- application 내부 dispatch/tracking/state helper는 외부에 공개하지 않는다. CLI 단위 테스트에
  필요한 진단 helper만 dev-dependency의 `test-support` feature로 제한한다.
- CLI output mode, locale, target, operation ID와 read semantics는 invocation별 `CliRenderContext`에 저장되며 application이나 process-global 상태를 사용하지 않는다.

따라서 후속 HTTP/JSON adapter는 CLI parser, stdout 또는 subprocess를 거치지 않고 같은 application entry point를 호출할 수 있다. HTTP listener, actor ownership, idempotency key, upload/path sandbox와 daemon recovery는 이 계층 분리 범위에 포함하지 않는다.

## 3. 상태 모델

### 3.1 Lifecycle, capability와 operation

서로 다른 시간축의 상태를 분리한다.

- lifecycle: branch의 장기 update 실험 상태 (`READY`, `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED`)
- capability: guest debug, optional agent TCP처럼 lifecycle과 독립적인 기능 상태
- operation: 일시 mutation의 owner, lock, checkpoint, heartbeat, error와 receipt
- materialization: snapshot checkout/clone 결과가 현재 branch instance에 구체화된 상태

Debug, collect, driver, file 또는 power 작업 성공은 기존 `NEEDS_USER_ACTION`, `FAILED`, `DRIFTED` lifecycle을 `READY`로 승격하지 않는다.

모든 mutation은 부수효과 전에 persistent operation을 만들고 필요한 resource key를 한 transaction에서 lock한다. Operation은 다음을 보존한다.

- owner PID, process creation time과 user SID
- attempt, request, previous lifecycle
- checkpoint, heartbeat, cancellable과 safe state
- error code/message/retryable/next action
- terminal response와 receipt payload hash

Heartbeat는 별도 DB connection으로 갱신한다. Stale recovery는 PID와 creation time, SID와 heartbeat를 모두 검증하며 live 또는 inaccessible owner의 lock을 회수하지 않는다.

### 3.2 Snapshot과 provenance

현재 active schema는 v19이며 v15 snapshot 모델, v18 payload 기본 모델과 v19 payload 실행 복구 metadata를 포함한다.

- durable `branch_instance_id`
- case-insensitive managed snapshot name과 삭제 tombstone
- append-only materialization, verification, observation과 head
- operation event와 checkpoint-bound receipt
- clone dependency, protection reason, test run과 backup manifest
- immutable artifact namespace
- branch instance/materialization-bound payload manifest, terminal payload run과 stable recovery identity

Snapshot topology의 물리적 진실은 VirtualBox UUID, parent/current pointer, modified bit, controller/attachment와 complete medium chain이다. DB는 ownership, logical name, captured lifecycle, materialization, dependency와 감사 이력을 소유한다.

새 artifact는 다음 provenance를 필수로 가진다.

```text
branch_instance_id
materialization_id
optional snapshot_uuid
operation_id
provenance_namespace
```

파일은 같은 filesystem의 unique partial에 기록한 뒤 hash, flush/sync와 atomic rename을 완료하고 index를 갱신한다. Checkout, snapshot delete와 branch destroy는 host artifact를 rewind/delete하지 않는다. Legacy unscoped artifact는 추정 migration하지 않고 read-only provenance로 남긴다.

### 3.3 Migration과 compatibility

- 기존 migration을 수정하지 않고 새 version으로 forward migrate한다.
- v15 migration은 시작 전 SQLite backup과 `integrity_check`, transaction rollback, FK/CHECK/unique를 검증한다.
- 과거 KDNET/network state table은 migration의 `DROP TABLE IF EXISTS`와 migration test에만 남는다.
- 과거 `host_debugger_state`, `windbg_pid` column은 destructive migration을 피하기 위한 inert compatibility data다. 현재 판단·출력·mutation·snapshot/destroy gate에 사용하지 않는다.
- 숨김 CLI alias는 기존 input을 parse할 수 있지만 canonical command로 안내하거나 안전한 structured error를 반환한다.
- v18은 `payloads`, `payload_runs`를 additive migration으로 만들며 payload ID를 project/branch/active instance/current materialization과 분리할 수 없게 FK와 record binding을 둔다.
- v19는 기존 `payload_runs`를 transaction 안에서 rebuild하여 complete run plan, stable agent request ID와 guest process ID를 보존하고 `CANCELED` terminal status를 추가한다. v18 row는 기존 argv/timeout/profile/plan hash와 result/receipt를 손실 없이 이관한다.

## 4. Provisioning, update와 guest control

Base 생성은 ISO fingerprint/detection, VM resource, unattended Windows, Guest Additions, LocalSystem agent, elevation evidence, recovery prompt 억제, Automatic Updates freeze, guest BCD debug target, cold `frozen-base` snapshot과 ownership 저장을 단계별 checkpoint로 수행한다.

Branch는 저장된 base snapshot UUID에서만 `MachineState + Link` linked clone을 만든다. 새 UUID/MAC/ownership과 differencing-medium ancestry를 검증한다. Incomplete base/branch는 저장된 recipe/resource를 사용하는 resume 경로로만 재개한다.

모든 VM start 경로는 다음 memory admission을 사용한다.

```text
available_memory_mb >= vm.memory_mb + resolved_reserve_mb
```

Reserve 우선순위는 invocation `--safe`, recipe `min_host_free_after_start_mb`, 기본 4096 MiB다. Branch start뿐 아니라 create/resume, debug/agent reboot, snapshot verify/test/restore drill에도 동일하게 적용한다.

KB selector는 Windows 10, Windows 11과 연도별 Windows Server family, release, build/UBR, x64/arm64/x86을 정규화한다. Candidate별 package type, product, release, architecture, preview/dynamic/.NET 제외와 GUID 유효성을 평가한다. 정확히 하나가 아니면 후보 원문과 거부 사유를 durable diagnostics에 남기고 `NEEDS_USER_ACTION`으로 중단한다.

`kb select|reject`는 requested KB, recipe hash, guest identity와 정렬된 catalog candidate set의 approval fingerprint에 결정을 저장할 뿐 package side effect를 수행하지 않는다. `branch resume`이 installed state, prerequisite, live identity와 catalog를 다시 읽어 fingerprint를 재계산한다. Required prerequisite는 main KB decision 소비 전에 별도 결정적 선택, download/install, 선택적 reboot와 verify를 수행할 수 있다. 같은 fingerprint의 select는 persisted GUID를 operator override로 사용하고, reject는 해당 GUID를 제외한 뒤 결정적 필터를 다시 적용한다. Main candidate가 확정된 경우에만 download → single-MSU/size/SHA-256 검증 → install → 선택적 reboot → HotFix/package verify를 수행한다. Fingerprint가 변하면 과거 결정을 사용하지 않고 fresh deterministic selection 또는 새 `NEEDS_USER_ACTION`으로 전환한다.

Guest agent는 LocalSystem allowlist operation만 수행한다. 제한된 branch PowerShell은 AST를 검사해 power/service control, nested shell, dynamic invocation과 WinBranch/Guest Additions control resource 변경을 차단한다.

Payload 실행은 이 PowerShell policy를 전역 완화하지 않는 별도 allowlisted operation이다.

1. `payload stage`가 bounded exchange의 고유 `payloads/<payload-id>` root에 host file tree를 atomic copy/hash-verify한다.
2. State는 full manifest/hash, exact entry/hash, source path, active branch instance와 current VERIFIED materialization을 기록한다.
3. `payload run --dry-run`은 state만 읽어 exact argv, timeout, VM/materialization, execution profile, recipe/credential/agent identity, working directory/fingerprint, risks/blockers를 `plan_hash`에 묶는다. 일반 run의 assurance는 clean-state 주장이 아닌 `MUTABLE_WORKING_STATE_BOUND_TO_MATERIALIZATION_ORIGIN`이다.
4. Confirm은 plan을 새로 계산하고 guest manifest 전체를 live re-hash한다. VM start는 숨겨서 수행하지 않는다.
5. `UNRESTRICTED_USER`는 recipe guest credential로 VirtualBox Guest Control direct process를 만들고, `UNRESTRICTED_SYSTEM`은 agent가 LocalSystem direct process를 만든다. Shell이나 PowerShell을 중간 command interpreter로 사용하지 않는다.
6. 두 unrestricted profile은 executable 내용을 검사하지 않는다. Exact path/hash와 scope를 벗어나지 않는 한 service/reboot/crash/control-resource 영향도 명시적 사용자 의도로 허용한다.
7. Agent와 VirtualBox capture는 stdout/stderr 각각 8 MiB로 제한하면서 pipe를 끝까지 drain한다. System timeout/cancel은 stable request cancel과 `taskkill /T /F`, user timeout/cancel은 VirtualBox `IGuestProcess::Terminate`를 요청하며 control loss도 terminal run/receipt를 먼저 보존한다.
8. JSON/SQLite에는 captured size, SHA-256, 4 KiB lossy preview와 truncation만 저장한다. Exact captured bytes는 immutable `payload-runs/<run-id>/stdout.bin|stderr.bin` artifact에 필수로 기록하며 binary output을 text로 변환하지 않는다.
9. Artifact persist 실패는 warning-success가 아니라 `FAILED/EVIDENCE_PERSIST_FAILED`다. System guest raw output은 host artifact와 terminal run/receipt가 durable해진 뒤 지우고 cleanup 실패는 payload delete에서 재시도한다.
10. `payload runs|run-show`는 VM을 접촉하지 않는 durable 조회다. Orphan `RUNNING`은 plan-bound `run-recover`만 terminalize한다. Recovery는 payload를 재실행하지 않고 powered-off VM의 `CONTROL_LOST` 또는 동일 stable agent request의 terminal response만 사용하며 evidence 복원 실패는 `EVIDENCE_RECOVERY_FAILED`다.
11. Plan-bound `payload delete`는 VM running, terminal run set과 exact live presence/manifest를 재확인한 뒤 exact guest payload root만 verified leaf-first로 제거한다. Guest side effect 뒤 host 중단으로 root가 이미 없는 경우에는 fresh absence-bound plan이 durable tombstone/receipt를 idempotent하게 완료한다. DB payload/run/receipt와 immutable host artifact는 history로 보존한다.

`RESTRICTED` profile은 향후 낮은 권한 runner를 위한 예약 계약이다. 현재 안전하게 증명할 runner가 없으므로 plan blocker를 반환한다. 사용자가 권한을 이해하고 unrestricted profile을 명시한 경우에는 이 blocker를 적용하지 않는다.

## 5. Debug 구현과 책임 경계

Base sealing은 guest BCD의 serial target을 준비하지만 UART/pipe를 snapshot에 넣지 않는다. Branch별 `debug guest enable`이 다음 pipeline을 완성한다.

1. Materialization/ownership과 memory policy 검증
2. Guest Additions/agent 준비
3. agent의 allowlisted BCD `debug on`, COM1/115200 설정과 확인
4. 정상 shutdown
5. cold UART1 IRQ 4, I/O `0x3F8`, server named pipe 설정
6. 재시작 후 BCD/UART 확인
7. `guest_debug_enabled`와 pipe 저장

`debug guest disable`은 반대 순서로 BCD off와 UART disable을 검증한다. Saved state는 암묵적으로 폐기하지 않는다.

`debug connection`은 backend/process를 호출하지 않는 pure state read다. 저장 pipe가 없으면 branch ID로 예정 pipe를 결정하고 WinDbg/KD command를 항상 생성한다. Stored guest/UART 구성이 미완료면 `ready_to_connect=false`, exact enable next action과 preview warning을 반환한다. `true`도 외부 debugger 연결을 주장하지 않으며 verification은 `USER_VERIFIES_IN_KD_OR_WINDBG`다.

Host process lifecycle 구현은 제거됐다.

- debugger executable spawn 없음
- process 열거, PID 저장과 liveness 추정 없음
- `WAITING_FOR_TARGET` 같은 연결 상태 추정 없음
- debugger `taskkill` 없음
- stale host state 기반 snapshot/destroy blocker 없음

Legacy `debug start|stop`, `debug host start|stop|status`는 operation이나 backend 초기화 없이 `HOST_DEBUGGER_EXTERNAL`과 canonical `debug connection` next action을 반환한다.

## 6. Snapshot 구현 완료 범위

Snapshot 완료 계획의 R1~R5 75개 항목은 모두 구현됐다.

### R1 — durable state와 artifact

- v15 backup/transaction/FK/constraint migration
- durable branch instance와 managed tree/tombstone
- append-only materialization/head/verification/observation
- immutable artifact provenance와 branch ID 재사용 분리

### R2 — recovery와 reconcile

- create/checkout/verify/reconcile/delete/clone/backup recovery dispatcher
- requested/observed/committed journal 경계
- durable/live evidence 기반 commit, retry 또는 quarantine
- managed match/drift/missing, recoverable, orphaned marker, foreign, external drift와 backend unknown 분류
- 외부 snapshot 자동 adopt/delete/rename 금지

### R3 — checkout와 materialization

- checkout 직후 UART/NAT/agent transport 재격리
- current UUID, modified bit, power/session과 full attachment chain 검증
- start-and-return의 identity, KB, debug, Additions, agent와 정상 종료 증거
- secret/token/private key의 snapshot bundle 저장 금지
- `PENDING`/`DRIFTED`에서 guest-dependent mutation 공통 차단

### R4 — clone, delete와 destroy

- immutable snapshot 또는 visible clone anchor 기반 linked/full clone
- source pin, linked dependency와 chain depth 8 제한
- full clone source medium UUID/path 독립성
- managed non-current leaf delete와 medium merge
- fingerprint-bound destroy plan, freshness 재검증과 audit 보존

### R5 — test, backup과 release

- snapshot-derived disposable test와 외부 result atomic commit
- host executable을 disposable branch에만 stage하는 `snapshot payload-test`, exact raw output 외부 commit과 `CLEAN_EPHEMERAL_SNAPSHOT_CLONE_SINGLE_WORKLOAD` assurance
- return-point restore/verify와 quarantined recovery
- 사용자 지정 absolute path의 cold full backup
- 독립 re-hash와 isolated restore drill
- source/destination volume과 `physical_volume_separation` 분리
- hash+restore evidence가 있는 backup만 `BACKUP_REQUIRED` protection에 연결
- `snapshot backup unbind`는 backup/snapshot identity, manifest/evidence hash와 전체 blocker set을 plan hash에 묶고 exact `BACKUP_REQUIRED:<backup-id>` row만 CAS로 제거한다. Backup record/files와 snapshot은 보존되며 source snapshot medium 회수는 별도의 snapshot delete plan/confirm에서 수행한다.
- `snapshot backup delete`는 unbind된 backup에 대해 manifest identity, cold VM UUID/name, `/WinBranch/Backups` ownership/group, 생성 operation 전용 사용자 경로와 현재 blocker set을 `snapshot-backup-delete-v1` plan hash로 고정한다. Confirm은 adapter 재검증 뒤 full-clone VM/media와 exact operation directory를 제거하고, backup row에는 v17 `deleted_at`·delete operation/receipt tombstone을 보존한다. Source snapshot이 이미 tombstone이어도 독립적인 backup 회수가 가능하다.

## 7. 안전 불변식

1. Snapshot mutation은 cold PoweredOff/non-Saved에서만 수행한다.
2. Working state는 preserve 또는 fingerprint-bound discard 승인 없이 폐기하지 않는다.
3. Checkout/clone 직후 materialization은 `PENDING`이며 검증 전 guest-dependent 작업을 차단한다.
4. Stable double-read와 plan freshness를 통과하지 않은 live topology는 mutation하지 않는다.
5. 외부/foreign resource는 자동 소유·rename·delete하지 않는다.
6. Linked clone dependency가 있으면 source snapshot을 삭제하지 않는다.
7. Destructive exception은 dry-run plan과 fresh confirmation을 사용한다.
8. VM/media 삭제가 성공하기 전 durable ownership/audit를 제거하지 않는다.
9. Host artifact와 receipt는 guest snapshot과 함께 되감거나 암묵적으로 삭제하지 않는다.
10. 사용자 backup path와 실제 physical volume 분리를 별도 표시해 보장 범위를 과장하지 않는다.
11. Host debugger process state는 제품 진실이나 mutation gate로 사용하지 않는다.
12. Payload stage/run mutation은 cursor fallback을 허용하지 않고 exact explicit project/branch를 요구한다.
13. Payload는 생성 당시 active branch instance와 VERIFIED materialization에서만 실행하며 checkout 뒤 과거 ID를 재사용하지 않는다.
14. 명시적 unrestricted payload의 내용은 정책으로 거부하지 않되 exact entry/full manifest hash, argv, timeout, identity와 fresh plan을 완화하지 않는다.
15. 일반 payload run은 mutable working guest를 clean하다고 주장하지 않는다. Clean-state 재현은 snapshot-derived disposable clone에서 한 workload만 실행하고 evidence export 뒤 revert/destroy하는 `snapshot payload-test`로 제공한다.
16. Payload recovery는 stable terminal evidence 없이 process 결과를 추정하거나 executable을 다시 실행하지 않는다.
17. Guest payload delete는 exact stored/live manifest가 일치하는 owned root만 제거하며 audit DB와 host evidence를 삭제하지 않는다.

## 8. 출력과 UX 구현

- Project/branch cursor를 사용하는 convenience mode와 cursor fallback을 금지하는 `--explicit`
- 모든 성공 object의 target selection source와 read semantics
- concise human, `--verbose`, complete `--json` 분리
- progress stderr JSONL과 final stdout 분리
- locale message와 stable English machine code/field 분리
- stable exit category와 structured error envelope
- 위험 작업의 plan hash, receipt와 exact next action
- `doctor`, project discovery, operation control, branch abandon, artifact/history 조회
- 목적별 snapshot list/tree/current/show renderer

공개 도움말과 Markdown 명령 예제는 parser/golden release test에서 함께 검증한다.

## 9. 의도적 비범위

- GUI/TUI
- online snapshot과 Saved-state snapshot/restore
- foreign snapshot adopt
- recursive/range snapshot delete
- source VM에서의 in-place automated test
- linked clone의 암묵적 full-clone 전환
- snapshot checkout에 따른 host artifact rewind
- KDNET, UDP relay와 host-only kernel-debug network
- Host debugger process 실행·감시·종료
- VDI/XML 직접 편집과 VirtualBox registry 조작

이 항목들은 현재 구현 결함이나 미완료 체크리스트가 아니다. 새 기능 승인이 있기 전에는 기존 ownership, operation, plan과 materialization gate를 완화해 구현하지 않는다.
