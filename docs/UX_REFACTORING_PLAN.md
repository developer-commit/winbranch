# WinBranch UX 전용 리팩토링 계획

작성 기준: 2026-08-06 작업 트리
대상: Windows PowerShell의 `winbranch` CLI, operation/state DB, VirtualBox와 host artifact 경계
상태: **전체 UX 리팩터링 COMPLETE (2026-08-06)**

Snapshot tree 구현은 [SNAPSHOT_IMPLEMENTATION_PLAN.md](SNAPSHOT_IMPLEMENTATION_PLAN.md)의 완료 정의 75/75와 실제 VirtualBox release matrix를 통과했다. 이는 snapshot side effect, recovery, provenance와 backup의 안전 계약이 완료됐다는 뜻이며, 사람용 발견성·출력·대상 선택까지 UX 전체가 완료됐다는 뜻은 아니다.

현재 사용 계약은 [UX_GUIDELINES.md](UX_GUIDELINES.md), 실제 snapshot fixture 증거는 [SNAPSHOT_TEST_RESULTS.md](SNAPSHOT_TEST_RESULTS.md)를 기준으로 한다.

## 1. 목적과 검토 범위

이 계획은 기능 확장이 아니라 **사용자가 안전 기능을 발견하고 올바르게 조작할 수 있게 만드는 UX 리팩터링**을 관리한다.

다음 질문을 CLI parser/help, renderer, orchestrator, SQLite schema와 문서에서 교차 검토했다.

- 사용자가 project/branch/branch instance/VM/snapshot/materialization 중 무엇을 조작하는지 알 수 있는가?
- stored 상태, read-only live probe와 DB를 갱신하는 reconcile을 구분할 수 있는가?
- checkout/clone 뒤 `PENDING`을 보고 차단 이유와 정확한 verify 명령을 찾을 수 있는가?
- modified working state, delete, destroy, protection과 backup 같은 위험 동작이 plan → confirm → receipt 흐름을 갖는가?
- 긴 작업의 진행, 취소, crash recovery와 quarantine을 제품 명령만으로 수행할 수 있는가?
- 사람용 출력과 `--json` 자동화 계약이 각각 완결돼 있는가?
- user-selected backup path와 실제 물리 volume 분리 여부를 오해하지 않는가?
- VM/snapshot을 삭제해도 artifact와 감사 provenance를 찾을 수 있는가?

이번 갱신은 다음 구현을 직접 대조했다.

- `crates/cli/src/main.rs`: command surface, global option, tracked operation, human renderer
- `crates/orchestrator/src/native.rs`: status, lifecycle/capability, destroy plan, artifact scope
- `crates/orchestrator/src/snapshot.rs`: view/create/checkout/verify/reconcile/delete/clone/test/backup/recovery
- `crates/state/src/snapshot.rs`: branch instance, materialization, observation, receipt, protection, backup schema
- release `winbranch.exe --help`와 snapshot leaf help

## 2. 현재 결론

### 2.1 완료된 기반

다음 기반은 UX 개선이 의존할 수 있는 수준으로 구현됐다.

- lifecycle/operation/capability 분리와 compare-and-update
- persistent operation, atomic resource lock, heartbeat, owner identity와 stale recovery
- base/branch create의 explicit resume와 KB candidate approval fingerprint
- schema/runtime/sample recipe, memory reserve와 relative-path 계약 정합화
- artifact atomic write와 immutable branch instance/materialization provenance
- cold snapshot tree, checkout/clone `PENDING` gate와 append-only verification
- snapshot create/checkout/delete/clone/backup의 journal/live-evidence recovery
- external snapshot 비소유 원칙과 reconcile classification
- snapshot delete와 branch destroy의 plan hash, tombstone/audit 보존
- user-selected-path full backup, hash verify와 isolated restore drill

### 2.2 장기 계획 최종 결론

2026-08-06 장기 UX 잔여 범위를 모두 닫았다.

1. `--explicit`은 state DB를 열기 전에 project와 branch argument를 강제하고 cursor fallback을 차단한다.
2. 성공 payload에는 target 선택 출처가, runtime 실패에는 versioned JSON envelope와 stable exit category/safe state/next action이 들어간다.
3. snapshot test와 delete failure는 result/disposable/recovery 및 blocker 종류를 machine code로 구분한다.
4. `artifact list|verify|export|prune`과 `branch history`가 active/destroyed instance provenance를 제품 명령으로 탐색한다.
5. credential secret은 `reveal`에서만 나오고 non-TTY redirect는 추가 승인이 필요하다.
6. `doctor`, `project list|current|use`, `branch abandon`, `debug prepare|guest|connection`과 stable operation stage를 추가했다. Host debugger process 수명주기는 신뢰할 수 없는 PID 상태와 강제 종료를 제거하고 외부 사용자 책임으로 확정했다.
7. 모든 성공 응답의 concise/verbose/complete JSON, read semantics, locale/message-key 분리와 stderr JSONL progress를 구현했다.
8. base destroy, forced stop, file overwrite를 fresh plan에 묶고 overwrite는 host/guest content hash와 directory manifest를 함께 검증한다.
9. 전체 visible leaf help golden, README/UX command parser, human/JSON/non-TTY/JSONL binary contract와 사용자 여정 matrix gate를 release test에 넣었다.

장기 계획에 남은 구현 항목은 없다. Snapshot core의 안전 불변식은 유지했고 host debugger process lifecycle을 의도적 외부 책임으로 명확히 했다.

## 3. 문제 목록과 현재 상태

| ID | 우선순위 | 상태 | 문제와 현재 근거 |
|---|---:|---|---|
| UX-001 | P0 | 완료 | lifecycle과 operation/capability가 분리됐고 debug/collect가 lifecycle을 덮어쓰지 않는다. |
| UX-002 | P0 | 완료 | 모든 mutation이 persistent operation과 atomic resource lock을 사용하고 실제 process-kill recovery를 통과했다. |
| UX-003 | P0 | 완료 | schema/runtime/sample, memory precedence와 recipe-relative path가 일치한다. |
| UX-004 | P1 | 완료 | `kb candidates\|select\|reject`, explicit resume과 plan-bound `branch abandon keep\|archive\|delete`를 제공한다. |
| UX-005 | P1 | 완료 | operation recovery와 함께 stable stage/expected-next, TTY 및 JSONL progress를 제공한다. |
| UX-006 | P1 | 완료 | status가 최근 operation/error/safe state와 branch별 materialization ID/origin/state/assurance/age/next action을 함께 표시한다. |
| UX-007 | P1 | 완료 | `--explicit`, target provenance와 persistent `project list\|current\|use` cursor를 제공한다. |
| UX-008 | P2 | 완료 | `debug prepare`, guest 구성 namespace와 copyable external KD/WinDbg connection handoff를 제공하며 host process를 실행·감시·종료하지 않는다. |
| UX-009 | P1 | 완료 | versioned error와 모든 success의 concise/verbose/JSON, stderr JSONL progress를 분리했다. |
| UX-010 | P1 | 완료 | `credential status\|reveal`, global scope와 non-TTY `--allow-redirect` guard를 적용했고 debug credential 공개도 같은 guard를 사용한다. |
| UX-011 | P1 | 완료 | artifact list/verify/export/plan-bound partial prune와 branch instance history를 추가해 destroy 뒤 provenance를 조회한다. |
| UX-012 | P2 | 완료 | ISO scan payload/journal/progress에 scope, inspected 파일, index/total/status가 드러난다. |
| UX-013 | P0 | 완료 | ISO/agent relative path를 recipe directory 기준으로 통일했다. |
| UX-014 | P2 | 완료 | 모든 command 결과가 pure-state-read/live-probe-no-persist/refresh-and-persist/mutation을 표시한다. |
| UX-015 | P1 | 완료 | 전체 visible leaf purpose/help golden과 README/UX parser/drift test가 release gate에 있다. |
| UX-016 | P1 | 완료 | `list` compact available 표, `tree` hierarchy, `current` working/materialization, `show` detail/blocker renderer를 분리했다. tombstone은 기본 topology에서 audit count로 분리한다. |
| UX-017 | P1 | 완료 | top-level status branch payload와 사람 출력에 current materialization record, assurance와 next action을 추가했다. |
| UX-018 | P1 | 완료 | checkout `--dry-run`이 stop/restore/capture 없이 stable live fingerprint와 disk policy에 묶인 plan hash를 반환하며 전달된 stale confirm hash를 거부한다. |
| UX-019 | P1 | 완료 | `snapshot protections`와 plan-bound `snapshot unprotect`를 추가했고 transaction CAS로 unscoped USER만 제거한다. |
| UX-020 | P1 | 완료 | backup create/verify 기본 출력이 logical path, source/destination volume, physical separation, 보존 cold VM과 same-volume 경고를 표시한다. |
| UX-021 | P1 | 완료 | status/current/verify renderer가 cold structural, start-and-return, captured assurance를 구분하고 후속 delete evidence에서도 legacy evidence를 추론한다. |
| UX-022 | P1 | 완료 | snapshot success receipt와 공통 failure envelope가 operation/target/safe state/structured test recovery details/exact next action을 함께 표시한다. |

## 4. Snapshot UX의 현재 안전 모델

UX 변경은 다음 구현 불변식을 약화하면 안 된다.

```mermaid
stateDiagram-v2
    [*] --> VERIFIED: managed capture
    VERIFIED --> PENDING: checkout / clone
    PENDING --> VERIFIED: structural 또는 start-and-return verify
    PENDING --> PENDING: transient backend / guest failure
    PENDING --> DRIFTED: structure / identity / transport mismatch
    VERIFIED --> DRIFTED: external reconcile drift
    DRIFTED --> PENDING: 새 managed checkout
```

- snapshot mutation은 `PoweredOff`, non-Saved cold 상태만 허용한다.
- checkout은 modified working state를 자동 폐기하지 않는다.
- `PENDING`/`DRIFTED`에서는 guest-dependent 작업과 추가 snapshot mutation을 막는다.
- verify는 append-only evidence와 head CAS를 사용한다.
- `DRIFTED`는 같은 materialization에서 자동 정상화하지 않는다.
- stored 조회와 `--live` 비교는 DB를 변경하지 않고 reconcile만 observation을 저장한다.
- foreign snapshot을 자동 adopt/delete/rename하지 않는다.
- linked clone dependency가 있는 source snapshot과 parent media는 보호한다.
- delete/destroy는 host artifact, materialization, verification과 receipt를 제거하지 않는다.
- recovery는 journal intent와 live/durable evidence 없이 side effect를 재호출하지 않는다.

## 5. 목표 정보 구조

### 5.1 상태 계층

```mermaid
flowchart LR
    L["Lifecycle<br/>READY / NEEDS_USER_ACTION / FAILED / DRIFTED"]
    C["Capabilities<br/>debug / agent / power"]
    O["Operation<br/>RUNNING / FAILED / INTERRUPTED"]
    S["Snapshot topology<br/>managed nodes / working node"]
    M["Materialization<br/>PENDING / VERIFIED / DRIFTED"]
    R["Recovery<br/>checkpoint / safe state / next action"]
    L --> R
    C --> R
    O --> R
    S --> M
    M --> R
```

사람용 status는 이 계층을 한 필드로 합치지 않고 서로 다른 축으로 동시에 표시해야 한다.

### 5.2 canonical command surface

현재 command는 호환성을 유지하고 다음 구조로 정리한다.

```text
winbranch doctor
winbranch project list|current|use
winbranch base create|resume|status|destroy
winbranch branch create|clone|resume|abandon|start|stop|identity|destroy
winbranch snapshot list|tree|current|show
winbranch snapshot create|checkout|verify|reconcile
winbranch snapshot delete|protect|unprotect
winbranch snapshot test|test-recover
winbranch snapshot backup create|verify
winbranch operation list|show|watch|cancel|resume|recover
winbranch kb candidates|select|reject|status
winbranch debug prepare
winbranch debug guest enable|disable|status
winbranch debug connection
winbranch artifact list|verify|export|prune
winbranch credential status|set|reveal
```

`doctor`는 mutation 없이 현재 권한, workspace/state DB, VirtualBox/API, Guest Additions ISO, agent/debugger path, memory/disk policy와 active operation/lock을 검사한다. 수정은 별도 `--fix` 없이는 하지 않는다.

### 5.3 debug 책임 경계

- 제품 책임: guest BCD serial target, branch별 VirtualBox UART/named pipe, stored/live 구성 조회, 미구성 상태에서도 preview와 exact enable next action이 포함된 copyable KD/WinDbg connection 명령, 외부 실행 책임 안내.
- 사용자 책임: host debugger 설치, 실행, interactive connection/break-in/symbol 확인, 로그 정책, 정상 종료.
- 제품 금지: KD/WinDbg spawn, process 열거·PID 추적, 연결 상태 추정, taskkill. 과거 DB host state/PID는 migration 호환용 inert 값이며 snapshot/destroy blocker가 아니다.
- 호환 입력: 과거 `debug host ...`와 `debug start|stop`은 process 부수효과 없이 `HOST_DEBUGGER_EXTERNAL`과 exact `debug connection` next action을 반환한다.

## 6. 단계별 실행 계획

### Phase 0 — 상태 무결성과 설정 계약

상태: **완료**

- [x] lifecycle/operation/capability 분리와 transition validation
- [x] persistent operation, atomic lock, heartbeat와 owner identity
- [x] debug/collect/driver/file/power 작업의 lifecycle 보존
- [x] artifact temp/hash/flush/atomic rename
- [x] memory reserve precedence와 모든 VM start gate
- [x] recipe-relative path, schema/runtime/sample differential validation
- [x] KB Catalog download host allowlist와 agent PowerShell allowlist

종료 근거는 기존 Windows 11/KB fixture와 workspace gate에 있으며 상세 숫자를 이 계획에 중복하지 않는다.

### Phase 1 — 복구 가능한 operation

상태: **완료**

- [x] `operation list|show|watch|cancel|resume|recover`
- [x] Ctrl+C 1회 cancel request, 2회 Windows handler handoff
- [x] base/branch create/resume checkpoint와 compatibility receipt
- [x] stale heartbeat + PID creation time + SID 검증 recovery
- [x] KB candidates/select/reject와 approval fingerprint
- [x] snapshot create/checkout/verify/reconcile/delete/clone/backup recovery dispatcher
- [x] 충분한 evidence가 없을 때 quarantine/manual next action receipt
- [x] `branch abandon`과 keep/delete/archive 선택
- [x] checkpoint의 안정된 사용자용 stage name과 예상 다음 단계

Phase 1 종료 조건:

- 사용자가 지원되지 않는 resume을 시도하면 지원 범위와 정확한 대체 명령을 받는다.
- KB/branch 흐름을 VM 보존 또는 제거 정책과 함께 제품 명령으로 안전하게 포기할 수 있다.

### Phase 2 — 대상 선택과 위험 동작

상태: **완료**

- [x] `project list|current|use`와 project 선택 출처 표시
- [x] `--explicit` branch-scoped 명령에서 `--branch` 필수화 및 state-open 전 거부
- [x] 사람/JSON 성공과 error envelope에 project/branch 선택 출처 표시
- [x] clone의 target cursor before/after/change와 `--no-use`, mandatory guest verify 표시
- [x] `debug prepare`, guest 구성과 외부 KD/WinDbg connection handoff; host process lifecycle은 명시적 비범위
- [x] `branch destroy --dry-run -> --confirm-plan -> receipt`
- [x] `snapshot delete --dry-run -> --confirm-plan -> receipt`
- [x] modified checkout의 preserve 또는 fingerprint-bound discard 승인
- [x] checkout의 side-effect-free `--dry-run`과 fingerprint-bound confirm
- [x] protection reason 조회와 USER-only `snapshot unprotect --dry-run -> --confirm-plan`
- [x] base destroy/force stop/overwrite를 포함한 공통 plan contract
- [x] 조회 명령을 pure read/live probe/refresh-and-persist로 명명·표시

Phase 2 종료 조건:

- 모든 mutation 결과에 resolved target, 선택 출처, 실제 변경, 보존 항목과 최종 power/materialization 상태가 나온다.
- 사용자가 위험 동작의 plan을 failure operation을 만들지 않고 확인할 수 있다.
- 보호 reason을 누가/무엇이 만들었는지 보고 허용된 reason만 안전하게 해제할 수 있다.

### Phase 2S — Snapshot 상태·흐름 UX

상태: **완료**

- [x] cold-only와 Saved-state 보존
- [x] stored/`--live`/reconcile write 경계
- [x] checkout/clone `PENDING` common gate
- [x] structural/start-and-return evidence, `DRIFTED` sticky semantics
- [x] linked/full clone dependency와 delete blocker
- [x] ephemeral test/result/revert/destroy state machine
- [x] user-selected-path backup, volume evidence와 restore drill
- [x] top-level status에 materialization ID/origin/state/assurance/age/next action 추가
- [x] `snapshot list`는 compact table, `tree`는 parent hierarchy, `current`는 working/materialization, `show`는 단일 detail로 분리
- [x] create/checkout/verify/reconcile/delete/clone/test/backup 사람용 success/receipt renderer
- [x] checkout 성공 시 `PENDING` gate와 copyable verify 명령을 마지막 두 줄에 고정
- [x] clone 성공 시 target cursor 변화와 mandatory `--start-and-return` 표시
- [x] verify 결과에 `structural`/`guest-verified` assurance label과 최종 power state 표시
- [x] reconcile 결과에 classification, persisted 여부, 자동으로 하지 않은 행동 표시
- [x] delete blocker를 protection reason/child/current/clone edge별 machine code로 표준화
- [x] backup create/verify에서 logical path domain, source/destination volume, physical separation과 보존되는 cold backup VM 표시
- [x] test failure에서 result path, disposable target, required recovery stage를 한 화면과 JSON details에 표시

Phase 2S 종료 조건:

- 처음 보는 사용자가 checkout 성공 출력만 보고 verify 전 guest 작업이 차단되는 이유와 다음 명령을 이해한다.
- 같은 `VERIFIED`에서도 cold structural과 guest start-and-return assurance를 구분한다.
- `C:` 하나뿐인 환경에서 path backup을 사용할 수 있으나 장치 장애 격리는 아니라는 점을 기본 출력에서 오해하지 않는다.
- list/tree/current/show의 출력 목적이 서로 다르고 200-node limit 오류가 다음 행동을 제공한다.

### Phase 3 — 출력, 오류, help와 민감정보

상태: **완료**

- [x] 모든 성공 응답에 concise human renderer, `--verbose`, `--json` 분리
- [x] 모든 runtime 오류에 versioned JSON envelope
- [x] stable exit code taxonomy: usage/precondition/busy/user-action/transient/invariant
- [x] error catalog: retryability, safe state, operation ID, target, structured details, next actions
- [x] snapshot error mapping에 `snapshot current|verify|reconcile|tree|protections|unprotect --dry-run` exact action 추가
- [x] TTY progress와 `--events jsonl` protocol 분리
- [x] leaf command/argument/flag help에 목적, 부수효과, 기본값, 성공 state와 복구법 추가
- [x] README fenced command와 CLI parser smoke test
- [x] credential 공개를 `reveal`로 분리하고 non-TTY redirect guard 추가
- [x] 영어 machine code와 locale 가능한 사용자 문구 분리

Phase 3 종료 조건:

- `--json` stdout에는 성공 또는 오류 JSON 외 텍스트가 없다.
- 공개 문서의 모든 command 예제가 release parser smoke test를 통과한다.
- root/subcommand help만으로 cold snapshot create → checkout → verify → delete/backup 흐름을 찾을 수 있다.
- secret이 기본 출력, error chain, progress, receipt와 JSON snapshot에 나타나지 않는다.

### Phase 4 — Artifact, 삭제와 장기 보존

상태: **완료**

- [x] immutable branch instance/materialization/operation artifact namespace
- [x] snapshot UUID와 provenance namespace를 artifact index에 기록
- [x] branch instance `DESTROYED` tombstone과 audit row 보존
- [x] collect/test-result의 temp/hash/flush/atomic rename
- [x] snapshot delete와 branch destroy에서 artifact/index/materialization/receipt 보존
- [x] destroy plan/receipt의 reclaimed bytes, snapshot tree, preserved rows와 dependency release
- [x] `artifact list|verify|export|prune`와 manifest schema v1 공개
- [x] branch 표시 ID 재사용 시 active/destroyed instance history를 탐색하는 UI
- [x] legacy unscoped artifact의 read-only catalog와 migration 안내
- [x] old/unindexed `.partial`만 대상으로 하는 provenance-aware cleanup plan/hash/receipt

Phase 4 종료 조건:

- branch destroy 뒤 CLI만으로 artifact, 원본 branch instance/VM/snapshot/materialization/recipe/KB를 조회·검증한다.
- prune은 immutable receipt와 reference graph를 확인하고 dry-run/hash confirm 없이는 파일을 삭제하지 않는다.
- 같은 branch ID를 재사용해도 현재 instance와 과거 instance를 혼동하지 않는다.

### Phase 5 — 문서·release contract 자동화

상태: **완료**

- [x] snapshot 구현/테스트 계획, guide, result의 책임 분리
- [x] snapshot release help와 workspace test/clippy/build gate
- [x] UX 가이드의 command block parser smoke test
- [x] help golden snapshot과 README/UX docs drift 검사
- [x] human/JSON/non-TTY output golden test
- [x] error envelope/exit code/stdout/stderr binary contract test
- [x] release checklist에 target/materialization/backup/artifact warning UX 인수 추가

## 7. 사용자 여정별 인수 시나리오

| 여정 | 반드시 검증할 변형 | 합격 기준 |
|---|---|---|
| 첫 실행 | state DB 없음/기존/구 schema, project 0/1/복수 | 대상 선택 규칙과 다음 명령이 명확하고 mutation 없음 |
| branch 선택 | explicit branch/cursor/stale cursor/동명 branch | target source가 표시되고 자동화는 cursor를 사용하지 않음 |
| base/branch 생성 | 정상, timeout, CLI kill, host reboot | 중복 VM 없이 operation을 찾아 resume |
| KB 조치 | 0/1/복수 후보, identity/catalog 변경 | stale approval을 재사용하지 않고 resolve/abandon 가능 |
| snapshot 조회 | stored/live/backend unavailable/foreign/201 nodes | read/write 경계, freshness, classification과 limit가 명확 |
| snapshot create | Running+stop/PoweredOff/Saved/name conflict/low disk | cold-only, final power, no implicit Saved discard |
| checkout | clean/modified preserve/modified discard/stale plan | no failure side effect, plan과 PENDING/next verify가 명확 |
| verify | structural/start-and-return/transient/drift/clone | assurance와 final power 표시, stale lifecycle 미적용 |
| branch clone | linked/full/source-working/depth/partial target | dependency와 target PENDING, recovery 명령 표시 |
| snapshot delete | current/non-leaf/protected/clone edge/stale plan | blocker별 이유, plan/receipt 일치, artifact 보존 |
| snapshot protect | USER/ROLE/clone/backup reason | reason provenance 조회와 허용된 해제 경로 |
| snapshot test | pass/test fail/result fail/revert fail/cleanup fail | result path와 disposable target recovery를 잃지 않음 |
| backup | C: same-volume/다른 volume/hash fail/drill fail | path/volume을 구분하고 보존 backup VM과 disposable drill target, 검증 전 보호 불가를 표시 |
| external mutation | checkout/delete/rename/marker damage/foreign | 자동 adopt/delete 없이 reconcile evidence와 recovery 안내 |
| debug | PENDING/READY/NEEDS_USER_ACTION, guest→external handoff, legacy host command | gate/lifecycle/capability를 혼동하지 않고 exact connection command 제공; host process 부수효과 0 |
| artifact | copy/hash fault, destroy, branch ID reuse | 이전 정상 파일과 provenance 보존, CLI 탐색 가능 |
| 자동화 | `--explicit --json`, redirect, Ctrl+C | target/stdout/stderr/error/exit 계약이 결정적 |

상태 조합은 최소 다음 축을 pairwise 이상으로 조합한다.

- project: 없음 / 1개 / 복수
- branch selection: explicit / cursor / stale cursor
- lifecycle: READY / NEEDS_USER_ACTION / FAILED / DRIFTED
- operation: 없음 / RUNNING / FAILED / INTERRUPTED / stale heartbeat
- materialization: 없음 / PENDING / VERIFIED-structural / VERIFIED-guest / DRIFTED
- VM: Running / PoweredOff / Saved / Aborted / 미등록
- snapshot: current / non-current leaf / non-leaf / protected / missing / foreign
- storage: source와 같은 volume / 다른 volume / low free space
- output: TTY human / non-TTY / JSON / JSONL events

## 8. 테스트 전략

### 8.1 상태와 recovery

- [x] transition table unit/property test
- [x] 모든 외부 부수효과 전후 journal fault injection
- [x] process-kill 뒤 operation recover/resume와 duplicate side-effect 부재 검증
- [x] 두 process resource-lock serialization
- [x] append-only materialization/verification/observation/receipt constraint

### 8.2 Snapshot UX contract

- [x] list/tree/current/show가 서로 다른 required field와 renderer를 갖는 golden test
- [x] status materialization/assurance/next action golden test
- [x] checkout dry-run과 execute plan hash/freshness binary test
- [x] PENDING/DRIFTED gate error의 human/JSON/exit/next-action test
- [x] protect/unprotect reason과 clone/backup dependency authorization test
- [x] same-volume backup warning과 different-volume positive assertion test
- [x] 200/201 node 출력·오류 계약 test

### 8.3 CLI와 문서

- [x] root와 모든 leaf help golden test
- [x] global option의 command 앞/뒤 parser test
- [x] `--explicit` project/branch selection test
- [x] README와 UX 문서 PowerShell block parser smoke test
- [x] runtime error human/JSON/non-TTY stdout/stderr binary contract test

### 8.4 보안과 데이터 회수

- [x] secret canary를 state bundle, receipt, error, progress, JSON과 artifact에서 검색
- [x] artifact atomicity와 prior-final preservation/export test
- [x] destroy 뒤 instance/snapshot/materialization/artifact/receipt 조회 test
- [x] unprotect와 prune의 dry-run/hash confirm 및 unauthorized reason 거부 test

실제 VirtualBox 검증은 [SNAPSHOT_TEST_GUIDE.md](SNAPSHOT_TEST_GUIDE.md)를 사용하고 결과는 [SNAPSHOT_TEST_RESULTS.md](SNAPSHOT_TEST_RESULTS.md)에 요약한다. UX 문서에는 fixture UUID나 반복 실행 로그를 복제하지 않는다.

최종 release gate는 최소 `cargo test --workspace --all-targets --jobs 1`을 포함하며 format/check/clippy/release build/help와 실제 환경 read-only/dry-run 인수를 함께 통과해야 한다.

## 9. UX 측정 지표

외부 telemetry를 전제로 하지 않고 인수 테스트에서 다음을 측정한다.

- 실패 출력 후 문서 검색 없이 올바른 next action을 선택한 비율
- interrupt/failure 뒤 중복 VM/snapshot/backup 없이 resume 성공한 비율
- 잘못된 cursor/project/branch 대상 mutation이 preflight에서 차단된 건수
- checkout 성공부터 materialization verify 완료까지 필요한 명령 수
- `PENDING`에서 차단된 사용자가 exact verify 명령을 찾는 데 걸리는 단계
- destructive plan과 실제 receipt 불일치 건수: 목표 0
- same-volume backup을 물리 failure-domain으로 잘못 표시한 건수: 목표 0
- 기본 출력/로그/receipt의 평문 secret 노출 건수: 목표 0
- destroyed branch의 artifact provenance를 CLI로 검증 가능한 비율: 목표 100%

## 10. 호환성과 migration 원칙

- 기존 command를 즉시 삭제하지 않고 canonical command와 deprecation 기간을 둔다.
- 성공 JSON schema를 바꿀 때 schema version 또는 output-version 전환 기간을 둔다.
- error envelope 도입 전 기존 stderr 소비자를 위한 명시된 compatibility mode를 검토한다.
- cursor convenience는 사람 모드에서 유지할 수 있지만 explicit automation mutation에는 허용하지 않는다.
- status에 materialization을 추가해도 기존 `record.*`, `lifecycle.*`, `capabilities.*` field 의미를 바꾸지 않는다.
- protection reason 제거는 USER reason과 명시적 policy만 허용한다. ROLE/CLONE_DEPENDENCY/BACKUP_REQUIRED를 force로 우회하지 않는다.
- 기존 artifact와 snapshot tombstone을 migration 중 삭제하거나 UUID를 추정해 소유 처리하지 않는다.
- backup path contract는 user-selected-path를 유지하고 physical separation을 별도 boolean/evidence로 표시한다.

## 11. 의도적으로 제외하는 범위

- GUI/TUI 신규 개발
- online snapshot과 Saved-state restore
- foreign snapshot adopt
- recursive/range snapshot delete
- linked clone의 암묵적 full clone 전환
- source VM에서의 in-place automated test
- checkout에 따른 host artifact rewind
- KDNET/host-only network transport 재도입
- VirtualBox ownership, medium-chain, plan-hash 또는 materialization gate 완화
- 비밀번호를 일반 로그/artifact에 남기는 편의 기능
- unrelated VM/파일을 자동 정리하는 광범위 cleanup

## 12. 최종 완료 정의

UX 리팩터링은 다음 조건을 모두 만족할 때 완료로 판정한다.

1. 모든 mutation에서 resolved project/branch/instance/VM/snapshot과 선택 출처를 확인할 수 있다.
2. lifecycle, capability, operation, snapshot topology와 materialization을 서로 다른 축으로 읽을 수 있다.
3. `status`가 current materialization state, assurance, operation safe state와 exact next action을 사람용 출력에 보여준다.
4. modified checkout, delete, destroy, unprotect와 prune이 side-effect-free plan → hash confirm → receipt를 사용한다.
5. 실패·Ctrl+C·host reboot·동시 실행 뒤 duplicate side effect 없이 제품 명령으로 recover/resume/quarantine할 수 있다.
6. 모든 `NEEDS_USER_ACTION`과 `PENDING` 상태에 조회 가능한 이유와 실행 가능한 resolve/verify/abandon 명령이 있다.
7. `--explicit --json`의 target, stdout, stderr, error code와 exit code가 결정적이다.
8. list/tree/current/show와 모든 snapshot mutation이 목적에 맞는 human renderer와 complete JSON을 제공한다.
9. path failure domain과 physical volume separation을 구분하고 same-volume backup의 한계를 기본 출력에 표시한다.
10. secret은 명시적 reveal 외에 출력되지 않고 redirect 시 추가 승인을 요구한다.
11. branch/VM/snapshot을 삭제해도 artifact와 immutable audit provenance를 CLI로 조회·검증한다.
12. 사용자 여정 matrix, fault/concurrency/contract/help/doc tests가 release gate에 포함된다.

현재 판정: **전체 UX 계획 COMPLETE**. 최종 완료 정의 12개 조건은 project/branch target provenance, 분리된 상태 축, actionable status, plan/hash/receipt, recovery/abandon, exact next action, deterministic explicit JSON, 목적별 snapshot renderer, path/volume failure-domain 구분, secret guard, durable artifact/history와 사용자 여정·fault·contract·help·docs release gate로 모두 충족한다. Debug는 guest/VirtualBox 환경 구성과 외부 접속 명령 안내까지가 제품 책임이며 host debugger process lifecycle은 명시적 비범위다. 이 경계는 안전 gate를 완화하지 않는다.
