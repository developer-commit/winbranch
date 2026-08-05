# WinBranch branch snapshot tree 구현 완료 계획 및 판정

작성 기준: 2026-08-05 작업 트리
상태: **구현 및 실제 VirtualBox release matrix 완료 (75/75)**

이 문서는 branch snapshot tree의 완료 정의와 최종 판정을 관리한다. 상세 구현은 `IMPLEMENTATION.md`, 상위 진행 현황은 `IMPLEMENTATION_PLAN.md`, 실제 fixture 증거는 `SNAPSHOT_TEST_RESULTS.md`를 기준으로 한다.

## 1. 유지할 제품 계약

구현은 다음 계약을 유지한다.

- 첫 release는 PoweredOff/non-Saved cold snapshot만 지원한다.
- snapshot topology의 물리적 진실은 VirtualBox UUID/parent/current pointer와 attachment chain이다.
- DB는 ownership, logical name, captured lifecycle, materialization, dependency와 감사 이력을 소유한다.
- checkout은 working state를 자동 폐기하지 않으며 preserve 또는 fingerprint-bound discard 승인을 요구한다.
- checkout/clone 직후 materialization은 `PENDING`이고 검증 전 guest-dependent mutation을 차단한다.
- 외부 snapshot은 자동 adopt/delete/rename하지 않는다.
- linked clone source snapshot과 parent media는 active dependency가 있는 동안 보호한다.
- host artifact는 checkout/snapshot delete와 함께 되감거나 삭제하지 않는다.
- backup failure domain의 논리 경계는 사용자가 입력한 destination path이며, 실제 volume 분리는 `physical_volume_separation`으로 별도 기록하고 같은 장치일 때 장치 장애 격리를 주장하지 않는다.
- VDI/XML 직접 편집, VirtualBox registry 조작과 CLI 출력 scraping은 사용하지 않는다.

## 2. 구현·검증 요약

| 우선순위 | 범위 | 최종 상태 | 종료 조건 |
|---|---|---|---|
| P0 | snapshot crash recovery | 완료: 실제 create/checkout/delete/clone 경계 process-kill | journal intent와 live evidence만으로 commit/quarantine/manual action을 결정 |
| P0 | reconcile 완성 | 완료: 외부 mutation/backend unavailable 반복 matrix | 외부 mutation과 backend failure 인수 검증 |
| P0 | artifact provenance | v15 immutable namespace와 operational write 적용 완료 | instance/snapshot/materialization별 immutable namespace 적용 |
| P0 | checkout/verify hardening | restore 후 transport 재격리와 구조/identity/KB/BCD/Additions/agent 검증 완료 | stale lifecycle·transport·guest state를 VERIFIED로 승격하지 않음 |
| P1 | migration/transaction | v15 backup/transaction/FK/constraint/fault test 완료 | 실제 fixture migration과 복원 절차 재확인 |
| P1 | delete/destroy acceptance | 완료: leaf merge, plan hash/freshness/receipt와 process-kill | 단계별 process-kill 복구 보강 |
| P1 | clone recovery/API | 완료: partial-target quarantine와 5경계 process-kill | 중복 target 없이 복구되고 문서/API가 일치 |
| P1 | backup acceptance | 완료 | 사용자 지정 경로 full clone, hash verify와 isolated restore drill 통과 |
| P1 | release matrix | 완료: fault/concurrency/resource/cleanup와 133-test gate | 아래 release gate 전체 통과 |

## 3. R1 — durable state와 artifact provenance

- [x] 다음 schema migration을 v15 이상으로 추가하고 기존 v14를 수정하지 않는다.
- [x] migration 전체를 명시적 transaction으로 실행하고 시작 전 SQLite backup, backup `integrity_check`, 원본 user version과 backup 경로/hash를 기록한다.
- [x] 실패 주입으로 각 DDL/backfill 경계에서 rollback 또는 backup 복원 절차가 유효한지 검증한다.
- [x] `branch_resources_v2.branch_instance_id`에 durable FK를 확정한다.
- [x] incomplete branch 생성 중 nullable 상태와 ACTIVE materialized branch의 필수 `source_base_snapshot_uuid` 제약을 분리한다. v15 table rebuild와 상태 조건 CHECK를 사용한다.
- [x] legacy `snapshot_uuid` read compatibility 제거 version을 v16으로 정하고 새 write가 legacy 필드에 의존하지 않게 한다.
- [x] 새 artifact write API에 `branch_instance_id`, optional snapshot UUID, materialization ID와 provenance namespace를 필수 입력으로 추가한다.
- [x] artifact key를 branch/path overwrite 방식에서 immutable namespace 방식으로 변경하고 같은 relative path의 다른 materialization 결과가 공존하게 한다.
- [x] legacy artifact는 UUID를 추정하지 않고 `legacy_unscoped=true`로 유지한다.
- [x] migration 후 row count, NOT NULL/unique/FK, `foreign_key_check`, `integrity_check`와 branch ID 재사용을 검증한다.

종료 조건: 새 artifact가 기존 materialization의 파일이나 DB row를 덮어쓰지 않고, destroy와 branch ID 재사용 뒤에도 provenance를 완전히 추적할 수 있다.

## 4. R2 — operation recovery와 reconcile

### 4.1 snapshot operation recovery

- [x] `operation resume <id>` recovery dispatcher에 snapshot create/checkout/verify/reconcile/delete/clone/backup operation을 추가한다.
- [x] create의 marker+matching incomplete intent를 `RECOVERABLE`로 분류하고 동일 UUID를 managed row와 materialization에 bind한다.
- [x] checkout restore가 관찰됐지만 `PENDING` commit 전 중단된 경우 current/chain/marker를 확인한 뒤 transport sanitize와 materialization commit부터 재개한다.
- [x] delete progress가 완료됐지만 tombstone 전 중단된 경우 matching intent, target live absence와 before/after fingerprint가 모두 일치할 때만 tombstone한다.
- [x] clone target의 durable bind가 없으면 VM/path absence일 때만 재실행하고, live partial target은 자동 재호출하지 않고 quarantine한다.
- [x] verify/backup의 durable 완료 증거가 존재하면 guest boot/export를 반복하지 않고 terminal DB 단계만 재개한다.
- [x] create recovery의 managed row, protection, materialization/head를 하나의 transaction으로 commit한다.
- [x] create recovery를 반복해도 snapshot, materialization과 protection이 중복 생성되지 않게 한다.
- [x] 자동 판단 근거가 부족하면 재호출하지 않고 안전 상태, 보존 증거와 manual next action을 terminal receipt에 기록한다.

### 4.2 reconcile 판정 완성

- [x] DB managed/live match, missing, managed drift, recoverable, orphaned marker, foreign, external drift와 backend unknown의 모든 조합을 구현한다.
- [x] managed UUID의 marker 손상은 ownership을 유지한 `MANAGED_DRIFT`로 처리한다.
- [x] live-only marker는 matching incomplete intent가 없으면 `ORPHANED_MARKED`로 유지하고 자동 adopt하지 않는다.
- [x] journal 없는 current/chain 변경은 external-origin `DRIFTED` materialization을 append한다.
- [x] backend 조회 실패의 `UNKNOWN` observation이 마지막 trusted materialization이나 availability를 덮지 않게 한다.
- [x] matching delete journal이 없는 live absence는 `MISSING`으로만 표시하고 tombstone하지 않는다.
- [x] 같은 external live fingerprint의 반복 reconcile이 `DRIFTED` head를 중복 append하지 않게 한다.
- [x] canonical fixture에서 실제 reconcile observation을 저장하고 stored/live `MATCHED`를 다시 확인한다.

2026-08-05 재검증: 순수 판정 matrix와 실제 fixture 모두에서 match/managed marker drift/missing/orphaned/foreign/external drift를 확인했다. 외부 marker 손상·rename·delete·checkout과 SDK 생성 orphan marker를 두 차례 reconcile해 분류가 안정적이고 자동 adopt/delete가 없음을 확인했다. backend 연결/조회 실패도 반복 `UNKNOWN` observation만 추가하고 trusted head를 덮어쓰지 않는다.

종료 조건: 모든 incomplete operation과 DB/live 조합에 결정적인 recovery 또는 quarantine 결과가 있으며, snapshot side effect의 단순 재호출이 없다.

## 5. R3 — checkout와 materialization verify hardening

- [x] checkout restore 직후 VirtualBox에서 되살아난 UART와 NAT redirect를 다시 읽고 비활성화한 뒤 `PENDING`을 commit한다.
- [x] UART와 agent transport DB 상태를 target 검증 전까지 disabled/untrusted로 유지한다. 외부 host debugger process는 제품이 관찰·제어하지 않으며 legacy PID/state는 snapshot gate에 사용하지 않는다.
- [x] guest boot 전 checkout materialization은 current UUID, `current_state_modified=false`, power/session과 controller/port/device/medium root 계약을 모두 확인한다.
- [x] clone materialization은 clone edge의 target attachment chain, source snapshot UUID, recipe/base/ownership과 target local tree absence를 다시 확인한다.
- [x] start-and-return verify에서 captured Windows identity뿐 아니라 KB state, guest debug state, Guest Additions/agent readiness와 transport 기대값을 검증한다.
- [x] snapshot state bundle에는 secret, token, certificate private key를 저장하지 않는다.
- [x] identity/base/recipe/medium/transport 불일치는 append-only `DRIFTED` verification evidence를 기록하고 stale lifecycle을 적용하지 않는다.
- [x] 일시적 guest/backend 실패는 `PENDING`을 유지하고 retry evidence와 next action을 남긴다.
- [x] verify evidence와 head를 CAS로 확인한 transaction만 captured `READY|FAILED|NEEDS_USER_ACTION`을 active branch에 반영한다.
- [x] pending/drifted 상태에서 guest-dependent operation과 추가 snapshot/clone을 공통 materialization gate로 차단한다.

종료 조건: checkout/clone 뒤 stale guest state, stale transport 또는 modified working state가 `VERIFIED`로 승격될 수 없다.

## 6. R4 — clone, delete와 destroy 완성

### 6.1 clone

- [x] planning이 orchestrator 책임이고 backend는 실행 시 ownership/depth를 재검증한다는 API 결정을 trait에 반영한다.
- [x] clone plan hash에 source working fingerprint, source/target disk observation, policy version, target VM/path absence와 chain budget을 포함한다.
- [x] target directory 생성, `CloneTo` 성공, VM registration, ownership bind와 DB edge commit 각 경계의 process-kill recovery를 검증한다.
- [x] partial target은 durable bind 또는 VM/path absence가 입증되지 않으면 자동 재실행하지 않고 보존·quarantine한다.
- [x] linked depth 8 허용/9 거부와 full clone의 source UUID/path 비참조를 실제 fixture에서 검증한다.

### 6.2 delete와 destroy

- [x] disposable fixture에서 managed non-current leaf delete 성공을 실행한다.
- [x] delete 전후 count, target absence, current UUID, current materialization/head, sibling UUID/parent와 medium merge 결과를 저장한다.
- [x] delete가 host artifact를 제거하거나 다른 snapshot의 captured/materialization state를 변경하지 않는지 검증한다.
- [x] branch destroy에 snapshot tree, active source/target edge, artifact와 예상 보존 row를 포함한 machine-readable plan과 plan hash를 추가한다.
- [x] destroy side effect 직전 plan freshness와 dependency를 재검증하고 terminal receipt에 VM/media 삭제와 보존된 audit 범위를 기록한다.
- [x] destroy 완료 후 target linked dependency만 해제되고 source snapshot의 다른 protection reason은 유지되는지 검증한다.

2026-08-05 재검증: `branch destroy --dry-run`은 operation이나 side effect 없이 `branch-destroy-v1` 계획을 출력한다. disposable linked clone에서 bogus hash는 `PLAN_STALE`로 거부됐고, fresh `--confirm-plan`은 receipt hash 일치, VM/path 제거, target edge 1개 해제와 계획/실제 보존 행 일치를 확인했다. source의 별도 `USER` protection 유지도 state 회귀로 검증했다.

종료 조건: delete/destroy 중단과 재시도에도 VM/media 이외의 감사·artifact 데이터가 손실되지 않고 dependency가 조기에 해제되지 않는다.

## 7. R5 — backup과 release acceptance

### 7.1 사용자 지정 경로 failure-domain backup

- [x] 사용자가 입력한 destination path를 논리 failure-domain ID로 기록하고 source/destination volume ID 및 실제 volume 분리 여부를 함께 기록한다.
- [x] public full-clone API로 backup을 생성하고 frozen config/VDI manifest와 payload SHA-256을 확정한다.
- [x] 독립 re-hash 검증 후 UART/NAT가 없는 restore-drill target을 boot하고 identity를 확인한 뒤 정상 종료·삭제한다.
- [x] backup 전후 source topology/working fingerprint가 동일한지 확인한다.
- [x] hash verify와 restore-drill evidence가 모두 있는 backup만 `BACKUP_REQUIRED` protection에 연결한다.

### 7.2 자동 및 fault test

- [x] migration v15 backup/rollback/FK/constraint와 artifact namespace/branch-ID-reuse test
- [x] reconcile 판정표 전체, matching intent, external checkout/delete/rename, backend unavailable와 repeated reconcile test
- [x] create/checkout/verify/delete/clone/backup 각 journal phase 직전·직후 fault injection과 process-kill test
- [x] progress 성공 후 DB commit 전 recovery와 duplicate side-effect 부재 검증
- [x] concurrent VirtualBox GUI mutation을 모사한 stable double-read/plan-stale test
- [x] snapshot/branch/power/debug/agent/file/collect 동시 mutation의 lock serialization test
- [x] human/JSON/non-TTY 출력, full UUID/parent/current/working node, receipt와 secret canary test
- [x] 200개 초과 tree의 명시적 pagination/error 계약 test
- [x] snapshot read/mutation 반복에서 BSTR/SAFEARRAY/interface/progress resource 안정성 test

2026-08-05 회귀: opt-in debug fault build로 실제 VirtualBox create/checkout/delete와 CloneTo의 requested/observed/bound/edge/PENDING 경계에서 process를 종료하고, 같은 UUID·target을 재사용하며 side effect를 반복하지 않는 복구를 확인했다. tree는 200개까지 허용하고 201개부터 `SNAPSHOT_TREE_LIMIT_EXCEEDED`로 명시적으로 거부한다. canonical 2,000회와 verified backup 1,000회 SDK 반복 읽기는 byte-stable이었고 VBoxSVC working set은 실행 후 기준값 근처로 복귀했다.

### 7.3 실제 VirtualBox release matrix

- [x] managed non-current leaf delete와 medium merge
- [x] recoverable create/checkout/delete/clone process-kill
- [x] foreign snapshot, orphaned marker, managed marker 손상과 external checkout/delete/rename
- [x] linked chain depth 8 허용/9 거부
- [x] user-selected-path backup hash verify와 isolated restore drill
- [x] unrelated VM, sealed base, ISO와 canonical source branch 불변
- [x] 각 mutation의 disk before/peak/after 기록과 headroom policy 검토
- [x] guest service probe가 제품 PowerShell 정책에 막히는 원인을 해결하거나 허용된 진단 경로로 대체

Guest service 상태는 임의 PowerShell을 허용하지 않고 start-and-return의 Guest Additions backend probe와 인증된 LocalSystem agent health/hash 검증으로 대체했다.

### 7.4 최종 workspace gate

- [x] `cargo fmt --all -- --check`
- [x] `cargo test --workspace --all-targets` (133 passed; debug/release 각각)
- [x] `cargo clippy --workspace --all-targets -- -D warnings`
- [x] release build와 snapshot CLI help 확인
- [x] README, `IMPLEMENTATION.md`, `IMPLEMENTATION_PLAN.md`와 실제 CLI 지원 범위 재대조

## 8. 완료 정의

다음 조건을 모두 만족할 때 이 계획을 완료한다.

1. 모든 snapshot side-effect 경계가 journal과 live evidence로 idempotent recovery되거나 명시적으로 quarantine된다.
2. reconcile 판정표 전체가 구현되고 외부 snapshot을 자동 소유·삭제하지 않는다.
3. 새 artifact가 immutable branch instance/snapshot/materialization provenance를 가지며 과거 결과를 덮어쓰지 않는다.
4. checkout/clone verify가 guest identity, KB/debug/agent transport, modified bit와 attachment chain을 검증한다.
5. leaf delete, linked depth, process-kill, foreign/drift와 user-selected-path backup 실제 인수를 통과한다.
6. workspace test, Clippy, formatting, release build와 문서/CLI 계약 검증이 모두 통과한다.

## 9. 첫 release 제외

- online snapshot과 Saved state snapshot/restore
- foreign snapshot adopt
- recursive/range snapshot delete
- source VM에서의 in-place automated test
- linked clone의 암묵적 full clone 전환
- snapshot checkout에 따른 host artifact rewind
- VDI/XML 직접 편집과 VirtualBox registry 조작
