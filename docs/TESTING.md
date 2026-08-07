# WinBranch 테스트 문서

기준: 2026-08-07 (Asia/Seoul)
대상: 현재 작업 트리와 VirtualBox 7.2.6 실제 fixture
최종 판정: **PASS — snapshot 완료 계획 75/75, 장기 CLI/UX, debugger 책임 경계와 clean snapshot payload 실행 완료**

이 문서는 자동 테스트, 실제 환경 인수 절차와 최신 결과의 단일 기준이다. 사용자 명령은 [USAGE.md](USAGE.md), 구현 계약은 [IMPLEMENTATION.md](IMPLEMENTATION.md)를 참고한다.

## 1. 최신 release gate

| 검증 | 결과 |
|---|---|
| `cargo fmt --all -- --check` | PASS |
| `cargo check --workspace --all-targets --locked --offline --jobs 1` | PASS |
| `cargo test --workspace --all-targets --locked --offline --jobs 1` | PASS, 188 passed / 0 failed |
| `cargo test --release --workspace --all-targets --locked --offline --jobs 1` | PASS, 188 passed / 0 failed |
| `cargo test --workspace --doc --locked --offline --jobs 1` | PASS |
| `cargo clippy --workspace --all-targets --all-features --locked --offline --jobs 1 -- -D warnings` | PASS |
| `cargo build --release --workspace --locked --offline --jobs 1` | PASS |
| release CLI version/help, payload help와 Markdown parser/golden | PASS, `winbranch 0.1.0` |
| `git diff --check` | PASS |

재현 명령:

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked --offline --jobs 1
cargo test --workspace --all-targets --locked --offline --jobs 1
cargo test --release --workspace --all-targets --locked --offline --jobs 1
cargo test --workspace --doc --locked --offline --jobs 1
cargo clippy --workspace --all-targets --all-features --locked --offline --jobs 1 -- -D warnings
cargo build --release --workspace --locked --offline --jobs 1
git diff --check
```

메모리 급증과 VirtualBox 동시성 혼선을 줄이기 위해 workspace gate는 `--jobs 1`을 사용한다.

### 1.1 CLI/application 계층 분리 gate

다음 검증은 CLI parser/stdout/backend 연결 없이 application API가 직접 호출 가능하고, CLI 전용 Clap feature가 꺼진 상태에서도 application crate가 독립적으로 빌드되는지를 확인한다.

```powershell
cargo check -p winbranch-application --all-targets --no-default-features --locked --offline --jobs 1
cargo test -p winbranch-application --all-targets --no-default-features --locked --offline --jobs 1
cargo test -p winbranch-cli --all-targets --locked --offline --jobs 1
```

Application unit contract:

- fake host context와 연결 시 실패하는 backend factory를 주입한 `project list` pure read가 성공한다.
- pure read는 operation을 만들거나 backend를 열지 않는다.
- explicit target preflight 오류가 renderer 이전에 structured `ApplicationError`로 반환된다.
- 기존 CLI parser/help/human/JSON/JSONL/locale/exit contract test는 동일하게 통과한다.

## 2. 테스트 자원과 안전 규칙

Canonical 실제 fixture:

| 항목 | 값 |
|---|---|
| project | `winbranch-integration-w11-23h2-kb-tests` |
| base | `winbranch-w11-22631-base` |
| canonical branch | `winbranch-w11-kb5073455` |
| canonical VM UUID | `6241c8a6-986d-4421-8cd3-2b6b94591582` |
| 기준 snapshot | `PreTest` |
| sibling source | `Branch-A`, `Branch-B` |
| VirtualBox | 7.2.6, API 7002 |
| host filesystem | fixed `C:`; backup은 사용자 입력 path를 논리 failure domain으로 사용 |

공통 규칙:

1. 실제 VM 작업은 일반 Medium-integrity PowerShell에서 수행한다.
2. 한 번에 WinBranch VM 하나만 실행하고 memory admission을 우회하지 않는다.
3. Snapshot mutation은 cold PoweredOff/non-Saved에서만 수행한다.
4. Canonical source는 직접 test하지 않고 disposable clone을 사용한다.
5. Destructive 작업은 dry-run plan과 fresh `--confirm-plan`을 사용한다.
6. 각 단계 전후 VM UUID, current snapshot, parent, modified, attachment chain과 operation lock을 기록한다.
7. 외부 mutation은 disposable tree에서 수행하고 자동 adopt/delete가 없는지 확인한다.
8. Fault injection 후 DB row, VM directory, VDI 또는 lock을 수동 삭제하지 않는다.
9. Host artifact/result/backup은 guest snapshot과 다른 failure domain으로 취급한다.
10. 실제 debugger 연결은 자동 인수 범위가 아니다. 제품은 process를 시작·관찰·종료하지 않는지를 검증한다.

기본 preflight:

```powershell
$wb = ".\target\release\winbranch.exe"
& $wb doctor --json
& $wb project list --json
& $wb status --project winbranch-integration-w11-23h2-kb-tests --json
& $wb operation list --project winbranch-integration-w11-23h2-kb-tests --json
& $wb snapshot current --branch winbranch-w11-kb5073455 `
  --project winbranch-integration-w11-23h2-kb-tests --live --json
```

Preflight 종료 조건:

- VirtualBox/API와 Guest Additions ISO PASS
- active resource lock 0
- canonical VM UUID/ownership 일치
- 실행 VM 0 또는 명시적으로 선택한 fixture 1개
- current/materialization/assurance가 기록된 기대값과 일치
- C:와 backup destination의 headroom이 작업 정책을 충족

## 3. 자동 검증 범위

### 3.1 State와 migration

- v14→v15 backup/transaction rollback과 v17 backup delete tombstone migration, `integrity_check`
- FK/CHECK/unique constraint와 branch-ID reuse
- managed name case-insensitive uniqueness와 tombstone 이름 재사용 금지
- append-only materialization/head/verification/observation
- operation event/checkpoint/receipt hash의 monotonic/idempotent 기록
- 실제 child process abort 뒤 durable event와 lock recovery
- clone dependency와 target destroy 해제
- backup manifest/hash/restore evidence binding
- backup delete manifest/VM/path plan binding, immutable receipt와 재삭제 거부
- immutable artifact namespace와 legacy unscoped read-only 계약

### 3.2 Orchestrator와 snapshot

- stored/live fingerprint order independence와 modified/current 변화 감지
- stable double-read 중 concurrent mutation 거부
- backend unavailable의 repeatable `UNKNOWN`과 trusted head 보존
- match, managed drift, missing, recoverable, orphaned marker, foreign, external drift 분류
- create/checkout/delete/clone/backup journal의 requested→observed→committed 순서
- side effect 관찰 후 DB commit 전 recovery와 반복 실행 금지
- cold/non-Saved/session-unlocked gate
- checkout/clone `PENDING`과 guest-dependent operation 공통 차단
- start-and-return identity/KB/debug/Additions/agent/transport 검증
- linked depth 8 허용/9 거부, full clone source-media 독립성
- snapshot secret canary 거부와 200-node tree limit
- debugger process lifecycle 비구현과 snapshot gate 비결합

### 3.3 CLI와 문서

- 70개 이상 visible leaf help와 모든 positional/option 설명
- 공개 help manifest SHA-256 golden
- convenience/explicit project·branch target 결정
- human/verbose/JSON/JSONL/locale와 stdout/stderr 분리
- stable error code, category, exit, safe state와 next action
- read semantics 분류
- destructive plan/receipt renderer
- snapshot topology/materialization/assurance renderer
- payload stage/run parser, mandatory explicit intent, profile와 pure dry-run semantics
- payload manifest root binding, sorting/hash stability와 unsigned Windows exit code
- Markdown의 모든 `winbranch` 예제 parser 검증
- README 소개 전용과 `docs/USAGE.md`, `IMPLEMENTATION.md`, `TESTING.md` 단일 문서 구조 검증

### 3.4 Guest agent와 infrastructure

- allowlist operation과 arbitrary operation 거부
- PowerShell AST 정책과 state-breaking command 차단
- update progress, timeout, journal replay와 cancel
- mTLS token/certificate/firewall/NAT ownership
- safe exchange path와 overwrite content evidence
- direct payload operation이 PowerShell AST 경로를 사용하지 않는지 검증
- payload output의 stream별 8 MiB bounded capture와 drain/truncation evidence
- VirtualBox NAT parsing, HRESULT와 C API version gate
- BSTR/SAFEARRAY/interface/progress resource lifecycle

## 4. 사용자 여정 release matrix

| 여정 | 자동/실환경 판정 기준 |
|---|---|
| 첫 실행 | `doctor`, privilege와 project discovery가 mutation 없이 actionable 결과를 제공 |
| branch 선택 | project/branch cursor와 explicit target source가 명확하고 모호한 자동 선택을 거부 |
| base/branch 생성 | create/resume 분리, memory gate, durable operation과 ownership 검증 |
| KB 조치 | 후보별 평가 사유, select/reject fingerprint와 `NEEDS_USER_ACTION` 보존 |
| snapshot 조회 | list/tree/current/show의 stored/live 목적과 complete JSON topology 분리 |
| snapshot create | cold-only, marker/UUID bind, captured materialization과 fault recovery |
| checkout | preserve 또는 fingerprint-bound discard, transport 격리와 `PENDING` |
| verify | cold structural와 start-and-return assurance, drift/retry evidence 분리 |
| branch clone | source pin, linked/full 관계, cursor receipt, mandatory verify action |
| snapshot delete | current/child/ancestor/protection/clone-edge blocker와 plan freshness |
| snapshot protect | backup verify/drill 선검증, USER unprotect와 exact backup-ID CAS unbind |
| snapshot test | disposable clone, result atomic commit, return point와 cleanup/recovery |
| backup | user path failure domain, full clone, re-hash, isolated restore drill |
| external mutation | foreign/orphaned/managed drift/external checkout을 자동 소유·삭제하지 않음 |
| debug | guest/UART/connection guidance와 external host-process 책임 경계 |
| payload | stage manifest가 instance/materialization에 묶이고 explicit unrestricted run이 exact hash/argv/identity/plan으로 실행되며 control loss도 run/receipt를 남김 |
| artifact | immutable instance/materialization provenance, verify/export/prune 안전성 |
| 자동화 | explicit target, JSON-only stdout, JSONL stderr, stable exit/error contract |

## 5. Snapshot 실제 인수 절차

### 5.1 Stored/live와 sibling 격리

```powershell
& $wb snapshot tree --branch winbranch-w11-kb5073455 `
  --project winbranch-integration-w11-23h2-kb-tests --live --json
& $wb snapshot show Branch-A --branch winbranch-w11-kb5073455 `
  --project winbranch-integration-w11-23h2-kb-tests --live --json
& $wb snapshot show Branch-B --branch winbranch-w11-kb5073455 `
  --project winbranch-integration-w11-23h2-kb-tests --live --json
```

확인 항목:

- `PreTest -> Branch-A|Branch-B` parent와 UUID가 stored/live에서 일치
- current pointer와 working node가 하나만 존재
- sibling checkout/verify 후 반대 sibling의 file/registry marker가 나타나지 않음
- checkout 직후 `PENDING`, guest 작업 차단, verify 후 `VERIFIED`
- source topology/working fingerprint가 clone/test/backup 전후 불변

### 5.2 Create와 checkout

```powershell
& $wb snapshot create Acceptance-A --branch <disposable> --project <project> --stop
& $wb snapshot checkout Acceptance-A --branch <disposable> --project <project> `
  --preserve-current-as Before-Acceptance
& $wb snapshot verify --branch <disposable> --project <project> --start-and-return
```

Create는 VirtualBox snapshot 관찰 전후와 DB bind 경계에서 process를 종료한 뒤 같은 UUID가 중복 없이 복구되는지 확인한다. Checkout은 restore 관찰 후 `PENDING` commit 전 종료해 current/chain/marker를 재검증하고 transport sanitize부터 재개하는지 확인한다.

### 5.3 Reconcile와 외부 mutation

Disposable tree에 다음 변이를 각각 주입한다.

- managed marker 손상
- managed snapshot rename/delete
- external checkout
- foreign snapshot
- WinBranch marker가 있지만 matching intent가 없는 orphan
- backend 연결 실패

`snapshot tree --live`는 DB를 쓰지 않고 차이를 보여야 한다. `snapshot reconcile`은 append-only observation만 저장하며 결과는 각각 `MANAGED_DRIFT`, `MISSING_MANAGED`, `DRIFTED_EXTERNAL`, `FOREIGN`, `ORPHANED_MARKED`, `UNKNOWN`으로 안정적이어야 한다. 반복 reconcile은 동일 drift head를 중복 생성하거나 자동 adopt/delete하지 않아야 한다.

```powershell
& $wb snapshot tree --branch <disposable> --project <project> --live --json
& $wb snapshot reconcile --branch <disposable> --project <project> --json
```

### 5.4 Clone, delete와 destroy

```powershell
& $wb branch clone --source-branch winbranch-w11-kb5073455 `
  --source-snapshot Branch-A --name acceptance-clone --mode linked --stop `
  --project winbranch-integration-w11-23h2-kb-tests
& $wb snapshot verify --branch acceptance-clone --start-and-return `
  --project winbranch-integration-w11-23h2-kb-tests
& $wb branch destroy acceptance-clone --dry-run `
  --project winbranch-integration-w11-23h2-kb-tests
```

확인 항목:

- CloneTo requested/observed, resource bind, edge, pending commit 각 경계 복구
- 같은 target 재사용과 `side_effect_repeated=false`
- linked source protection과 target destroy 후 해당 edge만 해제
- full clone은 source medium UUID/path 비참조
- non-current leaf delete 후 target absence, sibling/current/materialization 보존과 medium merge
- destroy receipt의 VM/media 삭제와 audit/artifact 보존 범위 일치

### 5.5 Disposable test

```powershell
& $wb snapshot test Branch-A --branch winbranch-w11-kb5073455 `
  --profile .\diagnostics\snapshot-probe.ps1 `
  --results C:\WinBranchTestResults `
  --project winbranch-integration-w11-23h2-kb-tests
```

성공과 의도적 test 실패 모두 외부 result가 hash/atomic commit된 뒤 return point restore/verify와 disposable destroy가 수행돼야 한다. Cleanup 전 process termination은 durable run/instance를 보존하고 정확한 recovery action을 반환해야 한다.

### 5.6 사용자 지정 경로 backup과 restore drill

```powershell
& $wb snapshot backup create Branch-A --branch winbranch-w11-kb5073455 `
  --destination C:\Users\ad\Desktop\winbranch-backup-acceptance-20260805 `
  --project winbranch-integration-w11-23h2-kb-tests
& $wb snapshot backup verify <backup-id> --restore-drill `
  --project winbranch-integration-w11-23h2-kb-tests
& $wb snapshot backup unbind <backup-id> --dry-run `
  --project winbranch-integration-w11-23h2-kb-tests
& $wb snapshot backup unbind <backup-id> --confirm-plan <hash> `
  --project winbranch-integration-w11-23h2-kb-tests
& $wb snapshot backup delete <backup-id> --dry-run `
  --project winbranch-integration-w11-23h2-kb-tests
& $wb snapshot backup delete <backup-id> --confirm-plan <hash> `
  --project winbranch-integration-w11-23h2-kb-tests
```

검증 항목:

- destination은 사용자 입력 absolute path의 논리 failure domain
- source/destination volume과 `physical_volume_separation` 기록
- cold full clone config/VDI manifest와 독립 SHA-256
- UART/NAT가 격리된 disposable restore target boot/identity/normal shutdown/delete
- drill target absence, backup topology 복원과 source fingerprint 불변
- 같은 C:이면 `physical_volume_separation=false`이며 device-failure 격리를 주장하지 않음
- hash verify와 restore drill이 모두 있어야 backup protection 연결 가능
- stale plan과 다른 backup ID는 unbind 거부, exact `BACKUP_REQUIRED:<backup-id>`만 제거
- unbind 뒤 backup record/files와 source snapshot은 보존되고 별도 snapshot delete plan이 source medium 회수를 담당
- backup delete dry-run은 exact VM identity/ownership/group, cold state, manifest SHA와 생성 operation 전용 경로, 예상 회수량을 hash-bound하며 남은 `BACKUP_REQUIRED:<backup-id>`를 차단
- backup delete confirm 뒤 VM registration과 exact operation directory는 사라지고 backup row의 delete tombstone/receipt 및 source snapshot audit은 보존

## 6. Debug 책임 경계 인수

공개 도움말과 결정적 안내를 확인한다.

```powershell
& $wb debug --help
& $wb debug connection --branch winbranch-w11-kb5073455 `
  --project winbranch-integration-w11-23h2-kb-tests --explicit --json
```

Expected:

- 공개 leaf는 `prepare`, `guest`, `status`, `connection`
- host process start/stop leaf는 노출되지 않음
- named pipe와 exact quoted WinDbg/KD command가 항상 존재
- 미구성 fixture는 `ready_to_connect=false`, stored-only readiness basis와 exact guest-enable action
- configured fixture도 실제 connection/break-in을 주장하지 않음
- `read_semantics=pure-state-read`

Legacy input 5개를 실제 release binary로 실행한다.

```text
winbranch debug start
winbranch debug stop
winbranch debug host start
winbranch debug host stop
winbranch debug host status
```

모두 exit 5, `HOST_DEBUGGER_EXTERNAL`, `operation_id=null`이어야 한다. 전후 operation ID 집합, resource lock과 `kd|windbg` process 집합이 불변이어야 한다.

최신 실제 결과:

- exact pipe: `\\.\pipe\winbranch-w11-kb5073455-kd`
- guest configured: false, `ready_to_connect=false`
- operation 169 → 169, ID 집합 불변
- active resource lock 0 → 0
- KD/WinDbg process 0 → 0
- VM, guest와 branch DB mutation 없음

## 7. 최신 실제 결과 요약

### 7.1 Snapshot fault와 외부 mutation

- Create/checkout/delete와 CloneTo의 requested/observed/bind/edge/commit 경계 process-kill을 모두 복구했다.
- Recovery는 동일 UUID/target을 사용했고 `side_effect_repeated=false`였다.
- Marker 손상, managed rename/delete, external checkout, foreign snapshot과 orphan marker를 반복 reconcile해 분류가 안정적이었다.
- Backend unavailable은 `UNKNOWN` observation만 추가하고 trusted materialization을 덮어쓰지 않았다.
- Canonical 2,000회와 verified backup 1,000회 SDK 반복 읽기는 byte-stable이었고 VBoxSVC working set은 기준값 근처로 복귀했다.

### 7.2 Backup/restore evidence

| 항목 | 값 |
|---|---|
| destination | `C:\Users\ad\Desktop\winbranch-backup-acceptance-20260805` |
| logical failure domain | `user-path:\\?\c:\users\ad\desktop\winbranch-backup-acceptance-20260805` |
| physical volume separation | `false` |
| backup ID | `snapshot-backup-1ce26d7d-4bfa-476b-aee5-bec3c851aa62` |
| backup VM | `6ca83ac3-80a5-4c42-85e3-8c4588235b4b` |
| manifest SHA-256 | `aa84e52f223dc0e529ffaa01fa8108eacdd414ff0d3c68948cad65523823f005` |
| VDI | 26,860,322,816 bytes, SHA-256 `a3d0800d4e170fd0beb5ac92d334af0c033c95f774841429c32419516418fd00` |
| restore drill | `BACKUP_RESTORE_DRILLED`, target absent/source unchanged |
| protection unbind | `receipt-70a2c270-1757-4a3b-bb1f-c0b7b1761569`, exact backup reason 제거 |
| source leaf 회수 | `receipt-024e0917-500f-4788-805b-b5d67fa54168`, `Branch-A` tombstone/live·VDI absent |
| verified backup 회수 | plan `78af4ce668bbe8aa022bc215cbdbd98a56b90240c062865cbd04388189317fd7`, `receipt-6e063c22-7842-49af-b78e-09da458ac9ae` |
| recovered failed-create backup 회수 | `snapshot-backup-c100c1f7-648f-4387-b5df-f428b789a8c1`, plan `51b51affa891fd9e719a25fda138774114d50f647a8d386e1c34fe0b3bd332db`, `receipt-9a9ee93b-eed7-43f1-8340-25ee92f7615b` |
| backup payload 회수량 | 53,720,665,128 logical bytes; C: available space +53,720,043,520 bytes |

### 7.3 Resource와 cleanup

- 실행 VM: 0
- Disposable fault/metrics/drill/test VM: 0
- Active clone dependency와 resource lock: 0
- Canonical source는 cold `PreTest`, materialization `VERIFIED`
- Unrelated VM, sealed base, canonical branch와 backup audit tombstone/receipt 보존
- `Branch-A`의 `BACKUP_REQUIRED`를 plan-bound unbind한 뒤 leaf와 differencing VDI를 회수했으며 live tree/DB는 `MATCHED`
- 제품 관리 full backup VM 2개와 exact operation directory 2개를 plan-bound delete로 회수했다. 두 VM UUID와 경로는 부재하고, 상위 사용자 지정 root는 보존되며 파일/operation directory는 0개다.
- 삭제 후 두 backup ID의 재삭제 dry-run은 `SNAPSHOT_BACKUP_DELETED`로 거부됐고 source VM `6241c8a6-986d-4421-8cd3-2b6b94591582`는 계속 등록돼 있다.
- Fault clone 5개에서 4,916,391,936 bytes, metrics clone에서 2,162,835,456 bytes 회수
- Snapshot UX overwrite 인수의 disposable VM/media 3,625,983,776 bytes 회수

### 7.4 Payload 정책 구현 검증

2026-08-06에는 자동 판정과 함께 clean snapshot에서 host executable을 stage·실행·수집·회수하는 실제 VirtualBox 수용 경로를 최소 1회 검증했다.

자동 판정:

- v17 DB fixture가 additive v19 payload schema로 migration되고 complete plan, stable agent request ID, process ID와 `CANCELED` terminal 상태를 보존함
- payload가 branch instance/materialization에 고정되고 `RUNNING`에서 terminal 상태로 한 번만 전이됨
- CLI가 `--explicit --project --branch`와 dry-run/confirm을 강제하며 `runs`, `run-show`, plan-bound `run-recover`, idempotent exact-root `delete`를 공개함
- guest agent가 PowerShell AST 우회 없이 exact exchange path, no-reparse, full manifest/SHA-256을 검증하고 stream별 8 MiB bounded capture를 EOF까지 drain함
- raw stdout/stderr를 immutable `.bin` artifact로 보존하고 termination evidence가 `EXITED`, `TIMED_OUT`, `CONTROL_LOST`를 혼동하지 않음

실환경 수용:

| 항목 | 결과 |
|---|---|
| source | `payload-acceptance-20260806-v19`의 cold snapshot `PayloadAcceptance` |
| workload | host `C:\Windows\System32\whoami.exe`, `unrestricted-system`, timeout 120초 |
| operation/test | `op-fe1f1da6b69147f58d4be13fe227ce5a`, `snapshot-test-run-4eeb4083-05a0-4cde-9c90-2d7e9b6b97ff` |
| process result | `EXITED`, exit code 0, identity `LocalSystem`, stdout `nt authority\system\r\n` |
| raw stdout | 21 bytes, SHA-256 `1d11fe0d35f45662cdc2e6237b8a12d402752770ca2f76c2ac3ef54f0b006fb6` |
| raw stderr | 0 bytes, SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| result | atomic JSON SHA-256 `a26cb4e8740f4c94acc64b4d6b53eba90b61a12053276f61950c7d10f7bff9bd` |
| clean-state/cleanup | `CLEAN_EPHEMERAL_SNAPSHOT_CLONE_SINGLE_WORKLOAD`; disposable branch 자동 destroy, 871,575,770 bytes 회수 |
| memory | 모든 VM start에 `--safe 1536`; 실행 중 관측 최저 available memory 약 3,229 MiB |

첫 시도는 disposable clone의 자체 `PENDING` materialization을 일반 `VERIFIED` 시작 gate가 거부해 `MATERIALIZATION_PENDING`으로 종료됐다. 해당 clone을 exact destroy plan으로 회수하고 test recovery를 terminalize한 뒤, snapshot-test가 만든 정확한 pending target에만 적용되는 start/identity helper를 추가했다. `snapshot_test_clean_verification_uses_pending_scoped_guest_helpers` 회귀 테스트와 위 재실행이 모두 통과했다.

수용용 disposable branch, source branch와 sealed base는 각각 dry-run/confirm hash를 거쳐 모두 회수했다. 총 logical 회수량은 20,021,141,406 bytes이며, 최종 상태는 실행 VM 0, active lock 0, WinBranch 테스트 VM 0이다. 기존 외부 `kali-linux-2026.1-virtualbox-amd64` VM은 변경하지 않았다.

실제 VM에서는 제품 핵심 happy path인 clean snapshot `unrestricted-system` 실행을 검증했다. `unrestricted-user`, 의도적 timeout, crash/reboot/control-loss는 실행 중인 연구 VM을 추가로 교란하지 않도록 자동 회귀 테스트로만 검증했으며 실제 VM 성공을 주장하지 않는다.

## 8. 최종 완료 기준

다음 조건이 모두 충족돼야 PASS다.

1. 모든 자동 debug/release test, fmt/check/clippy/doc/build/diff gate가 통과한다.
2. 모든 snapshot side-effect 경계가 journal/live evidence로 idempotent recovery되거나 명시적으로 quarantine된다.
3. Reconcile 전체 판정이 안정적이며 외부 snapshot을 자동 소유·삭제하지 않는다.
4. Artifact가 immutable instance/snapshot/materialization provenance를 유지한다.
5. Checkout/clone verify가 topology, guest identity, KB/debug/Additions/agent와 transport를 검증한다.
6. Leaf delete, linked depth, process-kill, 외부 mutation과 user-path backup/restore drill 실제 인수를 통과한다.
7. 실험용 VM/media/path/lock을 회수하고 canonical, unrelated VM, ISO, backup과 audit를 보존한다.
8. Host debugger process를 제품이 실행·관찰·종료하지 않고 connection guidance만 정확히 제공한다.
9. 명시적 payload가 exact hash/argv/identity에 묶여 실행되고 raw 결과를 외부에 보존하며 clean snapshot test의 disposable VM을 회수한다.

현재 작업 트리는 이 완료 기준을 충족한다.
