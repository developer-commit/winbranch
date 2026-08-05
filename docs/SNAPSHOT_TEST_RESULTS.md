# Branch snapshot implementation test results

검증 일자: 2026-08-05 (Asia/Seoul)
기준: `SNAPSHOT_IMPLEMENTATION_PLAN.md`, `SNAPSHOT_TEST_GUIDE.md`

## 1. 최종 판정

**PASS — 구현 계획 75/75(100%) 완료.** 자동 회귀와 실제 VirtualBox process-kill, 외부 mutation, 사용자 지정 경로 backup/hash/restore drill, mutation 자원 계측을 모두 통과했다.

| 범위 | 판정 | 핵심 증거 |
|---|---|---|
| R1 state/migration/artifact | PASS | v15 transaction/backup audit/FK/constraint, immutable provenance 회귀 |
| R2 recovery/reconcile | PASS | 실제 process-kill 비중복 복구, 외부 mutation 전체 분류, backend `UNKNOWN` 보존 |
| R3 materialization verify | PASS | identity/KB/debug/Additions/agent/transport, cold session 안정화와 secret canary |
| R4 clone/delete/destroy | PASS | CloneTo 5경계 복구, leaf merge, plan-bound destroy와 dependency 해제 |
| R5 backup/release | PASS | user-path full backup, 독립 re-hash, isolated restore drill, 140-test release gate |

## 2. 구현 중 발견해 수정한 결함

- opt-in debug `fault-injection` feature를 추가해 실제 VirtualBox 프로세스 종료 시험에서도 operation-event checkpoint를 사용할 수 있게 했다. 일반 debug/release build에서는 hook가 비활성이다.
- CloneTo가 관찰됐지만 resource bind 전 종료된 경우 target UUID/ownership/attachment를 검증해 bind부터 재개하고 CloneTo를 반복하지 않게 했다.
- backup 논리 failure domain을 사용자 입력 경로로 정의하고 source/destination volume ID와 `physical_volume_separation`을 별도 기록했다.
- backup clone 관찰 후 manifest commit 전 종료 복구, Windows file sync write handle, 잠긴 파일 copy retry를 보강했다.
- restore drill을 backup 아래 disposable full clone으로 격리하고 target VM과 반환 snapshot을 모두 삭제한 뒤 backup/source fingerprint 원복을 검증하게 했다.
- VirtualBox API에 `\\?\` 경로를 전달하면 clone VM start가 실패하는 문제를 재현해, API 경계에서만 일반 Win32 경로로 변환했다.
- guest 시작 전 session 종료와 정상 종료 직후 unregister/session-unlock race를 제한적으로 재시도한다. UUID/name/group/ownership과 cold state를 매회 재검증한다.
- 종료 직후 `PoweredOff`이지만 session이 아직 Unlocking인 상태를 영구 `DRIFTED`로 오판하던 문제를 수정해 cold/non-Saved/Unlocked stable double-read를 기다린다.
- 실패한 drill의 owned VM, 반환 snapshot과 빈 target directory를 다음 실행에서 안전하게 회수한다.

## 3. 자동·정적 release gate

| 명령 | 결과 |
|---|---|
| `cargo test --workspace --all-targets` | PASS, 140 passed / 0 failed |
| `cargo test --release --workspace --all-targets` | PASS, 140 passed / 0 failed |
| `cargo test --workspace --doc` | PASS |
| `cargo check --workspace --all-targets` | PASS |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| `cargo build --release --workspace` | PASS |
| release version/snapshot/backup/operation help | PASS, `winbranch 0.1.0` |
| `git diff --check` | PASS |

## 4. 실제 VirtualBox fault와 외부 mutation

fixture: project `winbranch-integration-w11-23h2-kb-tests`, canonical VM `6241c8a6-986d-4421-8cd3-2b6b94591582`, source snapshot `Branch-A` (`cc55c30b-2de8-443a-847b-ed0077eca7e7`).

- clone process-kill: `branch_clone_vbox_requested`, `branch_clone_vbox_observed`, `branch_clone_resources_bound`, `branch_clone_edge_committed`, `branch_clone_pending_committed` 전 경계 PASS. 복구 결과는 동일 target을 사용했고 `side_effect_repeated=false`였다.
- create/checkout/delete process-kill: 실제 VirtualBox progress 관찰 직후 종료 후 각각 `RECOVERED_CREATE_BIND`, `RECOVERED_CHECKOUT_PENDING`, `RECOVERED_DELETE_TOMBSTONE`; side effect 반복 없음.
- 외부 mutation: marker 손상, managed rename/delete, external checkout, foreign snapshot, SDK 생성 valid orphan marker를 주입했다. 반복 reconcile은 `MANAGED_DRIFT`, `MISSING_MANAGED`, `FOREIGN`, `ORPHANED_MARKED`, `DRIFTED_EXTERNAL`을 안정적으로 유지했고 자동 adopt/delete는 없었다.
- 외부 mutation 묶음의 C: free bytes는 206,611,542,016 → 206,609,362,944였고 canonical source/다른 VM은 불변이었다.

## 5. 사용자 지정 경로 backup과 restore drill

| 항목 | 값 |
|---|---|
| destination user root | `C:\Users\ad\Desktop\winbranch-backup-acceptance-20260805` |
| logical failure domain | `user-path:\\?\c:\users\ad\desktop\winbranch-backup-acceptance-20260805` |
| physical volume separation | `false` — 경로 격리만 주장, 장치 장애 격리는 주장하지 않음 |
| verified backup ID | `snapshot-backup-1ce26d7d-4bfa-476b-aee5-bec3c851aa62` |
| backup VM | `6ca83ac3-80a5-4c42-85e3-8c4588235b4b` |
| manifest SHA-256 | `aa84e52f223dc0e529ffaa01fa8108eacdd414ff0d3c68948cad65523823f005` |
| VDI | 26,860,322,816 bytes, SHA-256 `a3d0800d4e170fd0beb5ac92d334af0c033c95f774841429c32419516418fd00` |
| restore drill operation | `op-12888e1111054ef2b1ad2e23b1e7fdf4`, `BACKUP_RESTORE_DRILLED` |

드릴은 1회 시작으로 identity 확인과 정상 종료를 마쳤다. `drill_target_absent=true`, `backup_topology_restored=true`, `source_unchanged=true`, 반환 snapshot 삭제 progress 성공을 확인했다. 재검증은 16초에 기존 drill evidence를 재사용해 guest boot/CloneTo를 반복하지 않았다. `Branch-A` dry-run blocker는 `BACKUP_REQUIRED:<backup-id>`와 `USER`이며 active linked edge는 0이다.

| 작업 | C: free before | minimum | after | process working-set peak |
|---|---:|---:|---:|---:|
| full backup create | 175,890,227,200 | 149,021,745,152 | 149,028,106,240 | 57,819,136 |
| successful restore drill | 149,027,319,808 | 120,546,594,816 | 149,029,302,272 | 131,510,272 |

## 6. 반복 읽기와 mutation 자원 계측

SDK 반복 읽기는 canonical 2,000회(4 nodes, 12.862초)와 verified backup 1,000회(0 nodes, 1.260초) 모두 byte-stable이었다. VBoxSVC working set은 각각 37,974,016 → peak 39,469,056 → 38,891,520 bytes, 38,891,520 → peak 39,608,320 → 39,149,568 bytes였다.

disposable clone에서 계측한 대표 mutation:

| mutation | C: free before | minimum | after | working-set peak | 결과 |
|---|---:|---:|---:|---:|---|
| linked clone | 153,938,882,560 | 153,936,338,944 | 153,936,338,944 | 39,006,208 | `PENDING_VERIFICATION` |
| clone verify/start-return | 154,022,686,720 | 151,751,274,496 | 153,368,412,160 | 138,186,752 | `VERIFIED` |
| create Resource-A | 153,368,416,256 | 153,365,987,328 | 153,365,987,328 | 55,705,600 | `AVAILABLE` |
| create Resource-B | 153,366,269,952 | 153,363,832,832 | 153,363,832,832 | 55,926,784 | `AVAILABLE` |
| checkout Resource-A | 153,364,029,440 | 153,363,693,568 | 153,363,693,568 | 55,152,640 | `PENDING`, 이후 `VERIFIED` |
| delete Resource-B | 151,858,106,368 | 151,858,020,352 | 151,859,814,400 | 55,595,008 | `DELETED` |
| branch destroy | 151,859,843,072 | 151,859,843,072 | 154,022,678,528 | 55,455,744 | `DESTROYED` |

## 7. 최종 자원 상태

- 실행 VM: 0.
- disposable fault/metrics/drill/manual VM: 0; 빈 drill target directory도 정리됨.
- 보존 VM: unrelated Kali, sealed base, canonical branch, 실제 full backup 2개.
- 두 backup VM 모두 snapshot 0개; canonical은 cold `PreTest`, source topology 불변.
- active clone dependency와 resource lock: 0.
- 장애 주입 clone 5개 plan-bound destroy로 4,916,391,936 bytes, metrics clone destroy로 2,162,835,456 bytes를 회수했다.

## 8. Snapshot UX 수직 단위 회귀

2026-08-05 UX 리팩터링 뒤 기존 canonical fixture에 mutation 없이 release CLI를 재적용했다.

| 검증 | 결과 | 핵심 증거 |
|---|---|---|
| 목적별 view | PASS | available 4개와 audit tombstone 3개를 분리하고 list/tree/current/show renderer 목적이 서로 달랐다. |
| status/materialization | PASS | `CHECKOUT / VERIFIED / COLD_STRUCTURAL`, age와 live `PoweredOff`, `modified=false`, classification `MATCHED`. |
| checkout plan | PASS | `Branch-A` 대상 side-effect-free hash `9d9b95...e3a2e7`; 전후 current는 `PreTest` `4a928491...`, PoweredOff로 불변. |
| protection UX | PASS | `BACKUP_REQUIRED:<backup-id>`와 `USER` 조회, USER-only unprotect plan `27ab34...a66462b6`; confirm 실행은 canonical 보호 보존을 위해 생략. |
| backup renderer | PASS | 기존 26.9GB payload 독립 re-hash, operation `op-e0b3fd07fcb649c98238018c8ee038b5`; same-volume `physical separation: NO`와 장치 장애 격리 비주장 경고 표시. |
| 보호 CAS/assurance 회귀 | PASS | invalid backup 선검증, exact blocker transaction CAS, ROLE/BACKUP reason 보존, delete 후 legacy assurance 추론 unit/integration 통과. |

최종 판정은 `SNAPSHOT_IMPLEMENTATION_PLAN.md`의 완료 정의를 충족한다.
