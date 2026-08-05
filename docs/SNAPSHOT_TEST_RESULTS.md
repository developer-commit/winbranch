# Branch snapshot implementation test results

검증 일자: 2026-08-05 (Asia/Seoul)
기준: `SNAPSHOT_IMPLEMENTATION_PLAN.md`, `SNAPSHOT_TEST_GUIDE.md`

## 1. 현재 판정

계획 체크박스는 시작 40/75(53.3%)에서 현재 57/75(76.0%)로 진행됐다.

| 범위 | 판정 | 완료 내용 | 남은 핵심 |
|---|---|---|---|
| R1 state/migration/artifact | PASS | v15 transaction·backup audit·FK/constraint·provenance | 없음 |
| R2 recovery/reconcile | PARTIAL | recovery dispatcher, 분류 matrix, 실제 반복 `MATCHED` | backend unavailable·journal별 process-kill |
| R3 materialization verify | PASS | checkout/clone 구조, identity·KB·BCD·Additions·agent·transport, retry evidence | 없음 |
| R4 clone/delete/destroy | PARTIAL | linked/full clone, depth 8/9, leaf merge, plan-bound destroy·audit | 단계별 process-kill |
| R5 release/backup | PARTIAL | 자동 gate와 backup 계약 | 별도 volume restore drill, fault/concurrency matrix |

## 2. 현재 fixture와 보존 로그

| 자원 | 현재 상태 | 보존 이유 |
|---|---|---|
| project | `winbranch-integration-w11-23h2-kb-tests` | 남은 snapshot release matrix의 durable audit |
| sealed base | `winbranch-w11-22631-base`, VM `ca511e40-bec9-4a9f-b831-2ed506df383b`, `SEALED` | 향후 disposable fixture 원본 |
| canonical branch | `winbranch-w11-kb5073455`, VM `6241c8a6-986d-4421-8cd3-2b6b94591582`, `READY` | canonical topology와 남은 mutation 시험 원본 |

현재 보존 요구가 없는 project-owned disposable VM과 임시 snapshot은 없다. 등록 VM 감사에서 프로젝트 소유 VM은 위 base/branch뿐이며, 외부 Kali VM은 소유 범위 밖이라 건드리지 않았다. 활성 operation·resource lock과 disposable VM 경로는 모두 0이다.

Canonical live topology는 `PreTest(4a928491…)` 아래 `Branch-A(cc55c30b…)`, `Branch-B(0cf50fcd…)`가 있고, `Branch-B-PostClone(a399dd21…)`은 `Branch-B`의 자식이다. 현재는 `PreTest`, working modified=false, 4개 stored/live snapshot, `MATCHED`, drift 0, VERIFIED head `materialization-d3f394ac-0697-4ad2-91e4-fe218d7957dc`다.

## 3. 테스트 결과

| 테스트 | 완료 방법 | 결과와 증거 |
|---|---|---|
| workspace unit/integration | `cargo test --workspace --all-targets`; 동일한 `--release` matrix | PASS; 고유 118개가 debug/release 각각 통과, 0 failed |
| doctest | `cargo test --workspace --doc` | PASS |
| format/lint | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| release build/CLI | `cargo build --release --workspace`; release version/help/status/live list 실행 | PASS; `winbranch 0.1.0`, 4 snapshots, `MATCHED`, READY/SEALED, 활성 작업·잠금 0 |
| v14→v15 실제 migration | canonical DB open 후 backup audit·integrity·FK·source UUID 조회 | PASS; integrity `ok`, FK 오류 0, source `62409411-93ea-42b9-ae29-59bad77f22bb` backfill |
| migration fault/rollback | 임시 v14 DB의 5개 DDL/backfill 경계에 failure injection | PASS; transaction rollback, backup integrity/audit와 row/constraint 보존 |
| reconcile 분류 | unit matrix로 match/missing/managed drift/orphaned/foreign/external 우선순위 비교 | PASS |
| reconcile 실제 반복 | VERIFIED head를 복제한 임시 DB에서 실제 VirtualBox 대상 2회 실행 | PASS; 두 번 모두 `MATCHED`, drift 0, head 불변 |
| sibling 격리 | `PreTest`에서 A/B 생성·checkout 후 file/registry marker와 UUID/parent 비교 | PASS; marker 격리와 topology 불변 |
| linked clone | `Branch-A` linked clone → PENDING gate → start-and-return verify → source delete 차단 → destroy | PASS; source medium 참조, active dependency 차단, target destroy 후 edge release |
| full clone | `Branch-A` full clone 후 source UUID/path 비참조와 guest marker 확인 → destroy | PASS; 독립 VDI와 source/target 격리 |
| materialization expected state | canonical checkout → start-and-return verify로 identity, KB5073455, BCD, Additions, LocalSystem agent hash/health, TCP·UART·NAT 확인 | PASS; expected state match, transport disabled, 종료 후 READY/VERIFIED |
| transient verify | 기본 memory reserve 부족 상태에서 start-and-return verify 실행 | PASS; side effect 전 차단, head `PENDING` 유지, retryable evidence와 `--safe` next action 기록; 재시도 성공 |
| managed leaf delete/merge | 임시 recovery leaf 3개를 각각 dry-run plan hash 확인 후 delete | PASS; live 7→4, tombstone 3개, current UUID·동일 head·siblings·artifact 불변, merge 후 fingerprint evidence 갱신 |
| linked depth 8/9 | historical source에서 working checkpoint linked chain을 depth 4→8로 구성·각 단계 verify, depth 9 요청 | PASS; depth 8 허용, depth 9는 side effect 전 `LINKED_CLONE_DEPTH_EXCEEDED`, target VM/path 없음 |
| branch destroy plan/receipt | disposable linked clone에서 `--dry-run`, bogus/fresh `--confirm-plan`, receipt와 보존 행 비교 후 VBox/path 감사 | PASS; bogus hash `PLAN_STALE`, fresh hash/receipt 일치, VM/path 제거, target edge 1개 release, 계획/실제 audit 행 일치 |
| ephemeral success | disposable clone에서 profile 실행 → 결과 commit → return verify → destroy | PASS; run `snapshot-test-run-28b86d7a-9f2e-41c9-a4e9-b1f3f3fa1884` |
| ephemeral intentional failure | 실패 profile → 실패 결과 확정 → revert verify → destroy | PASS; terminal `TEST_FAILED`, run `snapshot-test-run-87f0a5c0-9e7f-495d-877c-855a41d6963e` |
| backup contract | failure-domain 비교, manifest/hash, restore evidence binding 자동 회귀 | PASS |
| separate-volume backup | 실제 fixed filesystem volume 조사 | `NOT_RUN_ENVIRONMENT_BLOCKED`; C: 외 failure domain 없음 |
| guest service probe | start-and-return에서 Guest Additions backend와 인증된 LocalSystem agent health/binary hash 사용 | PASS; 임의 PowerShell 허용 없이 Additions·service readiness 확인 |
| resource cleanup/invariant | depth 8→4를 제품 `branch destroy --confirm`으로 역순 삭제 후 VBox/status/path 감사 | PASS; 5 VM·약 2.85 GB 회수, target edge 각 1개 release, disposable VM/path 0, Kali/base/canonical 불변 |

실제 migration backup은 `state/winbranch.pre-v15-20260804T155635.168Z.sqlite3`, SHA-256 `fbe11e46e0a1163766cb0478ba2575cb2b3f19057f018834673f6c8b7520f87b`, integrity `ok`다.

## 4. 발견·수정한 결함

| 결함 | 수정 | 확인 |
|---|---|---|
| v15 migration의 ACTIVE branch source UUID 누락 | durable/active instance와 legacy UUID에서 backfill | 실제 DB·fault fixture PASS |
| clone verify의 edge/medium 관계 검증 부족 | source bundle, target chain, linked/full 관계 검증 | unit·실제 clone PASS |
| managed marker 손상을 ownership 상실로 오분류 | `MANAGED_DRIFT` 유지 | 분류 matrix PASS |
| 대형 status JSON의 CLI stack overflow | CLI worker stack 16 MiB | debug/release stored/live CLI PASS |
| 종료 직후 VirtualBox session lock | 두 번 연속 Unlocked wait gate | success/failure ephemeral PASS |
| revert verify idempotency 충돌 | materialization ID를 key에 포함 | recovery 후 비중복 run 확인 |
| DRIFTED head가 retry로 완화될 가능성 | DRIFTED→PENDING/VERIFIED 전이 차단 | state 회귀 PASS |
| legacy `guest_debug_enabled`와 실제 BCD 의미 혼동 | optional `guest_bcd_debug_enabled` capture로 분리 | legacy checkout·start-and-return PASS |
| free bytes가 confirmation plan hash를 즉시 무효화 | 안정 disk binding에서 volatile `free_bytes` 제외 | unit·실제 delete PASS |
| leaf medium merge 후 동일 head가 external drift로 보임 | 동일 materialization에 새 VERIFIED fingerprint evidence append | 연속 3회 delete와 최종 `MATCHED` PASS |

## 5. 남은 시험

미완료 핵심은 snapshot/clone/destroy journal 단계별 process-kill, backend unavailable·외부 mutation reconcile, 별도 volume backup/restore drill과 concurrency/resource 안정성이다.
