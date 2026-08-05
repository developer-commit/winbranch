# Snapshot 구현 테스트 가이드

작성 기준: 2026-08-04 작업 트리  
대상: `docs/SNAPSHOT_IMPLEMENTATION_PLAN.md`

## 1. 목적

이 문서는 snapshot 구현 중간 단계에서 유지해야 할 **테스트 방향과 판정 기준**을 정의한다. 구체적인 CLI 문법, 출력 필드와 실행 순서는 구현 과정에서 바뀔 수 있으므로 고정하지 않는다. 실제 테스트는 해당 시점의 구현 계획, CLI help와 상태 계약을 기준으로 작성한다.

검증 범위는 다음과 같다.

- snapshot create/checkout/delete의 실제 guest 및 VirtualBox 반영
- sibling snapshot 사이의 상태 격리
- checkout/clone 뒤 materialization 검증 gate
- snapshot 기반 branch clone의 source/target 독립성
- DB stored 상태와 VirtualBox live 상태의 reconcile
- operation journal과 terminal receipt의 복구·감사 가능성
- snapshot-aware branch destroy와 자원 보존 범위

## 2. 고정 테스트 자원

| 항목 | 값 |
|---|---|
| project | `winbranch-integration-w11-23h2-kb-tests` |
| base ID | `winbranch-w11-22631-base` |
| ISO | `22631.6276.251120-0437.23H2_NI_RELEASE_SVC_PROD3_CLIENTPRO_OEMRET_X64FRE_EN-US.ISO` |
| recipe | `recipes/integration-windows11-kb5073455.yaml` |
| test branch ID | `winbranch-w11-kb5073455` |
| branch update | `KB5073455` |
| baseline snapshot | `PreTest` |
| sibling snapshots | `Branch-A`, `Branch-B` |
| guest marker 경로 | `C:\WinBranchProbe` |
| guest marker registry | `HKLM:\SOFTWARE\WinBranchProbe` |

최초 테스트에서 base와 branch를 한 번 생성하고 이후 단계에서 재사용한다. 생성이 중단된 경우 새 ID로 다시 만들지 않고 저장된 operation과 resource를 resume/reconcile한다.

정상적인 테스트 종료 상태는 다음과 같다.

- base와 canonical test branch 보존
- branch `PoweredOff`, non-Saved
- ISO 보존
- operation, journal, receipt와 테스트 결과 보존

## 3. 공통 테스트 규칙

모든 단계에 다음 규칙을 적용한다.

1. **단계 가용성**  
   구현되지 않은 기능은 실패가 아니라 `NOT_RUN_IMPLEMENTATION_PENDING`으로 기록한다. 기능이 노출됐지만 계획서의 상태·안전 계약과 다르면 `BLOCKED_CONTRACT_MISMATCH`로 기록한다.

2. **cold-only**  
   snapshot mutation은 `PoweredOff`, non-Saved에서만 수행한다. host debugger가 연결됐거나 live state가 불안정하면 사용자가 debugger를 먼저 종료하고 중지한다. WinBranch는 외부 debugger process/PID를 탐지하거나 종료하지 않는다.

3. **materialization 우선**  
   checkout과 clone 직후에는 guest lifecycle을 신뢰하지 않는다. materialization 검증이 완료되기 전에는 branch start, PowerShell, KB, debug, file 등 guest-dependent mutation을 허용하지 않는다.

4. **stored/live 동시 검증**  
   DB만 보고 통과시키지 않는다. VirtualBox UUID, parent/current, modified, power/session, VM 설정과 medium chain을 함께 확인한다.

5. **PowerShell 실행 경계**  
   guest marker는 제품의 branch PowerShell 실행 기능으로만 변경·조회한다. 직접 Guest Control, VirtualBox GUI 또는 별도 shell로 우회하지 않는다.

6. **canonical fixture 보호**  
   drift 주입, delete/destroy, service 오염처럼 실패 시 상태를 훼손할 수 있는 검증은 disposable clone에서 수행한다.

7. **재시도 안전성**  
   같은 operation의 재시도는 snapshot, clone, journal event 또는 receipt를 중복 생성하지 않아야 한다.

8. **증거 우선**  
   실패 후 수동 정리나 재생성 전에 stored/live 상태, operation journal, receipt와 guest 출력부터 보존한다.

9. **동시 실행 제한**  
   recipe의 `max_running_branches: 1`을 지키고 한 번에 하나의 branch VM만 실행한다.

## 4. 구현 단계별 테스트 범위

| 단계 | 핵심 검증 | 실제 VM 변경 |
|---|---|---|
| S0 | 상태, ownership, CLI와 receipt 계약 검토 | 없음 |
| S1 | schema migration, journal/receipt 불변식, 중단 후 재개 | 원칙적으로 없음 |
| S2 | stored/live tree 조회, drift 분류, reconcile 멱등성 | read-only |
| S3 | cold snapshot create, UUID bind, root/child 생성 | canonical branch 사용 |
| S4 | checkout, materialization verify, sibling 격리 | canonical branch 사용 |
| S5 | historical snapshot clone, source/target 독립성 | 별도 clone 생성 |
| S6 | leaf delete, dependency 거부, snapshot-aware destroy | disposable clone만 사용 |
| S7 | ephemeral test, return point, backup/restore drill | source 불변 |
| S8 | 전체 matrix와 fault/retry 회귀 | 승인된 fixture만 사용 |

S3 단독 검증은 root/child create까지 수행한다. parent checkout이 필요한 sibling 시나리오는 S4 통합 검증에서 완료한다.

## 5. 기준 snapshot과 sibling 격리

### 5.1 guest marker 계약

branch PowerShell 기능을 이용해 다음 상태만 guest에 기록한다. script 파일 구조와 호출 문법은 구현 시점에 결정한다.

| 기준점 | file marker | registry marker |
|---|---|---|
| `PreTest` | `baseline.txt`에 고유 `BASELINE-<timestamp>` ID, `created_at.txt` | `BaselineId`, `CreatedAt` |
| `Branch-A` | `branch.txt=Branch-A`, `Branch-A\only-here.txt` | `CurrentBranch=Branch-A`, 새 `BranchGuid` |
| `Branch-B` | `branch.txt=Branch-B`, `Branch-B\only-here.txt` | `CurrentBranch=Branch-B`, 새 `BranchGuid` |

baseline marker는 `PreTest` 생성 직전에 한 번만 만든다. 재사용 중인 fixture의 `BaselineId`를 덮어쓰지 않는다.

### 5.2 topology 생성 방향

목표 topology는 다음과 같다.

```text
PreTest
├── Branch-A
└── Branch-B
```

검증 흐름:

1. baseline marker를 만든 뒤 `PreTest`를 생성한다.
2. `Branch-A` marker를 만들고 `Branch-A` snapshot을 생성한다.
3. `PreTest`를 checkout하고 materialization을 검증한다.
4. `Branch-B` marker를 만들고 `Branch-B` snapshot을 생성한다.
5. 세 snapshot을 각각 checkout하여 file/registry 상태를 비교한다.

### 5.3 checkout 기대값

| checkout 대상 | Baseline | BranchFile | BranchAOnly | BranchBOnly | RegBranch |
|---|---:|---|---:|---:|---|
| `PreTest` | 존재 | 없음 | False | False | 없음 |
| `Branch-A` | 동일 ID | `Branch-A` | True | False | `Branch-A` |
| `Branch-B` | 동일 ID | `Branch-B` | False | True | `Branch-B` |

다음 중 하나라도 발생하면 실패다.

- sibling branch의 `only-here.txt`가 함께 보임
- file marker와 registry marker가 서로 다른 branch를 가리킴
- `PreTest` checkout 후 branch marker가 남음
- checkout target과 VirtualBox current UUID가 다름
- materialization verify 전에 guest mutation이 허용됨

## 6. 상태와 reconcile 검증

### 6.1 상태 전이

| 이벤트 | snapshot 상태 | materialization | 기대 동작 |
|---|---|---|---|
| snapshot create 성공 | `AVAILABLE` | `VERIFIED` | 기존 stable branch lifecycle 유지 |
| managed checkout 성공 | `AVAILABLE` | `PENDING` | verify/reconcile 외 guest mutation 차단 |
| snapshot clone 성공 | source bind | `PENDING` | target lifecycle을 신뢰하지 않음 |
| live verify 성공 | 유지 | `VERIFIED` | 검증된 captured lifecycle 반영 |
| identity/recipe/medium 불일치 | 유지 | `DRIFTED` | stale lifecycle 사용 금지 |
| 일시적 verify 실패 | 유지 | `PENDING` | 재시도 증거 기록 |
| matching delete 완료 | `DELETED` tombstone | 과거 기록 보존 | current materialization 불변 |
| managed UUID live 누락 | 즉시 삭제 금지 | `DRIFTED` | reconcile/recovery만 허용 |

### 6.2 reconcile 원칙

- 일반 stored 조회는 DB를 변경하지 않는다.
- live 조회는 VirtualBox와 비교만 하며 DB를 변경하지 않는다.
- reconcile만 observation과 안전 상태를 저장한다.
- foreign snapshot을 자동 adopt/delete/rename하지 않는다.
- 같은 live 상태를 연속 reconcile해도 의미 있는 상태 변경이 반복되지 않는다.
- backend 조회 실패는 기존 상태를 덮어쓰지 않고 `UNKNOWN` observation으로 남긴다.
- mutation preflight와 side effect 직전 live fingerprint가 다르면 `UNSTABLE_LIVE_STATE`로 거부한다.

## 7. operation journal과 receipt

중단 복구는 다음 경계에서 검증한다.

| 중단 지점 | 재개 후 기대값 |
|---|---|
| intent 저장 후, VirtualBox 호출 전 | side effect 없음 |
| VirtualBox 요청 후, UUID 관찰 전 | live 결과 판별, 중복 생성 없음 |
| UUID 관찰 후, DB commit 전 | 같은 UUID bind |
| DB commit 후, verify 전 | resource 재생성 없이 verify부터 재개 |
| delete/clone 완료 후, receipt 전 | before/after 증거로 terminal receipt 생성 |

자동 fault 회귀는 test build 또는 `cargo build -p winbranch-cli --features fault-injection`으로 만든 opt-in debug build에서만 `WINBRANCH_TEST_ABORT_AFTER_OPERATION_EVENT=<checkpoint>`를 사용한다. 지정 event와 heartbeat/lock transaction이 commit된 직후 process를 비정상 종료해 재개 증거를 검사하며, 일반 debug/release 제품 build에서는 이 변수를 무시한다. 실제 VirtualBox mutation fault는 canonical 원본이 아닌 승인된 disposable fixture와 state DB 소유 SID에서만 실행한다.

공통 판정:

- event sequence는 append-only이며 단조 증가한다.
- terminal receipt는 operation당 하나다.
- receipt에는 request/plan hash, before/after/change, warning, next action과 payload hash가 포함된다.
- credential, secret 또는 guest script 원문은 journal/receipt에 저장하지 않는다.
- resume/reconcile을 반복해도 side effect와 terminal receipt가 중복되지 않는다.

## 8. clone materialization 검증

historical `Branch-A` snapshot에서 별도 branch를 파생한다.

검증 항목:

- source는 logical name이 아니라 immutable snapshot UUID로 고정된다.
- clone operation이 source current와 source tree를 변경하지 않는다.
- target은 verify 전 `PENDING`, 성공 후 `VERIFIED`다.
- target의 최초 guest marker는 `Branch-A`와 일치한다.
- target에 clone 전용 file/registry marker를 추가해도 source에는 나타나지 않는다.
- linked clone은 실제 target medium chain과 source snapshot dependency가 일치한다.
- full clone은 target chain에 source medium UUID/path가 없고 guest point-in-time 상태만 일치한다.
- active linked clone이 참조하는 source snapshot의 delete는 backend 호출 전에 거부된다.

clone 독립성을 확인하기 전 source를 checkout하지 않는다. 먼저 clone 자체가 source current를 보존했음을 stored/live fingerprint로 판정한 뒤 필요한 guest 비교를 수행한다.

## 9. VirtualBox 실제 동작 인수표

| 작업 | 필수 live 증거 |
|---|---|
| branch root/child snapshot | count `+1`, parent=before current, returned UUID=current, modified=false, 새 writable leaf |
| historical checkout | subtree UUID 보존, current=target, modified=false, PoweredOff, target VM 설정과 새 active chain |
| checkout 후 sibling create | 기존 child UUID 불변, target 아래 sibling 추가 |
| non-current leaf delete | target만 제거, count `-1`, current/materialization/sibling 불변, medium merge 결과 |
| historical linked clone | source current 불변, target chain의 source snapshot 참조, 새 VM/branch identity |
| snapshot full clone | source medium UUID/path 미참조, 선택 지점 guest 상태 일치 |
| linked source delete | dependency 확인 후 VirtualBox 호출 전 거부 |
| snapshot-aware branch destroy | VM/media만 제거, instance/tree/materialization/artifact/receipt 보존 |

checkout은 VM 설정도 되돌리므로 NAT redirect, UART, controller/attachment와 active medium chain을 다시 확인한다. snapshot/full clone이 source snapshot tree 전체를 복제한다고 가정하지 않는다.

## 10. 오염 rollback 검증

분기 상태에 file/registry marker를 추가한 뒤 `PreTest`로 rollback하여 제거 여부를 확인한다. 이 검증은 sibling marker 테스트와 같은 PowerShell 실행 경계를 사용한다.

최종 수용 테스트에는 다음 dummy service marker가 포함된다.

- service: `WinBranchProbeSvc`
- registry: `DummyServiceCreated=yes`
- 기대값: 기준점 rollback 후 service와 registry 값 모두 없음

현재 branch PowerShell 정책은 `sc.exe`를 포함한 service control을 차단한다. 따라서 안전한 전용 probe 또는 제한된 실행 경로가 제공되기 전 service 항목은 `BLOCKED_BY_POWERSHELL_POLICY`로 기록한다.

- 직접 Guest Control이나 별도 shell로 우회하지 않는다.
- file/registry 오염 rollback은 선행 검증일 뿐 service 항목의 PASS를 대신하지 않는다.
- 실제 service 테스트는 실패 시 canonical branch를 오염시키지 않도록 disposable clone 내부 기준점에서 수행한다.

## 11. delete, destroy와 자원 회수

canonical base와 branch는 일반 테스트에서 회수하지 않는다. delete/destroy가 테스트 대상이면 disposable clone을 사용한다.

### snapshot delete

- 첫 release에서 허용된 non-current leaf만 대상으로 한다.
- dry-run/plan과 confirm 사이의 hash가 같아야 한다.
- current lineage, child, protection, foreign/drift 또는 clone dependency가 있으면 거부한다.
- 성공 후 live target과 medium merge 결과를 확인한다.
- DB tombstone, journal, receipt와 host artifact는 보존한다.

### branch destroy

- plan에 VM, snapshot tree, media와 dependency가 표시되어야 한다.
- project-owned VM/media만 제거한다.
- branch instance, snapshot/materialization, artifact provenance와 receipt는 보존한다.
- canonical base와 branch가 영향받지 않았음을 다시 확인한다.

### 사용자 지정 경로 backup/restore drill

- `--destination`으로 사용자가 선택한 저장 경로를 논리 failure domain으로 기록한다.
- source/destination volume ID와 `physical_volume_separation`을 함께 확인한다. 값이 `false`이면 장치 장애 격리를 PASS 근거로 사용하지 않는다.
- full clone 후 frozen config와 VDI의 크기/SHA-256을 독립 재계산한다.
- restore drill은 backup 아래 disposable full clone만 부팅하고 UART/NAT 부재, identity, 정상 종료를 확인한다.
- drill VM과 반환 snapshot이 모두 사라지고 backup topology와 canonical source fingerprint가 원복됐는지 확인한다.
- hash와 drill 증거가 모두 있는 backup만 `BACKUP_REQUIRED:<backup-id>` 보호에 연결한다.

자원 회수는 다음 경우에만 허용한다.

- delete/destroy 동작 자체를 검증할 때
- 복구 불가능한 drift/corruption의 증거를 보존한 뒤
- 저장 공간 정책상 필요한 경우
- 전체 검증 종료 후 사용자가 승인한 경우

## 12. 증거와 판정

각 테스트는 다음 최소 증거를 남긴다.

- 구현 commit과 test case ID
- project/base/branch/VM UUID
- snapshot UUID, parent/current UUID
- stored/live topology와 fingerprint
- materialization 및 branch lifecycle
- power/session/Saved/debug 상태
- attachment와 medium chain
- operation ID, journal event와 terminal receipt
- guest probe SHA-256과 출력
- expected/actual, 판정과 후속 조치

판정값은 `PASS`, `FAIL`, `BLOCKED_*`, `NOT_RUN_*` 중 하나를 사용한다.

실패 시 다음 mutation으로 진행하지 않는다. stored/live 상태와 operation 증거를 수집한 후 reconcile 또는 검증된 stale-lock recovery만 수행한다. 증거 수집 전에 marker, service, snapshot 또는 VM을 수동 삭제하지 않는다.

## 13. 완료 기준

- `PreTest`, `Branch-A`, `Branch-B`의 guest marker와 live current UUID가 일치한다.
- sibling snapshot 상태가 섞이지 않는다.
- checkout/clone 후 verify 전 guest mutation이 차단된다.
- clone source와 target을 독립적으로 변경할 수 있다.
- stored/live reconcile이 결정적이고 멱등이다.
- retry와 crash recovery가 side effect 또는 receipt를 중복 생성하지 않는다.
- dependency/protection을 위반하는 delete가 side effect 전에 거부된다.
- destroy 후에도 감사 chain이 보존된다.
- service probe가 제공된 시점에는 rollback 뒤 service 흔적이 없다.
- canonical base와 branch는 테스트 후 PoweredOff 상태로 재사용 가능하다.
