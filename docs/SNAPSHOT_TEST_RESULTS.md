# Branch snapshot implementation test results

검증 일자: 2026-08-04 (Asia/Seoul)  
기준 문서: `SNAPSHOT_IMPLEMENTATION_PLAN.md`, `SNAPSHOT_TEST_GUIDE.md`

## 1. 판정 요약

| 범위 | 판정 | 증거 요약 |
|---|---|---|
| S1 durable state/migration/journal | PASS | schema v15 자동 migration/rollback/FK/constraint와 과거 v14 실DB backup 증거 |
| S2 backend/fingerprint/reconcile | PASS | raw VirtualBox UUID/parent/current/chain 조회, stored/live `MATCHED` |
| S3 cold snapshot create | PASS | `PreTest`, `Branch-A`, `Branch-B` UUID/parent bind |
| S4 checkout/materialization/sibling isolation | PASS | checkout 후 PENDING gate, start-and-return verify, sibling marker 분리 |
| S5 historical linked/full clone | PASS | linked dependency/chain과 full source-media 독립성 확인 |
| S6 delete/destroy audit | PASS | dependency delete 차단, disposable destroy 후 edge release와 audit 보존 |
| S7 ephemeral test | PASS | 성공·실패 결과를 외부 확정한 뒤 return-point verify와 destroy |
| S7 separate-domain backup 실물 시험 | NOT_RUN_ENVIRONMENT_BLOCKED | host filesystem failure domain이 `C:` 하나뿐임 |
| S8 workspace release gate | PASS | workspace all-targets 110 tests, Clippy `-D warnings`, rustfmt, release build |
| guest service probe | BLOCKED_BY_POWERSHELL_POLICY | probe가 제품 PowerShell 정책에 의해 side effect 전에 거부됨 |

계획서가 작성될 때 최신 schema는 v12였지만 구현 시작 시 현재 프로젝트 DB가 이미 v13이었으므로, snapshot 정상 경로는 기존 migration을 덮어쓰지 않고 v14로 추가했다. 이번 신뢰성 보완도 v14를 수정하지 않고 v15 migration으로 추가했다.

## 2. fixture와 최종 불변식

| 자원 | 식별자/상태 |
|---|---|
| project | `winbranch-integration-w11-23h2-kb-tests` |
| sealed base | `winbranch-w11-22631-base`, VM `ca511e40-bec9-4a9f-b831-2ed506df383b`, `SEALED` |
| frozen base snapshot | `62409411-93ea-42b9-ae29-59bad77f22bb` |
| canonical branch | `winbranch-w11-kb5073455`, instance `branch-instance-bc4541dd-2939-47ab-ab39-724be00661d0` |
| canonical VM | `6241c8a6-986d-4421-8cd3-2b6b94591582` |
| guest | Windows 11 Pro 23H2, build `22631.6491`, x64 |
| baseline marker | `BASELINE-b9a01f6b-97f1-4e1b-be56-b130629e70c6` |
| baseline marker SHA-256 | `00EAFAA9BAB34A24FE525D0DE7440ADCA80E0438F2159651BD4CBE99C8FE01D7` |

최종 canonical live 상태는 `MATCHED`, current `PreTest`, `PoweredOff=true`, `Saved=false`, session state `Unlocked(1)`, materialization `VERIFIED`다. 테스트 전후 working fingerprint는 모두 `45c5d75aeed4765e289975669fcafb81c6996e2b4a8454d535127a877ef6deda`, topology fingerprint는 `f7fbb09da4b18923e63a8580e1dc5fb82293a4c8caf9b051bf4e09fb017e2c4a`였다.

최종 VirtualBox 등록 VM은 다음 세 개뿐이다.

- unrelated `kali-linux-2026.1-virtualbox-amd64` (`e0b26239-4e20-4e3d-bff0-e44798844d54`)
- sealed base (`ca511e40-bec9-4a9f-b831-2ed506df383b`)
- canonical branch (`6241c8a6-986d-4421-8cd3-2b6b94591582`)

disposable clone/test VM, active ephemeral branch instance와 active clone dependency는 모두 0이다. ISO registry의 Windows 11 23H2 ISO도 `READY`, size `8256266240`, SHA-256 `ef1ba55d6fc897743749167f5aedde670fc1057fc7bd0565b7467f26e6202aad`로 보존됐다.

## 3. migration과 자동 테스트

기존 실 VM fixture DB의 v14 migration backup:

- 파일: `state/winbranch.pre-v14-20260804T044319.818Z.sqlite3`
- 크기: `172032` bytes
- SHA-256: `2DF1430DF225EDEEDF6BBBBCC68706E7598D646CC70D04288EAEA59E6184A96E`
- migration 후 DB: user version 14, `integrity_check=ok`, `foreign_key_check=0`

이번 v15 자동 migration 검증:

- v14 파일 DB를 임시 fixture로 생성하고 `pre-v15-<timestamp>.sqlite3` backup 생성 확인
- backup `integrity_check=ok`, 원본 version/path/SHA-256의 `schema_migration_audits` 기록 확인
- branch/artifact table rebuild의 5개 실패 주입 경계에서 transaction rollback 확인
- materialized branch의 instance/source snapshot 제약, 실제 FK, artifact immutable namespace와 branch ID 재사용 확인
- legacy artifact를 UUID 추정 없이 `legacy_unscoped=true`로 보존

release gate:

- `cargo fmt --all -- --check`: PASS
- `cargo test --workspace --all-targets`: PASS, 110 passed, 0 failed
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS
- `cargo build --release --workspace`: PASS
- snapshot 관련 직접 집계: state 20, orchestrator 51, CLI 15 tests PASS

자동 테스트는 append-only materialization/head, snapshot 이름/parent/tombstone, journal idempotency와 receipt hash, linked dependency release, backup manifest/restore-drill hash binding, test-run terminal manifest를 포함한다.

## 4. 실제 snapshot topology와 sibling 격리

| snapshot | UUID | parent |
|---|---|---|
| `PreTest` | `4a928491-26f7-4517-9620-6c8b38fcd12e` | root |
| `Branch-A` | `cc55c30b-2de8-443a-847b-ed0077eca7e7` | `PreTest` |
| `Branch-B` | `0cf50fcd-e60a-4375-8a2d-8d8b496ff633` | `PreTest` |
| `Branch-B-PostClone` | `a399dd21-3cba-432e-af4c-50c0263f4bb7` | `Branch-B` |

`PreTest`에는 baseline만 있었고 A/B marker가 없었다. `Branch-A`에는 A file/registry marker만, `Branch-B`에는 B marker만 존재했다. root checkout 후 sibling을 생성해도 기존 child UUID와 parent 관계가 유지됐다.

초기 probe script가 registry key에 `New-Item -Force`를 사용해 baseline value를 지우는 결함을 발견했다. script를 key가 없을 때만 만들고 baseline file에서 value를 복구하도록 수정했다. 수정 전 생성된 immutable A/B snapshot의 과거 registry baseline 값은 null일 수 있지만 file marker, sibling 전용 marker와 `RegBranch` 분리는 모두 통과했다.

## 5. historical clone, dependency와 destroy

linked clone:

- target: `snapshot-clone-branch-a-linked`
- VM: `f3ae991d-fcb4-4e00-906a-c6c71b906bcd`
- target leaf `0179b5...`가 Branch-A medium `84d34dbe...`를 참조
- clone 직후 PENDING gate가 일반 start를 차단
- start-and-return verify 후 Branch-A marker 확인
- clone-only marker를 source Branch-B에서 관찰할 수 없어 source/target 독립성 PASS
- active edge 동안 Branch-A delete dry-run이 backend 호출 전 차단
- target destroy 후 `823329460` bytes 회수, durable instance 보존, edge release

full clone:

- target: `snapshot-clone-branch-a-full`
- VM: `cd565678-7ac3-4079-9f70-8a147efa7926`
- independent VDI UUID `2c45a357-be78-4148-be93-cb41a68ab033`
- target chain에서 source medium UUID/path가 발견되지 않음
- Branch-A guest marker 확인 후 destroy, `26862275916` bytes 회수

두 target 모두 VM/media 삭제 후 durable branch instance, materialization, snapshot/audit/receipt가 남고 active dependency는 해제됐다.

## 6. ephemeral test, failure와 recovery

성공 run:

- operation: `op-bff5425fad2540e4918ad9027d46a8f8`
- test run: `snapshot-test-run-28b86d7a-9f2e-41c9-a4e9-b1f3f3fa1884`
- return snapshot: `9e579c00-f023-4756-894f-2e63fa06635e`
- 결과 SHA-256: `C4CF58C69D40CFA78DD5AD78F982E0B14FD43507B0A23CF8FF04BE7F32FD1B07`
- terminal: `SUCCEEDED`
- result commit → return-point restore/identity verify → disposable destroy 순서 PASS

의도적 실패 run:

- operation: `op-a49843c44ce4409b9c06874509d225f2`
- test run: `snapshot-test-run-87f0a5c0-9e7f-495d-877c-855a41d6963e`
- return snapshot: `e18aa1b3-a2bb-4fd5-b979-3cc4a17b6ca7`
- 결과 SHA-256: `39A4CF86CE7F1E9C64F2E4211DB0098EA267888474D7DA857F260FD6E3947387`
- terminal: `TEST_FAILED`, receipt outcome `FAILED`
- CLI는 실패로 종료했지만 외부 결과, revert verify와 disposable destroy는 모두 완료

실물 시험에서 두 복구 지점도 검증했다.

1. 정상 종료 직후 VirtualBox session lock이 남아 return-point 생성이 거부됐다. 두 번 연속 `SessionState=Unlocked`를 확인하는 wait gate를 추가했다.
2. revert verify가 clean verify와 같은 event idempotency key를 사용해 `REVERT_REQUIRED`가 됐다. materialization ID를 key에 포함해 수정했다.

두 실패 target은 stored/live 증거를 확인한 후 제품 `snapshot verify`/`branch destroy` 경로로 회수했다. `snapshot test-recover`는 target durable instance의 `DESTROYED`, destroy operation/time을 확인한 경우에만 과거 run을 `TEST_FAILED`로 종결하고 별도 recovery receipt를 생성했다. 최종 비종결 test run은 0이다.

## 7. backup 판정

구현과 자동 검증은 다음을 통과했다.

- source와 destination failure domain 비교
- 다른 volume에 public full-clone API로 export
- frozen config와 VDI payload manifest/hash
- re-hash verification
- UART/NAT redirect가 없는 isolated restore-drill boot와 정상 종료
- source 전후 fingerprint 불변 확인
- hash verify와 restore-drill evidence가 모두 있는 backup만 `BACKUP_REQUIRED` protection에 연결

현재 host의 filesystem drive는 `C:` 하나뿐이므로 별도 failure domain을 요구하는 실제 backup 생성과 restore drill은 `NOT_RUN_ENVIRONMENT_BLOCKED`다. 같은 `C:` 경로를 backup으로 가장하지 않았다. 실제 별도 volume이 제공되면 다음 두 명령을 release acceptance에서 추가 실행해야 한다.

```powershell
winbranch snapshot backup create PreTest --branch winbranch-w11-kb5073455 `
  --destination D:\winbranch-backups --project winbranch-integration-w11-23h2-kb-tests
winbranch snapshot backup verify <backup-id> --restore-drill `
  --project winbranch-integration-w11-23h2-kb-tests
```

## 8. v15 신뢰성 보완 회귀 결과

이번 실행에서는 다음 코드 경로를 추가하고 자동 회귀했다.

- snapshot create/checkout/verify/reconcile/delete/clone/backup의 `operation resume` dispatcher
- marker와 incomplete intent가 일치하는 create의 동일 UUID recovery bind
- restore-observed checkout의 transport 재격리와 `PENDING` materialization 복구
- delete-observed/live-absence/fingerprint 일치 시에만 tombstone하는 복구
- durable 증거가 없는 partial clone/verify/backup의 반복 side effect 방지와 terminal quarantine
- checkout 직후 UART/NAT 재격리, host debugger/agent transport 비활성화, cold 구조/transport 검증
- append-only sticky `DRIFTED` evidence와 stale `VERIFIED` 재승격 차단
- instance/materialization/operation별 immutable artifact namespace

이번 회귀는 코드·임시 SQLite fixture 기준이다. canonical VirtualBox fixture를 v15로 migration하거나 mutation하지 않았으므로, 기존 섹션의 실 VM v14 topology 증거는 역사적 인수 결과로 유지한다. recoverable process-kill 전체 단계, non-current leaf delete/merge, chain depth 8/9와 별도 volume backup은 잔여 release matrix다.

## 9. 최종 판정

기존 정상 경로 실 VM 인수와 이번 v15 신뢰성 코드 회귀는 PASS다. canonical base/branch, unrelated VM와 ISO는 기존 인수 종료 시 보존됐고 canonical branch는 cold `PreTest`였다. 다만 이번 빌드의 전체 완료 정의에는 recoverable process-kill 실물 matrix, managed leaf delete/merge, linked depth 8/9, captured KB/debug 대조와 별도 volume backup 인수가 남아 있다.
