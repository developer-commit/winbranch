# WinBranch 구현 계획

기준 방향: classic serial named pipe only. Network kernel debugging은 후속 milestone이다.

## 현재 작업

- [x] CLI global option 위치 혼선 제거 (`workspace`, `state-db`, `project`)
- [x] 단일 project/cursor 자동 선택 간편 모드 구현
- [x] `--explicit --project` 자동화 호출 계약 구현
- [x] CLI/state contract test와 README 명령 UX 갱신
- [x] 기존 WinBranch VM/VDI/state/artifact/build resource ownership 확인 및 정리
- [x] KDNET/UDP relay/host-only network CLI와 orchestrator 제거
- [x] hypervisor trait, VBox backend와 raw façade의 host-only API 제거
- [x] SQLite migration 11로 과거 network transport state 제거
- [x] branch PowerShell BCDEdit 예외 제거
- [x] classic serial 중심으로 CLI help와 README 재작성
- [x] clean target 단일-job `cargo check` 통과
- [x] 단일-job 전체 test/clippy/release build 통과
- [x] 보존 ISO로 새 base provisioning 및 sealed cold snapshot 생성
- [x] snapshot에서 단일 control branch linked clone 생성
- [x] serial enable/status/connection과 BCD/UART/pipe 검증
- [ ] driver inventory/artifact smoke 검증
- [x] 실제 결과와 UUID를 `IMPLEMENTATION.md`에 기록
- [x] 새 Windows 11 22621.1 ISO로 base provisioning과 cold snapshot 재검증
- [x] KB5073455 catalog 검색과 release/architecture 결정적 필터 실제 검증
- [x] Windows 10/11/Server 공통 identity profile과 후보별 KB 거부 diagnostics 구현
- [x] Windows 11 23H2/x64 선택, 22H2↔23H2 거부, ARM64 분리 contract test
- [x] live/stored 출처를 구분하는 `branch identity` Windows 버전 조회 CLI 구현
- [x] 실제 Running Windows 11 branch에서 live identity 22H2/22621.1 조회 검증
- [ ] 새 release build를 포함한 실제 catalog selection 재실행 및 SQLite diagnostics 인수
- [ ] Windows 11 23H2 base 또는 승인된 enablement prerequisite로 KB5073455 설치·reboot·verify 완료

## Branch snapshot tree 진행 현황

완료된 구현과 인수 결과의 상세 기록은 `IMPLEMENTATION.md`와 `SNAPSHOT_TEST_RESULTS.md`에 둔다. 아래 항목은 코드와 저장된 실VM 증거가 확인된 범위만 완료로 표시한다. 남은 신뢰성·복구·release 작업의 단일 계획은 `SNAPSHOT_IMPLEMENTATION_PLAN.md`다.

- [x] schema v15 migration backup/audit, transaction rollback과 integrity/FK/constraint 검증
- [x] durable branch instance, managed snapshot, append-only materialization/head/verification/observation schema
- [x] append-only operation event와 terminal receipt/hash 저장
- [x] VirtualBox snapshot tree/current/modified/attachment/medium-chain 조회와 세 fingerprint
- [x] stored snapshot 조회와 read-only `--live` 비교 CLI
- [x] PoweredOff/non-Saved managed snapshot create와 marker/UUID bind/postcondition 검증
- [x] checkout preserve/explicit-discard plan, `PENDING` materialization과 공통 guest-operation gate
- [x] start-and-return materialization verify와 captured stable lifecycle 반영
- [x] snapshot 및 visible working anchor 기반 linked/full branch clone
- [x] linked source dependency와 full-clone source-media 독립성 검증
- [x] managed non-current leaf delete 안전검사와 snapshot-aware branch destroy 감사 보존 경로
- [x] snapshot-derived ephemeral test, external result commit, return-point revert와 recovery 경로
- [x] user-selected-path failure-domain backup create/verify/restore-drill 코드와 자동 계약 검증
- [x] 실제 `PreTest -> Branch-A|Branch-B` sibling tree, historical linked/full clone과 disposable destroy 인수
- [x] snapshot 작업 반영 후 workspace all-targets 133 tests(debug/release), rustfmt, Clippy `-D warnings`, release build 기록
- [x] snapshot recovery dispatcher, reconcile create `RECOVERABLE`, immutable artifact provenance 구현
- [x] 자동 journal fault/process-abort, reconcile backend failure/repeat, stable-read/tree-limit/output-secret matrix 완료
- [x] 실제 VirtualBox process-kill, 외부 mutation과 resource 안정성 release matrix 완료
- [x] 사용자 지정 경로에서 backup create/hash verify/isolated restore drill 실물 인수와 물리 volume 분리 여부 기록

## 실제 VM 인수 순서

1. host memory와 실행 중 VM을 확인하고 한 VM만 허용한다.
2. ISO path/size/SHA-256와 `detectIsoOS` 저장값을 검증한다.
3. CPU 4, RAM 4096 MiB, disk 32 GiB 상한으로 base를 생성한다.
4. Guest Additions, LocalSystem agent와 elevated command verification을 확인한다.
5. recovery prompt suppression, update freeze와 serial BCD 설정을 검증한다.
6. 정상 종료 후 PoweredOff/non-Saved에서 `frozen-base` snapshot을 만든다.
7. stored snapshot UUID에서 control linked clone을 만든다.
8. branch start/stop/start persistence를 확인한다.
9. `debug enable` 후 BCD serial settings, UART1과 named pipe를 확인한다.
10. host classic debugger process가 0개인 상태에서 `debug connection` 출력을 기록한다. 관리자 debugger 연결은 별도 명시적 단계로만 수행한다.
11. screenshot, driver inventory와 artifact manifest hash를 확인한다.

## 후속 transport 확장 원칙

Network kernel debugging을 다시 검토할 때는 현재 serial command와 state를 변경하지 않는다. 독립 capability/transport interface, 별도 ownership model, security review와 real-VM acceptance를 먼저 정의한다. NIC1 orchestration network와 agent mTLS TCP transport는 kernel debugging network로 재사용하거나 혼동하지 않는다.
