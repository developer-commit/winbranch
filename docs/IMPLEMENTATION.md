# WinBranch 구현 상태

기준일: 2026-08-04

## 제품 결정

현재 kernel debugging transport는 classic WinDbg/KD와 VirtualBox UART1 serial named pipe만 지원한다. Store/AppX WinDbg와 guest-hosted debugger 기능은 제거돼 있으며, KDNET·UDP relay·project-owned host-only NIC 기능도 코드, CLI, raw façade와 active SQLite schema에서 제거했다.

향후 network kernel debugging을 추가할 수 있도록 hypervisor-neutral `HypervisorBackend`와 transport별 DTO 경계는 유지한다. 현재 제품에는 network transport를 암시적으로 활성화하는 fallback이나 hidden command가 없다.

## 구현된 구성

- 전역 `--workspace`, `--state-db`, `--project`와 단일-project/cursor 자동 선택을 제공하는 간편 CLI
- 자동 선택을 금지하고 `--project`를 요구하는 `--explicit` 자동화 CLI 계약
- Rust CLI, domain, orchestrator, SQLite state/task/artifact store
- pinned `vbox_raw` 기반 Windows-only `winbranch-vbox` safe façade
- VirtualBox 7.2 runtime/binding version gate와 COM thread lifecycle 고정
- BSTR, SAFEARRAY, out array, interface pointer RAII와 `IProgress` result/error 검사
- ISO scan/register/fingerprint와 `IUnattended::detectIsoOS`
- unattended base VM provisioning, Guest Additions, LocalSystem agent, cold snapshot
- stored snapshot UUID에서만 `MachineState + Link` linked clone 생성
- branch start/normal stop/explicit force stop/screenshot
- canonical `branch destroy <branch-id> --confirm`과 기존 top-level compatibility alias
- KB search/download/install/reboot/verify와 resume 상태
- branch cursor와 제한된 PowerShell 실행
- optional mTLS agent TCP progress/cancel/replay/journal
- safe file put/get exchange root
- driver inventory/export/active binary와 artifact manifest
- classic serial debug enable/disable/status/connection/start/stop
- 항상 적용되는 recipe host memory admission과 `--safe <FREE_MIB>` invocation override

## Serial debugging 계약

`debug enable`은 guest BCD에 serial debugport 1, 115200 baud를 적용하고 UART1을 IRQ 4, I/O `0x3F8`, named-pipe server mode로 구성한다. `debug status`는 guest debug flag, UART, VM state와 host debugger process를 별도 상태로 반환한다. `debug connection`은 수동 classic debugger 명령만 출력한다.

VM/Guest Control/UART 작업은 Medium-integrity 사용자에 고정된다. `debug start/stop`만 High-integrity 관리자 경로이며 이 경로는 VirtualBox backend를 초기화하지 않는다.

## KDNET 제거 내용

- `debug kdnet ...`와 `host-network ...` CLI 제거
- orchestrator UDP relay, script generator, fixed-point 상태와 cleanup 경로 제거
- `HypervisorBackend`와 VBox backend의 host-only network/NIC2 API 제거
- `winbranch-vbox`의 `IHostNetworkInterface`, `IDHCPServer` façade 제거
- `ctrlc` relay dependency 제거
- generated KDNET script와 key resource 제거
- guest base classic-debug-tools 설치 상태 테이블 제거; classic debugger는 host 외부 도구로만 취급
- branch PowerShell의 KDNET용 BCDEdit 예외 제거; `bcdedit`는 전부 차단
- SQLite migration 11에서 과거 `base_classic_debug_tools`, `branch_kdnet_relays`, `host_network_resources` table 제거
- CLI contract test는 제거된 command가 parse되지 않음을 검증

historical table 이름은 migration 11의 `DROP TABLE IF EXISTS`와 해당 migration test에만 남아 있다. 이는 기존 DB를 안전하게 열기 위한 호환 코드이며 active 기능이 아니다.

## 리소스 정리 결과

전환 전에 WinBranch 소유 VM과 media를 제품 destroy 경로로 정리했다.

- branch `winbranch-it-kb5008212`: 16,281,762,529 bytes 회수
- branch `winbranch-it-kb5008212-remote`: 11,605,729,108 bytes 회수
- sealed base와 snapshot/VDI: 11,550,850,406 bytes 회수
- project-owned 추가 host-only adapter/DHCP: elevated cleanup 완료
- old `state`, `artifacts`, `target`: 제거 후 release를 단일 job으로 재빌드

추가 실제 인수 전에는 남아 있던 Windows 10 serial fixture도 제품 destroy 경로로 정리했다.

- branch VDI: 2,642,675,815 bytes 회수
- sealed base/snapshot VDI: 10,572,527,437 bytes 회수
- 해당 project의 state/artifact directory 제거

unrelated Kali VM과 VirtualBox 기본 host-only adapter는 보존했다. ISO와 YAML recipe도 보존했다.

## 검증 상태

- `cargo fmt --all -- --check`: 통과
- `cargo test --workspace --all-targets --offline --jobs 1`: 66 passed
- `cargo clippy --workspace --all-targets --all-features --offline --jobs 1 -- -D warnings`: 통과
- `cargo build --release --workspace --offline --jobs 1`: 통과

실제 ISO/base/branch serial 인수 결과:

- VirtualBox runtime 7.2.6, API 7002
- ISO SHA-256 `2deea81eed9cf424d9993f2e2eb75befa9cf092d840ef95739f28c2d02875411`
- detected `Windows10_64`, `10.0.19041.1`, Professional, en-US, image index 1
- base UUID `2c2ed762-89f9-4fdf-a1cf-34a7fb45e64f`
- base medium UUID `cdf2f183-25ab-4ccd-80ff-f103b1d48143`
- cold snapshot UUID `d96ba753-104f-4386-bbdd-9fea4bffe1e0`
- branch UUID `7ede211b-095c-47ee-8e2c-9fba0af7ec27`
- differencing medium UUID `6feee24f-7b13-405e-800b-10c386380962`
- linked-clone parent/root medium이 base medium과 일치
- source MAC `0800271DAB70`, clone MAC `080027F926D1`
- Guest Additions 7.2.6와 LocalSystem agent health 통과
- normal stop/start 후 branch READY와 agent readiness 유지
- UART1 enabled, server, host-pipe, IRQ 4, I/O `0x3F8`
- pipe `\\.\pipe\winbranch-it-serial-control-kd` instance 1개
- guest BCD `debug Yes`, `recoveryenabled No`, `bootstatuspolicy IgnoreAllFailures`
- host `windbg/windbgx/kd/cdb` process 0개; 관리자 debugger 연결은 시도하지 않음
- screenshot은 정상 Windows desktop이며 recovery/user-input 화면이 아님
- screenshot SHA-256 `55c3b6a8446a70854be01a189bf1d2bff370713904d7a13413f3dd91cc63b712`

이 Windows 10 serial fixture는 이후 새 Windows 11 인수를 시작하기 전에 제품 destroy 경로로 정리했다. 수동 debugger 연결은 관리자 터미널에서 사용자가 명시적으로 수행하는 계약만 유지한다.

## Windows 11 / KB5073455 실제 인수

2026-08-04에 새 ISO와 새 state DB로 다시 수행했다.

- ISO SHA-256 `9b71572820c828c7a8afea1cebf54f0a17ac5fa896d12ccb03b4e28322aba017`
- detected `Windows11_64`, `10.0.22621.1`, Professional, en-US, image index 1
- 실제 guest identity: Windows 11 Pro 22H2, build 22621, UBR 1, x64
- base UUID `436c7324-cf13-4cc0-9313-eee12a9ec56a`
- base medium UUID `c892ab69-3c12-4140-ae70-55065aa95ec4`
- cold snapshot UUID `c93a25c2-3ddd-4977-96ac-57a6c289aaa9`
- Guest Additions 7.2.6와 LocalSystem agent/elevation/update freeze/recovery suppression 검증 통과
- branch UUID `e20f5142-db02-455f-a959-233d9293019e`
- differencing medium UUID `319f825f-03f9-46e0-b39a-b861d1185037`
- source MAC `080027A5CBC3`, clone MAC `080027AB0474`
- clone parent/root medium과 stored snapshot UUID 일치, drift 0개
- `status --state-db ...` 후행 global option과 단일 project 자동 선택 실제 통과
- `status --explicit --project ...` 자동화 계약 실제 통과

KB5073455 검색은 MSCatalogLTS 2.1.0.2로 실제 Microsoft Update Catalog를 조회해 Windows 11 23H2 x64와 arm64 두 항목을 찾았다. 이 당시 selector에는 Windows 11 family case가 없어 적용 후보가 0개가 되는 결함이 있었다. 별도 `branch powershell` 진단으로 registry, CIM, DISM과 package evidence를 다시 읽은 결과 현재 guest는 `Microsoft Windows 11 Pro`, DisplayVersion `22H2`, build `22621.1`, x64이고 KB5027397/22631/23H2 package match가 0개임을 확인했다.

선택기는 이후 범용 Windows identity profile 기반으로 교체했다. Windows 10, Windows 11, 연도별 Windows Server family와 client release, build/UBR, x64/arm64/x86을 정규화하며 각 catalog candidate별 거부 사유를 `kb_state.diagnostics.evaluations`에 보존한다. Windows 11 23H2/22631 x64 fixture는 KB5073455 x64 후보 하나를 선택하고, 현재 22H2/22621 fixture는 `release mismatch: guest is 22H2, candidate is 23h2`로 거부하는 contract test를 통과했다. MSU download/install은 수행하지 않았으며 KB 적용 완료로 표시하지 않는다. 23H2 base ISO 또는 별도로 설계한 23H2 enablement prerequisite가 필요하다.

`branch identity [--branch <id>]`를 추가했다. Running branch는 LocalSystem agent의 `identity` operation을 live 조회하고 DB identity를 갱신한다. PoweredOff branch는 VM을 시작하지 않고 persisted branch/base identity를 `stored, not live`로 명시한다. 기본 출력은 Caption, release, build.UBR, edition, architecture, installation type과 consistency를 구분해 표시하며 `--json`은 원본 identity와 정규화 profile을 함께 반환한다.

release CLI로 보존 branch UUID `0021912f-bf3a-4568-b603-385fbf20d170`을 실제 조회했다. `source=live_agent`, `live=true`, VM state `Running`, Windows 11 Pro 22H2, build `22621.1`, Professional, x64, Client, consistency `CONSISTENT`가 반환됐다. registry `ProductName=Windows 10 Pro`는 Windows 11의 알려진 legacy 호환 값으로 별도 warning 처리했다. 이 검증은 VM 전원 상태를 바꾸지 않았다.

## Branch snapshot tree 구현 상태

2026-08-05 작업 트리에는 base의 단일 `frozen-base` snapshot과 분리된 branch snapshot tree가 구현돼 있다. 첫 release는 `PoweredOff`, non-Saved cold snapshot만 지원하며, VirtualBox UUID/parent/current pointer를 물리적 진실로 사용하고 SQLite에는 ownership, logical name, captured lifecycle, materialization, dependency와 감사 이력을 저장한다.

구현된 범위:

- schema v15 migration 전 SQLite backup/audit와 `integrity_check`, 명시적 transaction rollback, 실제 FK/constraint 검증
- durable `branch_instance_id`, managed snapshot tree와 tombstone, append-only materialization/verification/observation/head
- append-only operation event, transactional task checkpoint와 terminal receipt payload hash
- snapshot/clone dependency, protection reason, test run과 backup manifest 관계
- VirtualBox snapshot tree/current/modified/power/session, snapshot별 attachment와 full medium chain 조회
- normalized topology/metadata/working fingerprint와 stable double-read guard
- stored `snapshot list|tree|current|show`와 DB를 변경하지 않는 `--live` 비교
- managed snapshot create, checkout, verify, reconcile, protected leaf delete
- modified working state의 preserve snapshot 또는 fingerprint-bound explicit discard
- checkout/clone 직후 `PENDING` materialization과 start/KB/debug/agent/file/collect 등 공통 gate
- immutable snapshot 또는 visible `CLONE_ANCHOR`에서 linked/full branch clone
- linked chain depth와 source pin, full clone source medium UUID/path 독립성 검증
- clone target UART/NAT 격리, 새 VM/MAC/ownership과 `PENDING` 검증
- snapshot-aware branch destroy의 read-only plan/hash, side-effect 직전 freshness 재검증과 durable instance/snapshot/materialization/artifact/clone edge/journal/receipt 보존
- snapshot-derived ephemeral test, external result atomic commit, return-point restore/verify, disposable destroy와 quarantined-run recovery
- 별도 failure-domain backup의 full-clone export, manifest/hash 재검증과 isolated restore-drill 구현

## Branch snapshot tree 자동 검증

snapshot 구현 반영 후 기록된 release gate는 다음과 같다.

- `cargo fmt --all -- --check`: 통과
- `cargo test --workspace --all-targets`: 118 passed, 0 failed
- `cargo clippy --workspace --all-targets -- -D warnings`: 통과
- state 계층에서 migration, case-insensitive name/tombstone, append-only materialization/head, journal idempotency/receipt hash, clone dependency release, backup hash binding, test-run terminal manifest와 destroy audit 검증
- CLI에서 snapshot tree/clone/test/backup 명령 계약과 global project/state-db 배치 검증

실제 VirtualBox 7.2.6 인수 fixture:

- project `winbranch-integration-w11-23h2-kb-tests`
- base VM `ca511e40-bec9-4a9f-b831-2ed506df383b`, frozen snapshot `62409411-93ea-42b9-ae29-59bad77f22bb`
- canonical branch instance `branch-instance-bc4541dd-2939-47ab-ab39-724be00661d0`, VM `6241c8a6-986d-4421-8cd3-2b6b94591582`
- `PreTest` 아래 `Branch-A`, `Branch-B` sibling과 `Branch-B-PostClone` child UUID/parent/current 검증
- checkout 후 `PENDING` gate와 start-and-return `VERIFIED`, sibling별 file/registry marker 격리 검증
- historical `Branch-A`의 linked/full clone, source 불변, linked dependency 차단/해제와 full media 독립성 검증
- linked depth 8 허용/9 거부, managed leaf medium merge와 plan-bound branch destroy receipt 검증
- ephemeral test 성공과 의도적 실패 모두 외부 결과 확정 후 return point 복귀 및 disposable target destroy
- 최종 canonical branch는 cold `PreTest`, materialization `VERIFIED`; disposable VM과 active clone dependency는 0

현재 canonical DB는 v15 migration과 `integrity_check=ok`, FK 위반 0을 통과했다. 최종 live 감사에는 project-owned base/canonical VM만 남고 disposable VM/path, active operation·resource lock과 active clone dependency는 0이다.

## Branch snapshot tree 잔여 제한

정상 경로 구현과 위 인수 결과는 완료됐지만 snapshot feature 전체의 완료 정의는 아직 충족하지 않는다.

- snapshot create/checkout/verify/reconcile/delete/clone/backup recovery dispatcher는 journal+live/durable evidence로 commit, 안전한 재실행 또는 quarantine을 결정한다. 각 VirtualBox progress 경계의 실제 process-kill matrix는 아직 부족하다.
- reconcile의 전체 분류, matching incomplete create `RECOVERABLE` bind와 external `DRIFTED` append/dedup은 구현됐다. backend unavailable과 외부 mutation 실 VM matrix는 남아 있다.
- operational collect/driver/screenshot artifact는 branch instance/snapshot/materialization/operation별 immutable provenance namespace를 사용한다.
- checkout 후 restore가 되살린 UART/NAT와 host debugger/agent transport는 재격리하며 identity/KB/BCD/Guest Additions/LocalSystem agent readiness를 검증한다.
- managed non-current leaf delete/merge와 plan-bound destroy는 검증됐고, clone partial-target process-kill과 concurrency 전체 matrix의 실물 증거가 부족하다.
- host에 filesystem failure domain이 `C:` 하나뿐이어서 별도 volume backup과 isolated restore drill 실물 시험은 실행하지 못했다.

남은 구현 순서와 완료 조건은 `SNAPSHOT_IMPLEMENTATION_PLAN.md`를 단일 기준으로 관리한다.
