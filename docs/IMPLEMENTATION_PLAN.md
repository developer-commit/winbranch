# WinBranch 구현 계획과 진행 판정

## Privilege boundary recovery (completed 2026-08-03)

- [x] Reject all VM/Guest Control commands outside the recorded user SID and
  Medium integrity before raw VirtualBox initialization.
- [x] Move Windows host-only PnP device create/remove to explicit elevated
  `host-network create/cleanup` commands that never control a VM.
- [x] Keep host debugger process start/stop elevated and prove that path never
  initializes `VBoxBackend` or starts a VM.
- [x] Add SQLite migration 10 for independent host execution contexts and
  host-network ownership/pending cleanup.
- [x] Make branch destroy idempotent for Aborted and already-unregistered VMs;
  delete VM/media first, then require the separate admin device cleanup.
- [x] Handle non-UTF-8 localized `whoami.exe` output using SID-only parsing.
- [x] Reclaim failed branch/base/VDI/host-only resources and old runtime state.
- [x] Rebuild with `--jobs 1`; pass unit/contract tests and clippy warnings as
  errors.
- [x] Recreate a 4 CPU/4096 MiB/32 GiB base with `--safe 2048`, seal one cold
  snapshot, create one KB5008212 linked clone, and verify reboot persistence.
- [x] Complete stop/start/stop, legacy UART/BCD, screenshot, driver
  inventory/export, file round-trip, and artifact acceptance without starting
  a host debugger.

## KDNET fixed-point relay

- [x] Preserve NIC1 NAT/agent transport and legacy UART commands unchanged.
- [x] Add hypervisor-neutral NIC/host-only DTOs and backend contracts.
- [x] Keep all `vbox_raw`, COM pointers, and `unsafe` inside `winbranch-vbox`.
- [x] Configure only powered-off branch NIC2 as host-only `I82540EM`.
- [x] Persist project ownership, endpoint uniqueness, adapter snapshots, and
  relay runtime counters in SQLite migration 8.
- [x] Implement an explicit-bind, peer-pinned, bidirectional foreground
  datagram relay as the guest-visible fixed point.
- [x] Keep guest configuration exclusively in `branch powershell --script` and
  use Microsoft's manual BCDEdit flow with explicit NIC2 PCI `/busparams` and
  a narrow AST-validated BCDEdit subset.
- [x] Add CLI prepare/status/relay/connection, key validation, same-host port
  collision prevention, recovery checks, and socket contract tests.
- [x] Generate a workspace-confined, SHA-256-verified KDNET `.ps1` directly;
  add DB-backed `debug kdnet script` regeneration, explicit drift overwrite,
  and malformed `$*.` rejection instead of returning script source in JSON.
- [x] Verify non-elevated host creation fails before mutation and leaves no
  interface or NIC attachment.
- [ ] Run elevated VirtualBox host-only creation and NIC1 invariance acceptance.
- [ ] Run guest BCDEdit configuration through `branch powershell`, relay
  persistence/reboot, and user-driven external
  classic debugger acceptance. WinBranch must not launch the debugger.

업데이트: 2026-08-03

## 결정된 제품 방향

- external classic WinDbg/KD를 사용하며 VirtualBox UART named pipe legacy
  mode와 별도 opt-in KDNET host-only relay를 지원
- Store WinDbg/WinDbgX/guest-hosted debugger 제거
- guest는 kernel-debug target이며 debugger binary를 설치하지 않음
- Guest Control은 bootstrap/수리 fallback, branch 정상 제어는 mTLS
- credential과 agent token은 SQLite 평문 상태 원천
- orchestrator는 vendor-neutral hypervisor trait/DTO만 사용
- Python/uv/SSH/`virtualbox_rs`/제품 `VBoxManage` 없음
- branch VM 동시 실행 1개, CPU≤4, RAM≤4096MB, disk=32GB

## M0 Foundation — 완료

- [x] `winbranch-hypervisor::HypervisorBackend`와 project-owned DTO
- [x] CLI factory injection과 VirtualBox adapter 격리
- [x] `winbranch-vbox`에 raw/unsafe/COM ownership 격리
- [x] pinned `vbox_raw` 7.2/API 7002와 runtime gate
- [x] RAII/BSTR/SAFEARRAY/HRESULT/IProgress/thread lifecycle
- [x] ABI/contract gates
- [x] SQLite migration v7, cursor/task/artifact/drift/plaintext credential
- [x] `virtualbox_rs` dependency 제거와 BSD-3-Clause 고지 보존

## M1 Base Factory — 실제 완료

- [x] ISO fingerprint/detect metadata와 drift
- [x] unattended VM/Normal VDI/controller/DVD/NAT/boot
- [x] strong administrator credential SQLite 보존/조회
- [x] Guest Additions와 fixed LocalSystem bootstrap
- [x] `whoami /groups`, `net session`, SID elevation gate
- [x] update policy freeze와 수동 servicing 허용
- [x] Recovery/boot UI suppression을 Setup과 agent에서 검증
- [x] base kernel debug enable/status
- [x] 정상 종료 후 ISO detach/HDD boot/cold snapshot
- [x] 종료 직후 transient VirtualBox lock의 제한된 재시도
- [x] 새 versioned base 실제 ISO 재생성 및 screenshot 기반 branch boot 검증

## M2 Branch Factory — 실제 완료

- [x] stored snapshot UUID-only linked clone
- [x] differencing/root ancestry와 새 MAC
- [x] ownership/drift/one-running/memory guard
- [x] cursor/status/resume/safe destroy
- [x] safe stop/start/force-stop와 screenshot CLI
- [x] actual stop → start → stop

## M3 Patch Automation — 실제 완료

- [x] MSCatalogLTS 2.1.0.2와 deterministic filtering
- [x] KB5005260 SSU prerequisite
- [x] resumable byte/percent streaming
- [x] size/Catalog SHA-1/SHA-256
- [x] DISM/WUSA/reboot/HotFix/package/build/UBR
- [x] KB5008212 680,937,695-byte 실제 install/reboot
- [x] 재부팅 및 explicit stop/start 후 KB/UBR persistence

## M4 Analysis/Agent — 핵심 완료

### Classic debugger

- [x] Store/WinDbgX code/resource 제거
- [x] base BCD kernel-debug inheritance
- [x] UART1 0x3F8/IRQ4/115200/server named pipe
- [x] BCD on/off/status와 connection info
- [x] Recovery UI 없는 실제 screenshots
- [x] host debugger 자동 실행/권한 우회 없음
- [ ] 사용자 주도 elevated external debugger session/log marker 회귀

### Agent transport

- [x] branch-owned loopback NAT/firewall
- [x] mutual TLS, certificate fingerprints와 token verifier
- [x] 실시간 stdout/stderr/sequence
- [x] reconnect without resend + replay
- [x] persistent request/event/state/result journal
- [x] active/cancel와 exact process tree
- [x] 실제 680MB download 중 cancel
- [x] journal query와 final `CANCELED`
- [x] TCP 독립 Guest Control diagnostics/repair plane
- [x] Windows accepted socket blocking-mode fix

### Drivers/artifacts

- [x] inventory/export/active binary 구현
- [x] Authenticode/SHA-256/provenance manifest 구현
- [x] 새 base/agent fixture에서 actual driver/export/collect 회귀
- [x] `VBoxGuest` running service → `oem2.inf` → active SYS/export package 실제 검증
- [x] 13-file artifact manifest의 host SHA-256 전체 재검증

### Branch file exchange

- [x] project/branch-owned 고정 exchange root와 상대경로-only CLI
- [x] file/nested directory host→guest 및 guest→host
- [x] 명시적 `--create-dirs`/`--overwrite` 정책
- [x] absolute/traversal/reserved/reparse/symlink 거부
- [x] staged upload hash verification, commit/abort, overwrite rollback
- [x] staged download hash verification와 destination commit
- [x] 실제 nested roundtrip 및 negative gate 인수

## M5 Operational — 진행 중

- [x] checkpoint resume/idempotency/no implicit delete
- [x] UUID/config drift의 비파괴 중단
- [x] resource caps와 메모리 admission
- [x] project-owned destructive checks
- [x] README 전체 CLI와 실제 acceptance 기록
- [x] 정식 release build와 실VM agent hash 일치
- [ ] Server 2016 Desktop Experience acceptance
- [ ] Server 2016 Core acceptance
- [ ] staging/journal retention 및 명시적 garbage collection
- [ ] golden full-clone/backup operator procedure

## 다음 실제 실행 순서

1. 현재 검증된 KB branch를 정상 종료해 보존한다.
2. Windows Server 2016 Desktop Experience용 새 project/base를 한 번에 하나 생성한다.
3. Desktop Experience가 끝난 뒤 별도 Server Core project를 실행한다.
4. 각 Server fixture에서 recovery suppression, stop/start, file exchange와 artifact provenance를 반복한다.
5. 외부 debugger 연결은 사용자가 명시적으로 elevated terminal에서 수행하고 WinBranch는 상태/log만 수집한다.

모든 실제 VM 작업은 `memory_mb + min_host_free_after_start_mb` admission과 `max_running_branches=1`을 유지한다. 실패 자원은 ownership/UUID/실패 판정을 확인한 뒤 사용자가 명시적으로 destroy할 때만 제거한다.

## 완료 판정 규칙

- unit/contract 결과를 실제 VM 성공으로 표시하지 않는다.
- UART/PID/listen만으로 debugger `CONNECTED`를 기록하지 않는다.
- 다운로드 구현만으로 progress/cancel acceptance를 표시하지 않는다.
- cancel API 성공만으로 끝내지 않고 원 작업 결과와 persistent journal을 확인한다.
- Recovery 억제는 BCD 값과 실제 screenshot을 함께 확인한다.
- 환경/권한 차단은 구현 실패와 분리한다.
