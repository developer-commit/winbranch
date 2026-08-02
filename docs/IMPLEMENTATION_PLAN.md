# WinBranch 구현 계획과 진행 판정

업데이트: 2026-08-03

이 계획은 WinBranch 명세 1.0을 유지하되 다음 제품 결정을 우선합니다.

- debugger는 외부 classic WinDbg/KD + VirtualBox UART named pipe만 지원
- Store WinDbg/WinDbgX/guest-hosted remote mode 제거
- Guest는 kernel debug target이며 debugger binary를 설치하지 않음
- Guest Control file protocol은 bootstrap/fallback
- branch agent 정상 제어는 host-loopback TCP streaming으로 점진 전환
- Python/SSH/`virtualbox_rs`/제품 `VBoxManage` 없음
- 한 번에 project branch VM 하나, CPU≤4/RAM≤4096MB/disk=32GB

## M0 Foundation — 완료

- [x] project-owned `VBoxBackend`와 DTO
- [x] `winbranch-vbox`에 raw/unsafe/COM lifetime 격리
- [x] pinned `vbox_raw` 7.2/API 7002
- [x] runtime/binding version gate
- [x] BSTR/SAFEARRAY/out array allocator ownership
- [x] interface pointer RAII AddRef/Release
- [x] HRESULT `FAILED` semantics (`S_FALSE` success)
- [x] same-thread initialize/uninitialize
- [x] `IProgress` result/error inspection
- [x] ABI create/register/lock/save/unlock/progress/delete gate
- [x] native façade contract tests
- [x] SQLite non-destructive migrations, lease/task/artifact/drift
- [x] `virtualbox_rs` dependency removal and attribution preservation

## M1 Base Factory — 구현 완료, 정책 재인수 1건 남음

- [x] ISO scan/register/detect/fingerprint/SQLite drift
- [x] unattended VM/VDI/controller/DVD/NAT/boot configuration
- [x] administrator credential in Windows Credential Manager
- [x] Guest Additions unattended install
- [x] fixed `/RL HIGHEST` LocalSystem bootstrap task
- [x] Rust agent service install/self-upgrade
- [x] `whoami /groups` + `net session` + SID elevation gate
- [x] `NoAutoUpdate=1`, `wuauserv Manual/Stopped` policy implementation
- [x] base BCD kernel debug enable/status before sealing
- [x] normal shutdown and cold `frozen-base`
- [x] sealed ownership/UUID/medium/snapshot metadata
- [ ] 새 versioned base에서 수정된 update policy를 snapshot 내부까지 실제 재검증

현재 base를 수정하지 않고 보존한다. 정책 재인수는 새 base ID/VM/snapshot으로 수행한다.

## M2 Branch Factory — 실제 검증 완료

- [x] stored snapshot UUID-only source
- [x] `MachineState + Link`, no MAC preserve
- [x] differencing/root ancestry verification
- [x] ownership marker and destructive drift refusal
- [x] one-running-branch and host memory admission
- [x] cursor/status/resume
- [x] reboot persistence marker
- [x] actual KB5008212 branch READY/Running

## M3 Patch Automation — 핵심 실제 검증 완료

- [x] MSCatalogLTS exact version and environment checks
- [x] deterministic KB candidate filtering
- [x] SSU prerequisite selection/install
- [x] HTTPS host allowlist
- [x] resumable MSU download implementation
- [x] live phase/stdout events
- [x] size/Catalog SHA-1/SHA-256 verification
- [x] DISM/WUSA exit and reboot handling
- [x] HotFix/package/build/UBR post-verification
- [x] already-installed idempotent reuse
- [x] actual KB5005260 + KB5008212 result
- [ ] uninstalled large MSU의 bytes/total/percent end-to-end acceptance
- [ ] live download 중 active/cancel end-to-end acceptance

## M4 Analysis — 부분 완료

### Classic debugger

- [x] Store/WinDbgX remote code/resource removal
- [x] base kernel debug inheritance
- [x] UART1 0x3F8/IRQ4/server named pipe
- [x] guest BCD on/off/status
- [x] `debug connection` output and opt-in credential reveal
- [x] host debugger process 0 acceptance evidence
- [x] legacy command regression tests
- [ ] user-run elevated classic WinDbg connection and actual log marker acceptance

### Agent communication

- [x] branch-owned loopback NAT and guest firewall rule
- [x] token secret in Credential Manager, verifier in guest
- [x] request/result/event frames over one connection
- [x] branch PowerShell live stdout/stderr streaming
- [x] fixed timeout and PID registry
- [x] priority health/status/active/cancel during long operation
- [x] agent busy rejection
- [x] safe normal-shutdown NAT enable sequence
- [x] safe normal-shutdown NAT disable implementation
- [ ] mTLS or Windows-authenticated encryption
- [ ] reconnect/replay and persistent job journal
- [ ] bounded event buffering/back-pressure/sequence acknowledgement

### Drivers/artifacts

- [x] inventory/export/active binary implementation
- [x] Authenticode/SHA-256/provenance manifest implementation
- [ ] latest agent hash로 actual inventory/export/collect regression

## M5 Operational — 진행 중

- [x] checkpoint resume and idempotent resource reuse
- [x] no implicit VM/snapshot/branch deletion
- [x] credential references only in SQLite
- [x] resource caps and one-running-branch guard
- [x] project ownership on NAT/firewall/artifacts
- [x] actual base/branch retained for inspection
- [ ] Store legacy DB table cleanup policy 결정
- [ ] long-lived staging retention/garbage-collection command
- [ ] Server 2016 Desktop Experience/Core acceptance
- [ ] golden full-clone/backup operator procedure validation

## 다음 실행 순서

다음 실제 VM 작업도 메모리 보호를 위해 직렬로 수행합니다.

1. 현재 branch를 제품 `branch stop`으로 정상 종료
2. 새 base recipe ID로 unattended provisioning
3. `update.policy.freeze`, BCD debug, privilege evidence를 snapshot 전 저장
4. cold snapshot/UUID/medium ancestry 검증
5. 새 control branch 하나만 생성·부팅
6. TCP transport enable 및 streaming/cancel smoke
7. 미설치 테스트 KB를 선택해 download bytes/percent와 cancel/retry 검증
8. driver inventory와 최소 active SYS export/manifest 검증
9. branch UART/BCD 준비 후 VM Running 상태 유지
10. 사용자가 elevated classic WinDbg를 수동 연결하고 marker 확인

실행 중 host available memory가 recipe의 `memory_mb + min_host_free_after_start_mb`보다 작으면 `ENVIRONMENT_BLOCKED`로 중단합니다. VM/VDI를 암묵적으로 재생성하지 않으며 실패한 새 resource는 ownership과 실패 판정이 명확할 때만 명시적으로 cleanup합니다.

## 완료 판정 규칙

- unit/contract 성공은 실제 VM 성공으로 대체하지 않음
- PID/listen/UART 존재만으로 debugger `CONNECTED`를 기록하지 않음
- download 구현만으로 byte-progress actual acceptance를 표시하지 않음
- cancel code만으로 live process-tree cancellation 성공을 표시하지 않음
- 환경/권한 차단은 구현 실패와 분리해 기록
- 최종 VM은 사용자가 요청한 경우 Running으로 남기고 안전 종료 명령을 별도 제공
