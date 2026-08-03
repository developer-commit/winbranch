# WinBranch 구현 상태

## 2026-08-03 privilege/session recovery and clean real-VM acceptance

The previous environment was classified as failed after VM control crossed
Windows token boundaries and VirtualBox reported that the session closed
before power-on. All owned branch/base media were reclaimed through WinBranch.
The project-owned host-only device was removed separately from an elevated
maintenance command; its `IProgress` completed with result code 0. The old
SQLite DB, staging, TLS material, VM directories, and diagnostic helper were
then removed while the ISO and recipes were preserved.

The repaired execution model is explicit:

- VM, media, Guest Control, UART, NIC attachment, and KDNET relay operations
  require the original Windows SID at Medium integrity.
- Windows host-only PnP device create/remove runs only through
  `host-network create/cleanup` at High integrity and never controls a VM.
- Host classic debugger process start/stop is High-integrity only and never
  initializes `VBoxBackend` or starts a VM.
- SQLite migration 10 stores execution-context claims separately from durable
  host-network ownership, allowing two-stage destructive cleanup to resume
  after VM records have been deleted.
- Localized `whoami.exe` output is decoded without assuming UTF-8; only ASCII
  SID tokens determine integrity.

Clean acceptance then created base VM `a3e53c69-232f-4ce7-bad8-1081c63802f8`,
normal medium `a2418199-04d5-4c3a-8880-ce3356a953fd`, and cold snapshot
`592ca9c0-2e5e-46d4-8af1-70d811cfd25e`. Linked clone
`6db28a76-010d-449a-9bda-bba75028842c` used differencing medium
`337ab66a-d763-4a52-a228-aa718feb80cb` with the saved base medium as its
parent/root. KB5008212 verified at build 19041 UBR 1415 after reboot. UART/BCD,
normal desktop framebuffer, file exchange, 365-driver inventory, active
VBoxGuest export, artifact collection, and stop/start/stop passed. Both VMs
were left PoweredOff and no host debugger process was launched.

## KDNET fixed-point relay (2026-08-03)

Implemented without changing the existing NIC1 NAT/agent path or the frozen
legacy UART debugger path:

- vendor-neutral hypervisor DTOs and trait methods for reading adapters and
  configuring only NIC slot 1;
- Windows-only `vbox_raw` façade support for VirtualBox host-only interface
  creation, static IPv4, DHCP, `I82540EM`, session save/unlock, and progress
  result/error checking;
- SQLite migration 8 with branch/interface/endpoint ownership, saved NIC
  snapshots, state, pinned target, packet counters, and unique endpoint gates;
- a foreground, fixed-buffer, bidirectional datagram relay with explicit target
  and uplink binds, debugger peer pinning, DHCP-range filtering, reboot quiet
  rebind, debugger-restart transient error tolerance, Ctrl+C shutdown, and
  journal checkpoints;
- `debug kdnet prepare`, `debug kdnet status`, and `debug kdnet relay` CLI
  commands plus read-only `debug kdnet connection` command rendering;
- `prepare` creates a workspace-confined `.ps1` and returns its path, size, and
  SHA-256 instead of returning script source. `debug kdnet script` recreates
  the file from the SQLite-owned NIC/relay record without requiring a VM or
  VirtualBox session. Identical content is reused; drift requires explicit
  `--overwrite-script`, with an atomic verified replacement;
- guest KDNET configuration remains exclusively in `branch powershell
  --script`; the generated script uses `$PSItem`, rejects malformed `$*.`, and
  pins NIC2 by saved MAC and PCI `/busparams`.
  The branch-script AST gate permits only the four required BCDEdit forms and
  continues to reject arbitrary BCD mutation, reboot, shell nesting, and
  dynamic command invocation. No generic agent operation or host debugger
  launch was added;
- the target-facing default is UDP 50001 while classic KD listens on UDP
  50000. This prevents an on-host debugger's exclusive wildcard listener from
  colliding with the host-only fixed-point socket. An explicit same-host,
  same-port configuration is rejected before NIC2 mutation;
- the generated KDNET key is returned only through the explicit branch
  PowerShell output. `debug kdnet connection --key/--key-file` validates its
  four base-36 groups and prints, but never runs, the `kd.exe -k net:...`
  command.

The socket contract acceptance sent real datagrams target-to-debugger and
debugger-to-target through the relay. The actual branch baseline was also read
through the raw façade: NIC1 was NAT with MAC `0800279C9568`, while NIC2 was
disabled. Attaching an existing interface to NIC2 is not elevation-gated. This
host has the `VBoxNetAdp6` driver package but no host-only PnP device instance,
so only the host-device creation path returns `NEEDS_USER_ACTION` before raw VM
mutation when the process is not elevated. A post-failure inventory confirmed
no host-only interface, no NIC2 attachment, and unchanged NIC1. Elevated
host-only creation, guest BCDEdit application through `branch powershell`, and
external debugger connection remain real acceptance items and are not reported
as completed.

기준일: 2026-08-03  
기준 명세: WinBranch 1.0 + external classic WinDbg/KD, frozen UART legacy mode,
opt-in KDNET host-only relay

## 현재 판정

Windows 10 x64 실제 ISO로 새 sealed base, cold snapshot, KB5008212 linked clone, kernel-debug UART/BCD, recovery UI 억제, mTLS streaming/cancel/journal과 stop/start/stop을 검증했다. 최종 base와 branch는 모두 `PoweredOff`, non-Saved 상태다.

Store WinDbg/WinDbgX/guest-hosted debugger 기능, Python/uv/SSH, `virtualbox_rs` 실행 의존성, 제품 `VBoxManage` 호출은 없다. Guest에는 debugger를 설치하지 않고 kernel-debug target만 구성한다.

```text
external classic WinDbg/KD
  ↕ host local named pipe
VirtualBox UART1 server
  ↕ guest COM1
branch guest Windows kernel-debug target
```

## 아키텍처와 FFI 경계

- `winbranch-orchestrator`는 vendor-neutral `winbranch-hypervisor::HypervisorBackend`와 WinBranch 소유 DTO만 사용한다.
- CLI가 `winbranch-vbox-backend` factory를 주입한다.
- `vbox_raw`, raw pointer, BSTR, SAFEARRAY와 `unsafe`는 `crates/winbranch-vbox`에만 있다.
- runtime/binding major/minor 7.2와 API 7002를 raw 호출 전에 검사한다.
- COM interface는 RAII AddRef/Release, allocator-owned output은 정확히 한 번 해제한다.
- HRESULT는 `FAILED(hr)`로 판정해 `S_FALSE`를 성공으로 처리한다.
- client/thread lifecycle은 같은 실행 thread에 고정하고 모든 `IProgress`의 completion/result/error info를 검사한다.
- ABI gate와 native façade contract test가 list/create/register/lock/save/unlock/progress/delete를 검증한다.

정상 orchestrator dependency tree에는 vbox backend, `vbox_raw`, COM type이 없다.

## SQLite와 credential

비파괴 migration v7까지 적용한다. Base/branch/ISO/task/artifact/transport/cursor/drift와 다음 평문 credential을 저장한다.

- `guest-admin/<credential-id>`: unattended와 Guest Control용 username/password
- `agent-tcp/<project>/<branch>`: mTLS 내부 추가 token

암호는 YAML, CLI argument와 command history에는 넣지 않는다. `credential show`로 사용자가 언제든 조회할 수 있다. DB가 평문 secret의 단일 상태 원천이므로 `state/winbranch.db`와 backup을 credential처럼 보호해야 한다.

## Base factory

`base create --spec` 한 명령의 정상 단계:

```text
ISO fingerprint/detect
→ Normal VDI/VM/SATA/DVD/NAT
→ IUnattended Windows + Guest Additions
→ administrator credential
→ /RL HIGHEST LocalSystem agent service bootstrap
→ whoami/groups + net session + SID S-1-5-18
→ update.policy.freeze
→ boot.recovery.suppress
→ kernel debug enable/status
→ identity/hash validation
→ normal shutdown
→ ISO detach/HDD boot
→ cold frozen-base
→ SEALED
```

Recovery/user-input 억제는 다음 live BCD 결과를 snapshot 전에 확인한다.

```text
{current} recoveryenabled No
{current} bootstatuspolicy IgnoreAllFailures
{bootmgr} displaybootmenu No
{bootmgr} timeout 0
```

WinRE를 삭제하지 않는다. Automatic Updates는 `NoAutoUpdate=1`, `wuauserv=Manual/Stopped`이며 수동 DISM/MSU servicing은 허용한다. 정상 종료 직후 VirtualBox write lock 경합은 cold `PoweredOff`를 반복 검증하면서 `LockMachine/0x80BB0007`만 최대 30초 재시도한다.

실제 base:

```text
project       winbranch-integration-windbg-v1
base          winbranch-it-windbg-v1-base
VM UUID       6a64adc5-6aab-44d9-8cc0-29a34d3e1679
medium UUID   63f65855-3e78-4238-93b5-c1acbc0b60f3
snapshot UUID e6858342-d39b-4fce-bae1-482cfa068ae0
state         SEALED / PoweredOff / non-Saved
OS            Windows 10 Pro 19041.1
Guest Additions 7.2.6
```

## Branch/KB factory

- 저장된 snapshot UUID의 snapshot machine만 `MachineState + Link`로 clone한다.
- current base state clone과 MAC 보존을 금지한다.
- source/snapshot/root/differencing medium UUID, MAC, ownership과 recipe hash를 재검증한다.
- 한 project에서 running branch 1개와 host memory admission을 강제한다.
- KB 후보는 family/release/architecture/product/title/GUID로 선택하며 첫 결과를 임의 선택하지 않는다.
- Windows 10 2004 RTM은 KB5005260 SSU를 선행 처리한다.
- download size/Catalog SHA-1/SHA-256, DISM/WUSA, reboot, HotFix/package/build/UBR를 검증한다.

실제 branch/KB:

```text
branch UUID           b5850cb0-ae01-4aa7-86f9-cbab377a3b74
differencing UUID     bfb89b4d-d0ed-4e46-9465-858c27ef4cd2
root medium UUID      63f65855-3e78-4238-93b5-c1acbc0b60f3
source snapshot UUID  e6858342-d39b-4fce-bae1-482cfa068ae0
source/clone MAC      080027A64F3B / 0800279C9568
KB                    KB5008212
MSU bytes             680,937,695
MSU SHA-256           AAAD355273276D2F3074BF72FDD63D587E287D48DE571D6FCF132F42C10CD300
result                HotFix true / UBR 1415 / reboot persisted
final state           PoweredOff / non-Saved
```

## Agent 통신

Guest Control file request/ready/event/result는 bootstrap과 독립 수리 fallback이다. 정상 데이터 plane은 branch-owned mTLS이다.

```text
host 127.0.0.1:24921
  → project-owned NAT rule
guest 49821
guest firewall remote 10.0.2.2 only
server name agent.winbranch.internal
mutual client/server certificate verification
token verifier SHA-256 in guest
```

CA/client fingerprint는 SQLite ownership에 기록한다. accepted Windows TCP socket은 listener의 nonblocking 상태를 명시적으로 해제해 rustls handshake의 WSAEWOULDBLOCK을 방지한다. TCP 장애 진단/agent self-upgrade는 TCP가 아니라 Guest Control fallback을 사용한다.

각 TCP request의 request/events/state/result를 `C:\ProgramData\WinBranch\journal\<request-id>`에 영속화한다. 연결이 끊기면 원 operation을 재전송하지 않고 마지막 sequence 이후 `control.replay`만 요청한다. journal이 없으면 중복 실행을 거부한다.

실제 cancel 인수:

```text
request  tcp-3eda3076914e4e4e87536cb41fa984ce
guest PID 5536
source   실제 680,937,695-byte KB5008212 URL
result   OPERATION_CANCELED
journal  exists=true, event_count=4, state=CANCELED
cleanup  partial file removed
```

최종 release/guest agent SHA-256:

```text
782C0D4EA361CB26DD0B54DD2B0A8C1BB77A9DA00523687A3ABAFB6554E250C3
```

guest service PID 408, LocalSystem SID `S-1-5-18`에서 실행됐고 host release binary와 guest service binary hash가 일치했다.

## Branch 파일 교환

사용자 경로는 `C:\ProgramData\WinBranch\exchange\<project>\<branch>` 아래로 고정한다. orchestrator/CLI는 host source/destination과 guest 상대경로만 사용하고, agent는 project/branch identifier에서 절대 guest root를 직접 유도한다. agent inbox/outbox/bootstrap/script/update/artifact 경로는 사용자 API에 노출하지 않는다.

- `file root`, `file put`, `file get` 구현
- 파일과 nested directory tree 지원
- `--create-dirs`는 branch exchange root 내부에만 적용
- 절대/drive/UNC/parent traversal/reserved name/trailing dot·space/reparse point 거부
- host/guest 모두 symlink/junction/reparse point 거부
- 기존 파일은 `--overwrite` 없이 거부
- upload: 임시 파일 copy → size/SHA-256 inspect → same-directory verified commit; overwrite backup/rollback
- download: 임시 host file copy → size/SHA-256 → destination backup/commit
- 실패한 upload staging은 전용 `file.exchange.abort`만 제거하며 recursive delete는 없음
- 10,000 file/directory entries, 16 GiB, depth 32 safety limit

실제 KB branch acceptance:

```text
root       C:\ProgramData\WinBranch\exchange\winbranch-integration-windbg-v1\winbranch-it-kb5008212
fixture    nested 2 files / 137 bytes
put/get    host→guest→host, both per-file SHA-256 matched
negative   .. traversal rejected; missing parent rejected without --create-dirs
overwrite  rejected without flag and staging aborted; explicit overwrite verified
```

## Driver/export/artifact 실제 회귀

동일한 새 recovery-suppressed base의 KB branch와 최신 release agent fixture에서 실행했다.

```text
inventory system drivers  365
inventory SHA-256         B464DF921276DC1DC42FE084C051C3B85E4BA468B35A87D24B7AD76A99992C6E
service                   VBoxGuest (Running)
correlated INF            oem2.inf
active SYS                VBoxGuest.sys / 290,664 bytes
active SYS SHA-256        6A5248D80AC6B9BF2CD44B1CB4EC55F121D1953D52C1908AA032A6431D5ECD66
Authenticode              Valid
export files              VBoxControl.exe, VBoxGuest.cat, vboxguest.inf, VBoxGuest.sys, VBoxTray.exe
manifest files            13
manifest SHA-256          B247458F6E2A36DE20D8841E4DB9B7A5A84E6863129C149954249973AF3517EB
manifest verification     all host file hashes matched
```

## Classic debugger와 recovery 화면

실제 상태:

```text
BCD debug           Yes
recoveryenabled     No
bootstatuspolicy    IgnoreAllFailures
UART                COM1 / 0x3F8 / IRQ4 / 115200
named pipe          \\.\pipe\winbranch-it-kb5008212-kd
host debugger state STOPPED
host PID            null
```

WinBranch는 host debugger를 자동 연결하지 않았다. 사용자가 관리자 terminal에서 외부 classic KD/WinDbg를 실행한다. UART/BCD 준비와 debugger 연결 성공은 별도 상태다.

실제 screenshot 세 장 모두 Windows 바탕화면이며 Recovery/Automatic Repair/boot menu가 없다.

- `artifacts/_diagnostics/branch-ready.png`
- `artifacts/_diagnostics/branch-debug-enabled.png`
- `artifacts/_diagnostics/branch-post-start.png`

## 검증 결과와 남은 범위

통과:

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets --offline --jobs 1
cargo clippy --workspace --all-targets --all-features --offline --jobs 1 -- -D warnings
cargo build --release --workspace --offline --jobs 1
```

- unit/contract: 71 passed, 0 failed (`--jobs 1`), including the KDNET
  bidirectional fixed-point socket acceptance
- actual: base → KB branch → debug enable → mTLS/cancel/journal → stop/start → file put/get → driver inventory/export/active SYS → full collect
- host debugger 자동 실행/연결: 수행하지 않음

아직 실제 인수가 필요한 항목:

- Windows Server 2016 Desktop Experience/Core
- 사용자 주도 elevated classic debugger session/log marker
- golden full clone/backup 운영 절차
