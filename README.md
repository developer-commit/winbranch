# WinBranch

## Windows host 권한 경계

WinBranch는 VirtualBox VM 제어와 Windows host 장치 관리를 같은 프로세스에서
섞지 않습니다. 서로 다른 integrity level에서 `VBoxSVC.exe`가 중복 실행되면
VM session과 hardening log 소유권이 갈라질 수 있기 때문입니다. 현재 token과
명령 경계는 다음 명령으로 확인합니다.

```powershell
& .\target\release\winbranch.exe privilege status
```

| 실행 위치 | 허용 작업 | 금지 작업 |
|---|---|---|
| 일반 PowerShell, Medium integrity | ISO scan/detect, base/branch create·resume·start·stop·destroy, Guest Control, agent, UART, screenshot, driver/file/artifact, `debug enable/disable/status`, `debug kdnet prepare/status/relay` | host network PnP 장치 생성·삭제, host debugger process 시작·종료 |
| 관리자 PowerShell, High integrity | `host-network create/cleanup`, `debug start/stop`, 사용자가 직접 실행하는 외부 classic KD/WinDbg | base/branch/Guest Control/NIC/UART 등 VM 제어 |

`virtualbox-control`은 SQLite migration 10에서 최초 사용자의 SID와 Medium
integrity에 고정됩니다. 다른 사용자나 관리자 token으로 같은 DB의 VM 제어를
시도하면 raw API 초기화 전에 `EXECUTION_CONTEXT_MISMATCH` 또는
`PRIVILEGE_MISMATCH`로 거부됩니다. `whoami.exe`의 localized Windows code page는
owned lossy string으로 변환한 뒤 ASCII SID만 파싱하므로 한국어 Windows에서도
동작합니다.

Windows host-only PnP 장치 lifecycle은 다음처럼 별도 단계입니다. 관리자 경로는
VM을 시작·중지·설정하지 않습니다.

```powershell
# 1. 일반 PowerShell: branch를 먼저 cold stop
& $wb branch stop --project <project> --branch <branch>

# 2. 관리자 PowerShell: host 장치만 생성한 뒤 이 terminal을 종료
& $wb host-network create --project <project> --branch <branch>

# 3. 다시 일반 PowerShell: 기존 장치를 NIC2에 attach하고 relay 준비
& $wb debug kdnet prepare --project <project> --branch <branch> `
  --debugger-ip <ip> --debugger-port 50000 --target-port 50001
```

삭제도 두 단계입니다. host-only 장치가 없는 branch는 첫 명령에서 완전히
삭제됩니다. 장치가 있으면 VM/VDI를 먼저 비승격으로 삭제하고, 독립 ownership
record를 남겨 관리자 cleanup이 중단 후 재개될 수 있게 합니다.

```powershell
# 일반 PowerShell: VM registration, snapshot/differencing media 삭제
& $wb destroy <branch> --project <project> --confirm

# 위 결과의 cleanup_complete=false일 때만 관리자 PowerShell에서 실행
& $wb host-network cleanup --project <project> --branch <branch> --confirm
```

`debug start/stop`은 관리자 전용이지만 VBox backend를 초기화하거나 VM을
시작하지 않습니다. VM 시작은 먼저 일반 PowerShell의 `branch start`로 수행해야
합니다. 외부 classic debugger 연결 문자열은 권한과 관계없이
`debug connection`으로 출력할 수 있고, WinBranch가 연결을 자동 시도하지 않습니다.

메모리 admission은 opt-in입니다. 예를 들어 `--safe 2048`은 VM 메모리 외에
2,048MiB를 host에 남길 수 있을 때만 모든 VM start/create 경로를 허용합니다.
VM 리소스 상한은 recipe에서 CPU 4, RAM 4096MiB, disk 32GiB이며 동시 실행
branch는 1개입니다.

### 2026-08-03 실제 통합 결과

- VirtualBox 7.2.6/API 7002, Windows 10 Pro 19041.1 ISO detect 및 SHA-256 검증
- CPU 4/RAM 4096MiB/disk 32GiB base 설치, Guest Additions 7.2.6,
  LocalSystem agent, update freeze/recovery UI 억제/kernel debug, cold snapshot 성공
- snapshot linked clone에서 KB5008212 설치, reboot 후 UBR 1415/HotFix 검증
- stop → start → stop, UART/BCD debug enable, 정상 desktop screenshot 검증
- driver 365개 inventory, 실행 중 `VBoxGuest.sys`와 Driver Store package 추출
- host↔guest 2개 파일 round-trip SHA-256 일치, 최종 artifact manifest 생성
- host `windbg.exe`, `windbgx.exe`, `kd.exe`, `cdb.exe` 프로세스 0개 확인
- 종료 상태: base와 KB branch 모두 PoweredOff, Saved/Aborted 아님

## KDNET host-only fixed-point relay

WinBranch can add a second, project-owned VirtualBox host-only adapter to a
powered-off branch guest without changing NIC1. NIC1 remains the existing NAT
adapter used by the orchestrator and agent transport. NIC2 is reserved for
KDNET and uses the VirtualBox Intel PRO/1000 MT Desktop (`I82540EM`) model,
which exposes PCI ID `8086:100E` and appears in Microsoft's supported Windows
10 KDNET NIC table.

The WinBranch relay is the stable rendezvous point. The branch target always
sends KDNET datagrams to the host-only adapter address and target port. A
second relay socket is bound to one explicit host uplink address and connected
to one explicit external debugger address and port. The relay forwards opaque
datagrams in both directions; it does not parse, store, or print the KDNET key
or payload. It accepts target traffic only from the project DHCP lease range,
pins the first target endpoint, and permits a new source port only after a
quiet interval so that a reboot can reconnect without allowing immediate peer
takeover. Temporary UDP reset/refused/unreachable errors while the external
debugger restarts are counted as drops and do not terminate the fixed point.
No socket binds to a wildcard or general-LAN address.

This arrangement makes the relay a fixed point for the branch guest, but it
does not make the external debugger endpoint location-independent. The
configured debugger IP and port must remain reachable from the selected host
uplink. The relay process adds no encryption of its own and never receives or
logs the KDNET encryption key; the separate `branch powershell` result does
show BCDEdit's generated key, so protect that output. Use an isolated debugger
network. One
relay and unique UDP ports are required per active target.

There is only one elevated network operation: creating or deleting the Windows
host `VBoxNetAdp6` PnP interface and its VirtualBox DHCP server. Attaching that
already-existing interface to powered-off branch NIC2 is a normal VirtualBox
machine-setting operation and must run at medium integrity. The guest then
enumerates NIC2 at boot; that is not a second host adapter creation operation.
An elevated terminal is explicitly rejected for `debug kdnet prepare`,
`status`, and `relay`, so those commands cannot join the administrator-owned
VBoxSVC session. NIC1 is captured before the NIC2 change and compared after
`saveSettings`; any difference aborts with drift.

Run `host-network create` from a separate elevated terminal, exit that
terminal, and run `debug kdnet prepare` from a normal terminal. `prepare` never
creates a Windows host device, WinBranch never elevates itself, and it never
launches or connects a debugger. `branch powershell` is also invoked from the
normal host terminal, while the allowlisted agent operation runs the validated
script as LocalSystem inside the branch guest.

```powershell
# Administrator PowerShell; exit it after this command.
& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  host-network create `
  --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212

# Normal PowerShell.
& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  debug kdnet prepare `
  --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212 `
  --debugger-ip <external-debugger-ip> `
  --debugger-port 50000 `
  --target-port 50001
```

The two ports intentionally differ when the debugger runs on this host.
Classic KD obtains exclusive access to UDP 50000, while the target-facing
relay binds only `<host-only-ip>:50001`. The relay's debugger-facing socket
uses an ephemeral source port. WinBranch rejects an on-host configuration that
tries to assign the same port to both listeners. A remote debugger may use the
same numeric port on its separate computer, but keeping the two values distinct
is the less ambiguous default.

`prepare` records adapter, interface, endpoint, and ownership data in SQLite,
verifies NIC1 byte-for-byte before and after the change, and creates a verified
PowerShell file using the Windows built-in `bcdedit.exe`. Its JSON result
contains only the generated file path, size, and SHA-256; it does not return
script text that must be copied through a shell pipeline. The script matches
the saved NIC2 MAC, resolves its PCI bus/device/function with
Windows PnP properties, and passes `/busparams`; automatic NIC selection cannot
fall back to NIC1. The agent permits only four static KDNET-related BCDEdit
forms (`/debug on`, NET `/dbgsettings`, `{dbgsettings}` `busparams`, and
read-only `/dbgsettings`) while every other BCDEdit form remains blocked. The
generated source uses `$PSItem`, rejects the malformed `$*.` form, does not
require Debugging Tools inside the guest, and does not reboot. Generate and
apply it only through the existing allowlisted branch PowerShell path:

```powershell
& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  debug kdnet prepare `
  --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212 `
  --debugger-ip <external-debugger-ip> `
  --debugger-port 50000 `
  --target-port 50001 `
  --script-output .\diagnostics\kdnet-start.ps1

# If prepare already succeeded, regenerate from the SQLite-owned KDNET record.
# --overwrite-script is required only when a different file already exists.
& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  debug kdnet script `
  --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212 `
  --output .\diagnostics\kdnet-start.ps1 `
  --overwrite-script

# Both checks must produce no output/errors before guest execution.
Select-String -LiteralPath .\diagnostics\kdnet-start.ps1 -SimpleMatch '$*.'
$tokens = $null; $parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path .\diagnostics\kdnet-start.ps1),
  [ref]$tokens,
  [ref]$parseErrors
)
$parseErrors

& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  branch powershell --script .\diagnostics\kdnet-start.ps1 `
  --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212 `
  --timeout-seconds 120
```

The default output is
`diagnostics/kdnet-<project>-<branch>.ps1`. Output must stay inside the
workspace, have a `.ps1` extension, and traverse no reparse point. Repeating
generation reuses an identical SHA-256. A different existing file produces
`KDNET_SCRIPT_DRIFTED`; review it and opt in with `--overwrite-script` rather
than allowing an implicit overwrite.

The generated key returned by BCDEdit is displayed by `branch powershell`.
WinBranch does not persist that key. Stop the branch with the normal
orchestrated `branch stop` command; reboot and shutdown commands remain blocked
inside arbitrary branch scripts. Do not start it again until the relay and
the user-managed debugger are listening.

Inspect drift and then run the relay in the foreground from a normal terminal.
Ctrl+C stops the relay and persists its final counters. In a separate elevated
debugger terminal start classic KD manually, and only then run `branch start`
from another normal terminal. This preserves the official debugger-first,
target-reboot order without allowing WinBranch to launch the debugger.

```powershell
& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  debug kdnet status --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212

& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  debug kdnet relay --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212

# In another normal PowerShell, after the elevated KD command is waiting:
& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  branch start --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212
```

On the external debugger computer, the user manually starts an elevated
classic debugger with the key printed by BCDEdit:

```powershell
& .\target\release\winbranch.exe --workspace . --state-db state\winbranch.db `
  debug kdnet connection `
  --project winbranch-integration-windbg-v1 `
  --branch winbranch-it-kb5008212 `
  --key '<KEY>'

& "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe" `
  -k "net:port=50000,key=<KEY>"
```

For less command-history exposure, put only the key in a private text file and
use `--key-file <path>` instead of `--key`. `debug kdnet connection` validates
the four base-36 key groups and prints the exact command but never starts KD.
WinBranch does not execute that command or perform a host debugger connection
test. The legacy UART named-pipe debugger commands and NIC1 behavior remain
unchanged. See Microsoft's [manual KDNET setup](https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection),
[automatic `kdnet.exe` setup](https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection-automatically),
and [supported Windows 10 Ethernet NIC list](https://learn.microsoft.com/windows-hardware/drivers/debugger/supported-ethernet-nics-for-network-kernel-debugging-in-windows-10).

Current acceptance status: the unit/contract suite passes with `--jobs 1`,
including real two-way datagram forwarding. The current non-elevated host
has no host-only PnP device, so it returns `NEEDS_USER_ACTION` before VirtualBox
mutation; a subsequent raw inventory showed no host-only interface, unchanged
NIC1, and disabled NIC2.
Elevated host-only creation and user-driven external debugger connection are
therefore still explicit real-VM acceptance items, not completed claims.

WinBranch는 하나의 sealed Windows base guest VM과 cold snapshot에서 control/KB linked clone을 반복 생성하고, classic kernel debugging 상태와 driver/system artifact를 추적하는 Windows x64 연구 환경 자동화 도구입니다.

제품 실행 경로는 Rust만 사용합니다. Python, uv, SSH, WinRM, `virtualbox_rs`, `VBoxManage`에 기능을 위임하지 않습니다. VirtualBox 7.2 C API는 `winbranch-vbox`의 작은 safe façade 안에서만 고정된 `vbox_raw` 7.2 binding으로 호출합니다.

현재 구현 범위:

- 로컬 ISO 탐색, SHA-256 fingerprint, `IUnattended::detectIsoOS` 검사
- Windows unattended 설치와 Guest Additions 설치
- 강한 guest administrator 암호 생성·SQLite 평문 보존·명시적 조회
- LocalSystem `winbranch-agent.exe` 설치와 elevated 권한 검증
- 자동 Windows Update 동결, kernel debug 설정, Recovery/boot UI 억제
- 정상 종료 후 powered-off `frozen-base` snapshot 생성
- 저장된 snapshot UUID에서만 `MachineState + Link` linked clone 생성
- KB 검색·download·hash·DISM install·reboot·package/build 사후 검증
- branch stop/start/강제 stop, framebuffer screenshot
- classic WinDbg/KD용 VirtualBox UART1 named pipe
- allowlist branch PowerShell, driver inventory/export, artifact manifest
- SQLite checkpoint/resume, cursor, drift 검사, ownership 기반 안전 삭제
- branch 전용 mTLS agent channel, 실시간 stdout/stderr, reconnect/replay, persistent job journal, cancel

제거된 기능:

- Microsoft Store `Microsoft.WinDbg`, WinDbgX, guest-hosted debugger server
- Desktop App Installer/WinGet app bundle
- Python worker, Paramiko/AsyncSSH, SFTP, SSH NAT forwarding
- UUP/ISO 생성

## 아키텍처와 의존성 경계

```text
winbranch CLI
├── domain / recipe validation
├── orchestrator / state machine / resume / drift
├── SQLite state, task, credential, artifact provenance
├── winbranch-hypervisor
│   └── vendor-neutral trait와 WinBranch 소유 DTO
├── winbranch-vbox-backend
│   └── VirtualBox adapter
│       └── winbranch-vbox safe façade
│           └── pinned vbox_raw 7.2 + VBoxCAPIGlue
└── branch guest VM
    ├── VirtualBox Guest Additions / Guest Control fallback
    └── winbranch-agent.exe (LocalSystem)
        ├── allowlist operations
        ├── branch-owned mTLS listener
        └── persistent request/event/result journal
```

`winbranch-orchestrator`는 `winbranch-hypervisor::HypervisorBackend`와 프로젝트 소유 DTO만 사용합니다. CLI가 VirtualBox adapter factory를 주입하므로 다른 hypervisor를 추가할 때 orchestrator 상태 머신을 vendor SDK에 맞춰 다시 작성할 필요가 없습니다.

`unsafe`, `vbox_raw`, raw COM pointer, BSTR, SAFEARRAY는 `crates/winbranch-vbox` 안에서만 허용됩니다. façade는 owned `String`과 RAII 객체를 사용하고, HRESULT는 `FAILED(hr)` 의미로 검사하며, `IProgress` completion/result code/error info를 모두 확인합니다.

## 요구 환경

- host: Windows x86_64
- VirtualBox: 7.2.x, API 7002
- guest: Windows 10 x64 또는 Windows Server 2016 x64
- Rust/Cargo: `rust-toolchain.toml`의 고정 toolchain
- 사용자 제공 Windows ISO
- debugger client: 호스트 또는 별도 debugger PC의 classic Windows SDK Debugging Tools

Guest는 kernel-debug target이므로 WinDbg를 설치할 필요가 없습니다. `bcdedit /debug on`과 serial target 설정은 guest에, `windbg.exe` 또는 `kd.exe`와 symbol cache는 외부 debugger host에 둡니다.

## 빌드와 저메모리 검증

VM을 실행하지 않은 상태에서 다음 순서로 검사합니다. 메모리 사용량을 억제하기 위해 Cargo job은 항상 하나입니다.

```powershell
cargo fmt --all -- --check
cargo test --workspace --all-targets --jobs 1
cargo clippy --workspace --all-targets --all-features --jobs 1 -- -D warnings
cargo build --release --workspace --jobs 1
```

제품 바이너리:

```text
target\release\winbranch.exe
target\release\winbranch-agent.exe
```

## 공통 CLI 규칙

모든 명령은 다음 global option을 받습니다.

```text
--workspace <PATH>   workspace root, 기본값 .
--state-db <PATH>    SQLite DB, 기본값 state/winbranch.db
--safe <FREE_MIB>    VM 시작 후 남길 host 메모리(MiB)를 검사하는 opt-in 정책
--json               구조화 JSON 출력
--help               해당 명령 도움말
```

`--state-db`가 상대 경로이면 `--workspace` 기준입니다.

```powershell
$wb = ".\target\release\winbranch.exe"
& $wb --workspace . --state-db state\winbranch.db --json iso list
```

branch를 받는 명령에서 `--branch`를 생략하면 project cursor를 사용합니다. CI와 문제 해결 시에는 오작동 방지를 위해 `--branch`와 `--project`를 명시하는 편이 안전합니다. 기본 project 값은 `winbranch-integration`입니다.

## VM 리소스 정책

Base recipe 허용 범위:

```yaml
vm:
  cpu: 4          # 1..=4
  memory_mb: 4096 # 2048..=4096
  disk_gb: 32     # 정확히 32

resources:
  max_running_branches: 1
  min_host_free_after_start_mb: 4096
```

사용자는 허용 범위 안에서 CPU/RAM을 recipe로 조정할 수 있습니다. 기본 실행은 host 여유 메모리 admission을 적용하지 않습니다. `--safe <FREE_MIB>`를 지정한 실행에서만 모든 VM 기동 경로가 `VM RAM + FREE_MIB`를 검사합니다. 예를 들어 2048 MiB를 남기려면 `winbranch --safe 2048 branch start ...`를 사용합니다. `resources.min_host_free_after_start_mb`는 기존 recipe 호환을 위해 읽지만 CLI 실행 정책에는 사용하지 않습니다. 한 project에서 동시에 실행할 branch VM 하나라는 제한은 `--safe`와 무관하게 유지됩니다.

## Credential 명령

### `credential set <credential-id> [--username <name>]`

콘솔에서 암호를 숨김 입력받아 강도 검사를 통과한 값을 SQLite `plaintext_credentials`에 저장합니다.

```powershell
& $wb credential set winbranch-lab-admin --username winbranch
```

암호를 argument, YAML, command history에 넣지 않습니다. 단, 현재 제품 정책상 암호 자체는 프로젝트 SQLite DB에 평문으로 저장됩니다. 이는 자주 폐기되는 guest와 재실행 멱등성을 우선한 명시적 설계입니다. DB 파일·backup·지원 bundle을 guest administrator secret처럼 보호해야 합니다.

### `credential show <credential-id>`

사용자가 언제든 guest administrator 사용자명과 실제 암호를 조회합니다.

```powershell
& $wb credential show winbranch-lab-admin
```

출력을 transcript, CI log, screen share에 남기지 마십시오. 자동 생성 암호도 이 명령으로 조회합니다.

## ISO 명령

### `iso scan`

workspace에서 `*.iso`와 `*.ISO`를 재귀 탐색합니다. `.git`, `target`, `vendor`, `state`, `artifacts`는 건너뜁니다.

```powershell
& $wb iso scan
```

각 ISO의 canonical path, size, SHA-256, OS type/version/flavor/language, image index 후보, unattended 지원 여부를 저장합니다. 같은 canonical path의 hash가 바뀌면 자동 덮어쓰기 대신 `DRIFTED`입니다.

### `iso register <path>`

하나의 ISO만 명시적으로 fingerprint하고 `detectIsoOS`를 실행합니다.

```powershell
& $wb iso register .\19041.1.Windows10.iso
```

ISO 파일은 이동·수정·삭제하지 않습니다.

### `iso list`

등록된 ISO 전체를 path 순으로 출력합니다.

### `iso inspect <iso-id>`

정확한 ISO record와 detected image metadata를 출력합니다.

```powershell
& $wb iso inspect iso-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
```

## Base 명령

### `base create --spec <base.yaml>`

ISO 등록/검증부터 unattended 설치와 sealed snapshot까지 시작합니다.

```powershell
& $wb base create --spec .\recipes\integration-windbg-v1-base.yaml
```

주요 단계:

1. host architecture와 VirtualBox runtime/API 7.2 확인
2. ISO fingerprint와 image index/edition 일치 확인
3. VM, Normal VDI, SATA/DVD/NAT, boot order 생성
4. `IUnattended`로 Windows와 Guest Additions 설치
5. Windows Setup post-install에서 Recovery/boot UI 억제 정책 선적용
6. 강한 administrator credential로 Guest Control readiness 확인
7. `/RL HIGHEST` LocalSystem bootstrap task가 agent service 설치
8. `whoami /groups`, `net session`, SID `S-1-5-18` 검증
9. `update.policy.freeze`와 `boot.recovery.suppress` 적용·사후 검증
10. `debug.enable`과 current BCD `debug Yes` 검증
11. OS identity, Guest Additions version, agent binary hash 기록
12. 정상 종료, ISO detach, HDD boot 복구
13. PoweredOff/non-Saved 상태에서 하나의 `frozen-base` snapshot
14. VM/snapshot/root-medium UUID와 ownership 저장 후 `SEALED`

자동 Recovery UI 억제 값:

```text
{current} recoveryenabled No
{current} bootstatuspolicy IgnoreAllFailures
{bootmgr} displaybootmenu No
{bootmgr} timeout 0
```

WinRE 파일을 삭제하지는 않습니다. failed-boot 판단이 키 입력을 기다리는 Recovery/boot menu로 진입하지 않고 정상 부팅을 우선하게 합니다. snapshot 전 live BCD 결과가 네 값을 모두 증명하지 못하면 base 생성은 실패합니다.

Automatic Updates는 `NoAutoUpdate=1`, `wuauserv=Manual/Stopped`로 동결합니다. 수동 DISM/MSU servicing은 허용합니다.

### `base resume <base-id> [--spec <yaml>] [--project <id>]`

중단된 base를 마지막 검증 checkpoint에서 이어갑니다.

```powershell
& $wb base resume winbranch-it-base --project winbranch-integration
```

DB에 spec source가 없거나 이동됐다면 `--spec`을 지정합니다. UUID/hash/state drift가 있으면 삭제·재생성하지 않고 중단합니다.

정상 종료 직후 VirtualBox가 잠금 해제를 마치는 짧은 구간에는 cold `PoweredOff`를 매번 재검증하면서 `IMachine::LockMachine / 0x80BB0007`만 최대 30초 재시도합니다. 다른 HRESULT, Saved state, UUID drift는 재시도하지 않습니다.

### `base status <base-id> [--project <id>]`

spec/hash, VM/medium/snapshot UUID, ownership, OS identity, Guest Additions와 마지막 checkpoint를 조회합니다.

### `base destroy <base-id> --confirm [--project <id>]`

모든 project branch가 먼저 삭제되고 base가 cold PoweredOff이며 ownership/UUID가 일치할 때만 VM, snapshot, VDI와 DB 레코드를 삭제합니다.

```powershell
& $wb base destroy winbranch-it-base --confirm --project winbranch-integration
```

ISO는 삭제하지 않습니다.

## Branch 생성과 cursor

### `branch create --base <id> [--kb <KB>] [--name <branch>] [--project <id>]`

```powershell
& $wb branch create `
  --base winbranch-it-base `
  --kb KB5008212 `
  --name winbranch-it-kb5008212 `
  --project winbranch-integration
```

`--kb`를 생략하면 control branch입니다. clone source는 DB에 저장된 exact snapshot UUID이고 clone mode는 `MachineState + Link`입니다. current base machine state를 clone하지 않습니다. source/clone MAC, root-parent-differencing medium chain, ownership과 recipe hash를 검증합니다.

KB branch는 OS family/release/build/architecture/product/title로 Catalog 후보를 필터링하며 첫 결과를 임의 선택하지 않습니다. download는 HTTPS Windows Update domain, size, Catalog SHA-1, SHA-256을 검사하고 Range resume를 지원합니다. DISM 결과만 믿지 않고 hotfix/package/build/UBR를 다시 확인합니다.

### `use <branch-id> --project <id>`

project cursor를 설정합니다.

### `current --project <id>`

현재 cursor branch를 출력합니다.

### `status [--branch <id>] [--project <id>]`

DB 상태와 live VM UUID/name/power/snapshot/medium/MAC/debug/NAT drift를 함께 검사합니다.

## Branch 전원과 화면

### `branch stop [--branch <id>] [--force] [--project <id>]`

기본 경로는 LocalSystem agent의 정상 shutdown을 사용하고, 불가능할 때 Guest Additions ACPI power button으로 제한된 fallback을 수행합니다.

```powershell
& $wb branch stop --branch winbranch-it-kb5008212 --project winbranch-integration
```

`--force`는 guest가 Recovery/bugcheck/hang으로 응답하지 않을 때만 사용합니다. VM UUID, clone name, project ownership marker를 모두 확인한 후 해당 branch만 즉시 power-off합니다. 정상 종료 성공으로 가장하지 않습니다.

```powershell
& $wb branch stop --branch winbranch-it-kb5008212 --project winbranch-integration --force
```

### `branch start [--branch <id>] [--project <id>] [--safe <FREE_MIB>]`

PoweredOff branch를 시작하고 동시 실행 제한, Guest Additions readiness와 agent health를 확인합니다. 기본값은 host 여유 메모리 제한 없음이며, global `--safe <FREE_MIB>`를 지정했을 때만 시작 전 여유 메모리를 검사합니다. 이미 Running이면 새 launch를 만들지 않고 `already_running: true`입니다. Saved state는 묵시적으로 버리지 않습니다.

### `branch screenshot [--branch <id>] [--output <png>] [--project <id>]`

VirtualBox C API framebuffer를 PNG로 저장합니다.

```powershell
& $wb branch screenshot `
  --branch winbranch-it-kb5008212 `
  --output .\artifacts\manual\branch.png `
  --project winbranch-integration
```

Running VM만 지원합니다. `--output`을 생략하면 branch artifact screenshot 디렉터리에 timestamp 이름을 사용합니다. 기존 파일은 덮어쓰지 않으며 size/SHA-256을 반환합니다.

## Branch allowlist PowerShell

### `branch powershell --script <ps1> [--branch <id>] [--timeout-seconds <n>] [--project <id>]`

```powershell
& $wb branch powershell `
  --script .\diagnostics\kb-verify.ps1 `
  --branch winbranch-it-kb5008212 `
  --timeout-seconds 120 `
  --project winbranch-integration
```

base에는 사용할 수 없습니다. script를 content-addressed guest staging path에 복사하고 SHA-256을 다시 확인한 뒤 LocalSystem agent가 PowerShell AST를 검사합니다.

차단 항목에는 shutdown/reboot/suspend, service 변경, BCDEdit, task scheduler, nested PowerShell/cmd, dynamic invocation, `Start-Process`, WinBranch/Guest Additions control resource 변경이 포함됩니다. generic shell endpoint가 아니며 제품 state를 우회하는 용도로 사용할 수 없습니다.

실시간 출력 예:

```text
[agent:tcp-<request-id>:operation.started] powershell.branch.execute started
[agent:tcp-<request-id>:process.started] powershell.branch.execute process 1234 started
[agent:tcp-<request-id>:stdout] [script] downloaded=10485760
[agent:tcp-<request-id>:operation.completed] powershell.branch.execute completed
```

## Branch 파일 교환

사용자 파일은 agent의 request/inbox, bootstrap, script, update, artifact 경로와 분리된 다음 branch 전용 root에서만 교환합니다.

```text
C:\ProgramData\WinBranch\exchange\<project-id>\<branch-id>\
```

### `file root [--branch <id>] [--project <id>]`

실제 guest exchange root와 디렉터리 생성 정책을 출력합니다. VM을 시작하지 않고 SQLite cursor/branch ownership만 조회합니다.

```powershell
& $wb file root `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

### `file put <host-source> <guest-relative-path> [--create-dirs] [--overwrite] [--branch <id>] [--project <id>]`

host의 단일 파일 또는 디렉터리 트리를 guest exchange root 아래로 복사합니다. 상대경로만 받으며 host source가 상대경로이면 `--workspace` 기준으로 해석합니다.

```powershell
& $wb file put `
  .\tests\integration\fixtures\file-exchange `
  acceptance\roundtrip `
  --create-dirs `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

`--create-dirs`는 고정 exchange root 아래의 누락된 하위 디렉터리만 만듭니다. 옵션이 없으면 존재하지 않는 parent 또는 destination directory에서 실패합니다. `--overwrite`가 없으면 기존 파일을 변경하지 않습니다. 업로드는 숨겨진 임시 파일로 전송하고 size/SHA-256를 검증한 뒤 같은 디렉터리에서 commit합니다. 명시적 overwrite 시 기존 파일은 임시 backup으로 이동되며 commit 실패 시 복구합니다. 디렉터리 재귀 삭제는 하지 않습니다.

### `file get <guest-relative-path> <host-destination> [--create-dirs] [--overwrite] [--branch <id>] [--project <id>]`

guest의 단일 파일 또는 디렉터리 트리를 host로 복사합니다. agent가 reparse point 없는 manifest와 파일별 size/SHA-256를 만들고, host는 각 파일을 임시 경로에 받은 후 hash가 일치할 때만 destination으로 교체합니다.

```powershell
& $wb file get `
  acceptance\roundtrip `
  .\artifacts\_acceptance\file-exchange-roundtrip `
  --create-dirs `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

안전 경계:

- 생성 가능: 해당 branch의 고정 exchange root와, 사용자가 `--create-dirs`로 명시한 그 아래의 정상 디렉터리
- 생성 금지: `C:\Windows`, 다른 `C:\ProgramData\WinBranch` subtree, 다른 project/branch root, 임의 절대 guest 경로
- 항상 거부: drive/UNC/절대경로, `.`/`..`, 빈 component, Windows reserved device name, 금지 문자, trailing dot/space, symlink/junction/reparse point
- 기본 거부: 기존 host/guest 파일 덮어쓰기와 누락 디렉터리 생성
- 제한: 한 요청당 최대 10,000 file/directory entries, 합계 16 GiB, 최대 path depth 32
- 실행 대상: `READY`, `FAILED`, `NEEDS_USER_ACTION` branch만 허용하며 `max_running_branches=1`은 항상 적용하고 host memory admission은 `--safe <FREE_MIB>` 실행에서만 적용

제품 경로는 Guest Control file copy를 byte transport로 쓰고, 승인·manifest·hash·commit/abort 정책은 LocalSystem agent의 전용 allowlist operation으로 집행합니다. 사용자에게 임의 Guest Control 경로나 generic shell을 노출하지 않습니다.

## Agent mTLS 명령

### `agent tcp enable [--branch <id>] [--host-port <p>] [--guest-port <p>] [--project <id>]`

```powershell
& $wb agent tcp enable `
  --branch winbranch-it-kb5008212 `
  --host-port 24921 `
  --guest-port 49821 `
  --project winbranch-integration
```

기본 host port는 24921, guest port는 49821입니다. host port는 1024 이상, guest port는 49152..65535여야 합니다.

보안과 ownership:

- VirtualBox NAT rule은 host `127.0.0.1`에만 bind
- guest firewall은 NAT gateway `10.0.2.2`에서 오는 project-owned port만 허용
- branch 전용 CA, server cert, client cert 생성
- guest는 CA/server cert/server key만, host는 client cert/client key 보유
- server certificate 이름은 `agent.winbranch.internal`
- server가 host client certificate를, host가 guest server certificate를 상호 검증
- CA와 client certificate SHA-256을 SQLite transport ownership에 기록
- token 원문은 SQLite 평문, guest에는 SHA-256 verifier만 보존

### `agent tcp status [--branch <id>] [--project <id>]`

DB ownership, endpoint, NAT/firewall 이름, mTLS server name와 certificate fingerprint, guest live status를 조회합니다.

### `agent tcp active [--branch <id>] [--project <id>]`

현재 장기 작업의 request ID, child PID와 persistent journal state를 조회합니다.

### `agent tcp cancel <request-id> [--branch <id>] [--project <id>]`

정확한 `tcp-...` request의 고정 PowerShell/DISM process tree만 취소합니다. journal은 `CANCEL_REQUESTED → CANCELED`를 기록하고 원 작업은 `OPERATION_CANCELED`로 끝납니다.

### `agent tcp journal <request-id> [--branch <id>] [--project <id>]`

완료·실패·취소된 TCP 작업의 영속 journal을 조회합니다. `exists`, event 수, `state.json`과 `result.json`의 구조화된 상태를 반환합니다.

```powershell
& $wb agent tcp journal tcp-0123456789abcdef `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

### `agent diagnostics [--branch <id>] [--project <id>]`

TCP/TLS 자체가 고장 난 경우에도 Guest Control 파일 채널로 agent의 allowlisted 진단 정보와 최근 service log를 읽습니다. 임의 shell을 열지 않으며 TCP 수리 경로가 TCP 데이터 경로에 의존하지 않게 합니다.

```powershell
& $wb agent diagnostics `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

### `agent tcp disable [--branch <id>] [--project <id>]`

guest listener/firewall/server key와 owned NAT rule만 제거합니다. 정상 종료한 PoweredOff 상태에서 NAT를 변경한 뒤 branch를 다시 시작합니다. Host certificate material과 SQLite token은 idempotent re-enable을 위해 남습니다.

### reconnect/replay와 persistent journal

각 TCP 작업은 guest의 다음 경로에 기록됩니다.

```text
C:\ProgramData\WinBranch\journal\<request-id>\
├── request.json
├── events.jsonl
├── state.json
└── result.json
```

연결이 끊기면 host는 원 operation을 다시 전송하지 않습니다. 동일 request ID와 마지막 event sequence로 `control.replay`만 요청합니다. journal이 없으면 중복 실행 위험을 피하기 위해 실패합니다. agent service restart 시 완료되지 않은 journal은 `SESSION_LOST_AGENT_RESTART`로 기록합니다.

## Classic kernel debugging

### `debug enable|disable|status [--branch <id>] [--project <id>]`

`enable`은 branch를 정상 종료하고 UART1을 I/O `0x3F8`, IRQ 4, 115200 baud, branch 고유 named pipe로 설정한 뒤 guest BCD를 적용·검증합니다. `disable`은 BCD debug off 후 UART를 끕니다. `status`는 DB, live UART, BCD와 host debugger 상태를 구분해 출력합니다.

### `debug connection [--branch <id>] [--show-credential] [--project <id>]`

named pipe, COM port, baud, 수동 classic debugger command, guest credential ID를 출력합니다.

```powershell
& $wb debug connection --branch winbranch-it-kb5008212 --project winbranch-integration
```

`--show-credential`은 SQLite의 실제 guest administrator 암호도 출력하므로 필요할 때만 사용합니다. Serial kernel debugger 자체에는 TCP port나 guest password가 필요하지 않습니다.

외부 classic KD 예:

```powershell
& "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe" `
  -k "com:pipe,port=\\.\pipe\winbranch-it-kb5008212-kd,baud=115200,resets=0,reconnect"
```

debugger 실행은 관리자 권한이 필요할 수 있습니다. WinBranch 인수 테스트는 권한을 우회하거나 사용자 승인 없이 host debugger 연결을 시도하지 않습니다. debugger 창이 기다리는 것은 연결 협상 중 정상일 수도 있으므로 동시에 `debug status`와 `branch screenshot`으로 guest boot 상태를 확인하십시오.

### `debug start|stop`

기존 legacy 호환 명령입니다. local host의 classic debugger process를 제품이 관리하는 경로이므로 외부 호스팅 정책에서는 사용하지 말고 `debug connection`의 수동 command를 별도 elevated terminal에서 실행하십시오.

## Driver와 artifact

### `driver inventory [--branch <id>] [--project <id>]`

service, running state, device, OEM INF, provider, class, version, signer, resolved SYS path와 SHA-256을 구조화해 저장합니다.

### `driver collect --service <name> [--branch <id>] [--project <id>]`

정확한 service에 연결된 Driver Store package와 active SYS binary를 수집합니다. INF/CAT/SYS/DLL, Authenticode, size/hash, VM/snapshot/KB/recipe provenance를 기록합니다.

### `collect [--branch <id>] [--project <id>]`

Windows identity, hotfix/package 목록, BCD, setupapi log와 기존 driver/debug 결과를 branch manifest로 수집합니다.

```text
artifacts/<branch-id>/
├── manifest.json
├── system/
├── drivers/
├── debug/
├── logs/
└── screenshots/
```

## 안전 삭제

### `destroy <branch-id> --confirm [--project <id>]`

branch가 cold PoweredOff이고 debugger process가 중지됐으며 UUID/name/ownership이 일치할 때만 VM과 differencing VDI를 삭제합니다.

```powershell
& $wb destroy winbranch-it-kb5008212 --confirm --project winbranch-integration
```

실패한 provisioning 자원도 자동 삭제하지 않습니다. 상태와 screenshot을 검토한 후 정확한 project/id로 명시적으로 삭제합니다. Snapshot과 linked clone은 backup이 아니므로 중요한 base에는 별도 full clone/golden backup을 보관하십시오.

## 권장 실제 인수 순서

```powershell
cargo build --release --workspace --jobs 1
$wb = ".\target\release\winbranch.exe"

& $wb iso scan
& $wb base create --spec .\recipes\integration-windbg-v1-base.yaml

& $wb branch create `
  --base winbranch-it-windbg-v1-base `
  --kb KB5008212 `
  --name winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1

& $wb debug enable --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb debug status --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb branch screenshot --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1

& $wb agent tcp enable --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb agent tcp status --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb agent tcp active --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1

& $wb file put .\tests\integration\fixtures\file-exchange acceptance\roundtrip --create-dirs --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb file get acceptance\roundtrip .\artifacts\_acceptance\file-exchange-roundtrip --create-dirs --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1

& $wb driver inventory --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb driver collect --service VBoxGuest --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb collect --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1

& $wb branch stop  --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb branch start --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
& $wb branch stop  --branch winbranch-it-kb5008212 --project winbranch-integration-windbg-v1
```

각 단계에서 `--json` 결과의 UUID, state, checkpoint, hash를 보관하십시오. VM을 동시에 둘 이상 시작하지 않습니다.

## 현재 실VM 상태

2026-08-03에 이전 KB branch와 sealed base는 새 Recovery 억제 정책을 base부터 검증하기 위해 WinBranch ownership 보호 경로로 삭제했습니다.

- 삭제 branch UUID: `a729842d-a56c-4c40-b499-b3f5cb6cc234`
- branch 회수: `14,129,747,536` bytes
- 삭제 base UUID: `0f51dd40-0af3-4912-947c-ab36499bda11`
- 삭제 snapshot UUID: `02fc89f0-1fad-4717-a204-5f9914c54d38`
- 삭제 root medium UUID: `15766ba2-5b87-4a78-a01a-456917974902`
- base 회수: `12,590,008,704` bytes
- 삭제 전 Recovery screenshot: `artifacts/_diagnostics/pre-cleanup-current.png`

새 Recovery 억제 정책으로 다시 만든 실제 자원:

- ISO: `19041.1.191206-1406.VB_RELEASE_CLIENTPRO_OEMRET_X64FRE_EN-US.ISO`
- ISO size: `4,171,507,712` bytes
- ISO SHA-256: `2deea81eed9cf424d9993f2e2eb75befa9cf092d840ef95739f28c2d02875411`
- detected image: `Windows10_64`, build `10.0.19041.1`, Professional, `en-US`, image index 1
- sealed base UUID: `6a64adc5-6aab-44d9-8cc0-29a34d3e1679`
- root Normal medium UUID: `63f65855-3e78-4238-93b5-c1acbc0b60f3`
- cold snapshot UUID: `e6858342-d39b-4fce-bae1-482cfa068ae0`
- base final state: `SEALED`, `PoweredOff`, non-Saved, snapshot count 1
- base identity: Windows 10 Pro build 19041, UBR 1, Guest Additions 7.2.6
- linked branch UUID: `b5850cb0-ae01-4aa7-86f9-cbab377a3b74`
- differencing medium UUID: `bfb89b4d-d0ed-4e46-9465-858c27ef4cd2`
- clone medium chain: `bfb89b4d-... → 63f65855-...`
- source/clone MAC: `080027A64F3B` / `0800279C9568`
- KB: KB5008212, UBR 1415, HotFix verified after reboot and after explicit stop/start
- KB MSU size: `680,937,695` bytes
- KB MSU SHA-256: `AAAD355273276D2F3074BF72FDD63D587E287D48DE571D6FCF132F42C10CD300`
- classic debug: BCD `debug Yes`, UART1 `0x3F8`/IRQ4/115200, pipe `\\.\pipe\winbranch-it-kb5008212-kd`
- host debugger state: `STOPPED`; WinBranch did not start or connect a host debugger
- mTLS endpoint: `127.0.0.1:24921 → guest:49821`, `mutual_tls=true`
- agent CA SHA-256: `999b41b63c04002234fb7488c7e5406e7f08dc633ec5710ed006bffb014bd826`
- client certificate SHA-256: `c0d912c4edbc5d2143717d821fc2800252f6ce2bdc2ca9e5d09720082fee643f`
- final release/guest agent SHA-256: `782C0D4EA361CB26DD0B54DD2B0A8C1BB77A9DA00523687A3ABAFB6554E250C3`
- agent execution evidence: guest PID 408, SID `S-1-5-18`, host/guest release hash match
- safe file exchange: nested 2 files, 137 bytes, host→guest→host file별 SHA-256 일치
- exchange negative gates: path traversal, missing parent without `--create-dirs`, overwrite without `--overwrite` 모두 거부; failed overwrite staging은 `file.exchange.abort`로 회수
- driver inventory: 365 system drivers, artifact SHA-256 `B464DF921276DC1DC42FE084C051C3B85E4BA468B35A87D24B7AD76A99992C6E`
- actual driver fixture: running `VBoxGuest`, `oem2.inf`, active SYS SHA-256 `6A5248D80AC6B9BF2CD44B1CB4EC55F121D1953D52C1908AA032A6431D5ECD66`, Authenticode `Valid`
- driver export: `VBoxControl.exe`, `VBoxGuest.cat`, `vboxguest.inf`, `VBoxGuest.sys`, `VBoxTray.exe`의 guest/host hash 검증 완료
- artifact manifest: 13 files, SHA-256 `B247458F6E2A36DE20D8841E4DB9B7A5A84E6863129C149954249973AF3517EB`, 전 항목 재검증 일치
- large-download cancel request: `tcp-3eda3076914e4e4e87536cb41fa984ce`
- cancel evidence: guest PID 5536, `OPERATION_CANCELED`, journal `CANCELED`, event count 4
- final power acceptance: normal stop → start/agent ready → KB/debug/mTLS/screenshot verify → normal stop
- final branch state: `PoweredOff`, non-Saved; base도 `PoweredOff`

화면 증거:

- `artifacts/_diagnostics/branch-ready.png`, SHA-256 `712b2a8f78fc4b48e4821ee9426b23ca35a53b2c77894368b1d49dcfc01167ae`
- `artifacts/_diagnostics/branch-debug-enabled.png`, SHA-256 `e015333395d7a713309ca7973b3f2e87a7e6bf91fd440b4866ab9ca1ee0edc75`
- `artifacts/_diagnostics/branch-post-start.png`, SHA-256 `59e2e20f8eb56f00739a49a5685503dd93677e4e33d317ad6843d7bb61d66ba3`

세 화면 모두 Windows 바탕화면이며 Recovery/Automatic Repair/boot menu 또는 사용자 선택 화면이 없습니다. 실제 WinBranch journal과 host 측 실시간 log는 `state/staging` 및 `artifacts/_diagnostics/large-cancel-*.log`에 보존됩니다. 테스트하지 않은 항목은 완료로 간주하지 않습니다.
