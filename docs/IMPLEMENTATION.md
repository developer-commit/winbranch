# WinBranch 구현 상태

기준일: 2026-08-03  
기준 명세: WinBranch 1.0 + classic WinDbg serial-only 결정 + agent TCP streaming 보완

## 판정 요약

WinBranch의 M0~M3 핵심 정상 경로는 Windows 10 실제 ISO/VM에서 검증됐다. M4의 classic UART/BCD, branch PowerShell, driver/artifact 제품 코드는 구현돼 있으며 UART/BCD와 agent streaming은 이번 fixture에서 실제 검증됐다. Host debugger 연결과 최신 agent의 대용량 byte-progress/cancel, Server 2016 인수는 남아 있다.

Store WinDbg/WinDbgX guest-hosted mode는 제품에서 제거했다. 현재 유일한 debugger 구조는 다음과 같다.

```text
external classic WinDbg/KD
  ↕ host local named pipe
VirtualBox UART1 server
  ↕ guest COM1
branch guest Windows kernel debug target
```

Guest에 Windows SDK/WinDbg를 설치하지 않는다. Base에는 kernel debugging target 설정만 넣는다.

## M0 Foundation

완료:

- Rust workspace: CLI, domain, state, orchestrator, vbox backend/façade, guest agent
- pinned local `vbox_raw` with `v7_2` only
- runtime/binding 7.2 major/minor gate before raw calls
- `VBoxBackend` trait와 프로젝트 DTO만 orchestrator에 노출
- raw pointer/BSTR/SAFEARRAY/HRESULT/COM lifetime을 `winbranch-vbox`에 격리
- owned string conversion, RAII AddRef/Release, allocator별 단일 해제
- same-thread client/thread initialize/uninitialize
- `IProgress` completion/resultCode/errorInfo 확인
- native ABI gate: list/create/register/lock/save/unlock/progress/delete/clean shutdown
- SQLite 비파괴 migration v5와 task/artifact/transport 상태
- `virtualbox_rs` 실행 의존성 제거, BSD-3-Clause 출처 고지 보존

실제 ISO detect는 반복 실행 시 동일 metadata를 반환했고 façade의 첫 integration gate로 통과했다.

## M1 Base Factory

구현된 lifecycle:

```text
ISO READY
→ PROVISIONING
→ unattended Windows install
→ Guest Additions
→ LocalSystem agent
→ privilege verification
→ update policy freeze
→ BCD kernel debug enable
→ identity/agent validation
→ normal shutdown
→ powered-off frozen-base
→ SEALED
```

Unattended Setup은 강한 administrator credential을 사용한다. Password 평문은 Windows Credential Manager에만 있고 YAML/DB/log에는 credential ID만 저장된다. Setup post-install 단계는 고정된 encoded PowerShell로 `/RL HIGHEST`, `SYSTEM` bootstrap task를 만든다. 이 task는 프로젝트 agent 고정 경로만 service로 등록하고 자신을 제거한다.

다음 결과가 모두 맞아야 base가 성공한다.

- `whoami /groups` exit 0
- `net session` exit 0
- administrator role true
- 실행 identity `NT AUTHORITY\SYSTEM`
- SID `S-1-5-18`
- Guest Additions run level/Guest Control 실제 probe 성공
- agent binary SHA-256 일치

Update policy의 현재 의미:

```text
HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate = 1
wuauserv StartMode = Manual
wuauserv State = Stopped
manual DISM/MSU servicing = allowed
```

Base sealing 전에 `debug.enable`과 `debug.status`를 호출해 `bcdedit /debug on`, COM1/115200을 검증한다. 이후 정상 종료하고 saved state가 아닌 PoweredOff에서 snapshot을 만든다.

실제 base:

```text
project       winbranch-integration-windbg-v1
base          winbranch-it-windbg-v1-base
VM UUID       0f51dd40-0af3-4912-947c-ab36499bda11
medium UUID   15766ba2-5b87-4a78-a01a-456917974902
snapshot UUID 02fc89f0-1fad-4717-a204-5f9914c54d38
state         SEALED / PoweredOff / no drift
Guest Additions 7.2.6
```

주의: 이 immutable base는 update-policy 구현을 수정하기 전에 sealed됐다. Base 자체를 몰래 수정하지 않았고, 해당 snapshot에서 생성한 branch는 resume 중 현재 정책으로 수리됐다. 다음 versioned base 재생성에서 base snapshot 자체의 새 정책을 실제 인수해야 한다.

## M2 Branch Factory

완료:

- stored base/snapshot/root medium/ownership 재검증
- snapshot machine에서 `CloneMode_MachineState + CloneOptions_Link`
- current machine state clone 거부
- 새 MAC, root/differencing ancestry 저장
- one-running-branch 정책과 host memory admission
- reboot persistence marker
- cursor, status와 destructive drift handling

실제 branch:

```text
branch UUID           a729842d-a56c-4c40-b499-b3f5cb6cc234
differencing UUID     287d9672-7569-42cf-a7c8-a9d7907ac678
root medium UUID      15766ba2-5b87-4a78-a01a-456917974902
source snapshot UUID  02fc89f0-1fad-4717-a204-5f9914c54d38
MAC                   080027D76866
state                 READY / Running / no drift
```

## M3 Patch Automation

구현:

- MSCatalogLTS 2.1.0.2 exact version
- TLS 1.2/NuGet/PSGallery 검사
- OS family/release/architecture/product/title/GUID 기반 deterministic candidate selection
- dynamic/preview/ARM64/다른 OS 후보 제외
- Windows 10 2004 RTM의 standalone SSU prerequisite 처리
- trusted `download.windowsupdate.com` HTTPS URL 검사
- resumable streaming download, size/Catalog SHA-1/SHA-256 검사
- DISM 우선, 제한된 WUSA fallback
- reboot 후 HotFix/package/build/UBR 검증
- KB branch에서 UBR 변화 허용, immutable base build/caption/version/architecture 유지

실제 결과:

```text
prerequisite KB5005260
  GUID   47f6c031-fa05-4b4b-b6fa-63611d2f8e85
  size   15,505,341
  SHA256 A2BE0E600C2C4B5F021BDA3DCA275D374FF89022EEED858A0F9C49979F2039CA

target KB5008212
  GUID   790330b8-da5c-47f2-82f3-38ad0326e682
  size   680,937,695
  result VERIFIED_REUSED
  OS     Windows 10 Pro 19041 UBR 1415
  HotFix true
  reboot persistence true
```

`package_match=false`지만 `Get-HotFix KB5008212=true`와 UBR 1415가 일치해 설치 검증은 성공했다. 재실행에서는 중복 다운로드/설치하지 않고 `VERIFIED_REUSED`를 기록했다.

## Agent 제어 및 streaming

초기 Guest Control file protocol은 안전한 bootstrap/fallback으로 유지한다. Branch별 TCP transport는 다음 schema로 SQLite에 분리 저장한다.

```text
project/branch/VM UUID
enabled
host 127.0.0.1:<port>
guest port
NAT rule name
firewall rule name
token credential ID
encrypted=false
```

실제 transport:

```text
host endpoint  127.0.0.1:24921
guest port     49821
NAT rule       winbranch-agent-winbranch-it-kb5008212
firewall rule  WinBranch-Agent-winbranch-it-kb5008212
allowed remote 10.0.2.2
token          Credential Manager plaintext / guest SHA-256 verifier
agent hash     1390d2c9ad4de69590e132f1dbf7820ee5f3cc5d66104dbd87e36d3a47cce08c
agent identity LocalSystem SID S-1-5-18
```

`agent_service_call`은 enabled transport가 있으면 TCP를 우선한다. TCP frame은 request identity, event kind/message/data 또는 final structured response를 가진다. stdout/stderr는 line 단위로 flush된다.

Long PowerShell operations는 request ID와 spawned PID를 concurrent registry에 넣는다. Priority control request는 listener의 별도 thread로 계속 수락된다.

- `control.active`: request ID→PID 조회
- `control.cancel`: 선택한 PID의 process tree만 종료
- timeout: 같은 fixed process tree 종료 후 structured failure
- concurrent long operation: `AGENT_BUSY`

실제 streaming smoke:

```text
[agent:tcp-...:operation.started] powershell.branch.execute started
[agent:tcp-...:stdout] [script] stream-smoke:1
[agent:tcp-...:stdout] [script] stream-smoke:2
[agent:tcp-...:stdout] [script] stream-smoke:3
[agent:tcp-...:operation.completed] powershell.branch.execute completed
```

각 line 사이에 750ms delay가 있었고 final response 전에 순서대로 표시됐다. 실행 identity는 `NT AUTHORITY\SYSTEM`, SID `S-1-5-18`이었다.

Security boundary:

- host NAT bind는 loopback 고정
- guest firewall remote address는 NAT gateway 고정
- wildcard/LAN bind 없음
- token plaintext DB 저장 없음
- transport encryption은 아직 없음

따라서 현재 채널은 local host control용이다. 다음 보안 단계 전에는 LAN에 노출하면 안 된다.

## M4 Classic debugger

Store/WinDbgX/guest-local mode는 제거됐다. Legacy serial command 이름은 호환성을 위해 유지한다.

```text
debug enable / disable / status / connection / start / stop
```

실제 검증:

```text
guest BCD debug     Yes
UART slot           0 (COM1)
I/O                 0x3F8
IRQ                 4
server              true
named pipe          \\.\pipe\winbranch-it-kb5008212-kd
machine             Running
host debugger state STOPPED
host PID            null
host debugger count 0
```

`debug connection`은 password를 기본 노출하지 않으며 다음 수동 명령을 반환한다.

```text
windbg.exe -k com:pipe,port=\\.\pipe\winbranch-it-kb5008212-kd,resets=0,reconnect
```

Host debugger 자동 연결은 수행하지 않았다. 관리자 권한 우회도 시도하지 않았다. UART/BCD가 준비됐다는 사실과 debugger가 실제 target에 연결됐다는 사실은 분리한다.

Driver inventory/export/active SYS와 artifact manifest 코드는 유지된다. 현재 fixture에 대한 이번 마지막 검증 범위는 UART/BCD와 agent communication이었으므로 driver collection을 새 agent hash로 다시 실행하는 회귀 인수는 남아 있다.

## 테스트 판정

마지막 검증 명령:

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets --jobs 1
cargo clippy --workspace --all-targets --all-features --jobs 1 -- -D warnings
cargo build --release --workspace --jobs 1
```

결과:

- tests: 45 passed, 0 failed
- clippy: 0 warnings with `-D warnings`
- release build: success
- host free memory before final acceptance: approximately 5.1GB
- one project VM only; three `VBoxHeadless` entries were one VM hardening process tree with the same UUID

## 실제로 남은 항목

1. 수정된 `update.policy.freeze`가 포함된 새 versioned base 생성/봉인 인수
2. 미설치 KB의 전체 download bytes/percent live event 인수
3. 다운로드 중 `control.active`와 `control.cancel` 실제 process-tree 종료 인수
4. TCP mTLS/Windows authentication, reconnect/replay, persistent job journal
5. host classic debugger 수동 elevated 연결 후 true connection marker 확인
6. 최신 agent로 driver inventory/export/artifact 실제 회귀
7. Windows Server 2016 Desktop Experience/Core 실제 ISO 인수

이 항목은 구현 또는 mock만으로 완료 표시하지 않는다.
