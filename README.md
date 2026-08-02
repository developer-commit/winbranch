# WinBranch

WinBranch는 하나의 sealed Windows base guest VM과 cold snapshot에서 control/KB linked clone을 반복 생성하고, classic kernel debugger 설정과 driver/system artifact를 추적하는 Windows x64 연구 환경 자동화 도구입니다.

현재 제품 실행 경로는 Rust만 사용합니다. Python, uv, SSH, WinRM, `virtualbox_rs`, `VBoxManage`에 기능을 위임하지 않습니다. VirtualBox 7.2 C API는 `winbranch-vbox`의 작은 safe façade 뒤에서 고정된 `vbox_raw` 7.2 binding으로 호출합니다.

## 현재 범위

- 로컬 ISO 탐색·fingerprint·`IUnattended::detectIsoOS` 검증
- Windows unattended 설치, Guest Additions 설치, LocalSystem agent 구성
- administrator credential의 Windows Credential Manager 보관과 명시적 열람
- base의 자동 업데이트 정책 동결, kernel debug target 설정, 정상 종료, cold snapshot
- 저장된 snapshot UUID에서만 `MachineState + Link` clone 생성
- Microsoft Update Catalog 기반 KB 검색·다운로드·DISM 설치·재부팅·사후 검증
- VirtualBox UART1 named pipe와 classic WinDbg/KD 외부 연결
- branch allowlist PowerShell, driver inventory/export, artifact manifest
- SQLite checkpoint/resume, cursor, drift detection, ownership 확인, 안전한 삭제
- host-loopback TCP agent 채널, 실시간 stdout/stderr 이벤트, active request 조회와 취소

다음 기능은 제품 범위에서 제거되었습니다.

- Microsoft Store `Microsoft.WinDbg`, WinDbgX, guest-hosted debugger server
- Desktop App Installer/WinGet용 app bundle과 관련 설치 리소스
- Python worker, Paramiko/AsyncSSH, SFTP, SSH NAT forwarding
- UUP/ISO 생성

## 아키텍처

```text
winbranch CLI
├── domain / recipe validation
├── orchestrator / state machine / retry / drift
├── SQLite state, task, artifact provenance
├── winbranch-vbox-backend
│   └── winbranch-vbox safe façade
│       └── pinned vbox_raw 7.2 + VBoxCAPIGlue
└── branch guest VM
    ├── VirtualBox Guest Additions / Guest Control
    └── winbranch-agent.exe (LocalSystem service)
        ├── allowlist operations
        ├── Guest Control file bootstrap/fallback
        └── token-authenticated TCP event/control channel
```

`unsafe`, raw COM pointers, BSTR, SAFEARRAY와 VirtualBox C API 객체는 `crates/winbranch-vbox` 안에서만 사용합니다. façade는 owned `String`, 프로젝트 DTO와 RAII 객체를 반환합니다. HRESULT는 `FAILED(hr)` 규칙으로 판정하고 `S_FALSE`는 성공으로 취급합니다. interface pointer와 out allocation은 정확히 한 번 해제하며, client/thread initialize와 uninitialize는 같은 전용 실행 스레드에서 수행합니다. `IProgress`는 completion, result code와 error info를 함께 확인합니다.

## 호스트 요구사항

- Windows x86_64
- VirtualBox 7.2.x/API 7002
- Rust/Cargo toolchain (`rust-toolchain.toml` 참조)
- Windows 10 x64 또는 Windows Server 2016 x64 ISO
- classic debugger를 연결하려면 호스트 또는 별도 debugger PC의 Windows SDK Debugging Tools

Guest에는 WinDbg를 설치할 필요가 없습니다. guest는 `bcdedit /debug on`과 serial debug target 설정만 가지며, debugger engine과 symbol cache는 외부 호스트에 둡니다. Windows SDK의 Debugging Tools만 설치하는 공식 방법은 [Microsoft Debugging Tools 문서](https://learn.microsoft.com/sk-sk/windows-hardware/drivers/debugger/debugger-download-tools)를 참고하십시오.

## 리소스 안전 제한

Base recipe의 허용 범위는 코드에서 강제됩니다.

```yaml
vm:
  cpu: 4          # 허용: 1..=4
  memory_mb: 3072 # 허용: 2048..=4096
  disk_gb: 32     # 정확히 32

resources:
  max_running_branches: 1
  min_host_free_after_start_mb: 4096
```

사용자는 이 범위 안에서 CPU/RAM을 직접 조정할 수 있습니다. WinBranch는 VM 시작 전에 `VM memory + min_host_free_after_start_mb`를 검사하고, 프로젝트에서 동시에 실행되는 branch guest VM을 하나로 제한합니다. VirtualBox의 동일 VM hardening child process 여러 개는 여러 VM으로 계산하지 않습니다.

## 빌드와 정적 검증

메모리 사용량을 제한하기 위해 항상 단일 Cargo job을 권장합니다.

```powershell
cargo fmt --all -- --check
cargo test --workspace --all-targets --jobs 1
cargo clippy --workspace --all-targets --all-features --jobs 1 -- -D warnings
cargo build --release --workspace --jobs 1
```

제품 바이너리는 다음 위치에 생성됩니다.

```text
target\release\winbranch.exe
target\release\winbranch-agent.exe
```

## Credential 모델

Windows 설치 administrator password와 agent TCP token의 평문은 SQLite, YAML, 로그에 저장하지 않습니다.

- guest administrator: Windows Credential Manager service `winbranch`
- agent TCP token: Windows Credential Manager service `winbranch-agent-control`
- SQLite: credential ID와 username/token reference만 보관
- guest: TCP token의 SHA-256 verifier만 보관

Credential은 명시적으로 설정하거나 프로그램이 강한 값을 생성하게 둘 수 있습니다.

```powershell
.\target\release\winbranch.exe credential set winbranch-lab-admin --username winbranch
.\target\release\winbranch.exe credential show winbranch-lab-admin
```

`credential show`는 제품 사용자가 요청했을 때 실제 password를 표시합니다. 화면 공유, CI log, shell transcript에 노출되지 않도록 주의하십시오. `debug connection --show-credential`도 같은 명시적 동작이며 기본 출력에는 password가 없습니다.

## ISO 등록과 확인

```powershell
.\target\release\winbranch.exe iso scan
.\target\release\winbranch.exe iso register .\Windows.iso
.\target\release\winbranch.exe iso list
.\target\release\winbranch.exe iso inspect <iso-id>
```

등록 정보에는 canonical path, size, SHA-256, detected OS type/version/edition/language, image index와 unattended 지원 여부가 포함됩니다. 같은 path의 hash가 바뀌면 자동 교체하지 않고 drift로 기록합니다. ISO는 이동·수정·삭제하지 않습니다.

## Base 생성과 재개

예시는 `recipes/base-minimal.example.yaml`과 `recipes/integration-windbg-v1-base.yaml`에 있습니다.

```powershell
.\target\release\winbranch.exe base create --spec .\recipes\base-minimal.example.yaml
.\target\release\winbranch.exe base resume <base-id> --project <project>
.\target\release\winbranch.exe base status <base-id> --project <project>
```

`base create`/`resume`은 다음 순서를 checkpoint별로 검증합니다.

1. VirtualBox runtime/binding 7.2와 ISO fingerprint 검증
2. VM, Normal VDI, SATA/DVD/NAT, boot order 생성
3. `IUnattended` Windows 설치와 Guest Additions 설치
4. administrator credential을 이용한 Guest Control 준비
5. Setup이 만든 `/RL HIGHEST` LocalSystem bootstrap task로 agent service 설치
6. `whoami /groups`, `net session`, SID `S-1-5-18`로 elevation 검증
7. `update.policy.freeze` 적용
8. `debug.enable`로 BCD kernel debug와 COM1/115200 설정
9. OS identity, Guest Additions와 agent hash 검증
10. ISO 분리, HDD boot 복구, 정상 종료
11. PoweredOff/non-Saved 상태에서 `frozen-base` snapshot 정확히 한 개 생성
12. VM/snapshot/root medium UUID와 ownership marker 저장 후 `SEALED`

자동 업데이트 동결은 Windows Update 자체를 영구 비활성화하지 않습니다. 정책은 `NoAutoUpdate=1` (`Configure Automatic Updates: Disabled`)이고 `wuauserv`는 `Manual/Stopped`입니다. 따라서 WinBranch가 요청한 DISM/MSU servicing은 계속 허용됩니다.

Base는 `[SEALED]` 이름과 `/WinBranch/Templates` group으로 표시됩니다. base current state를 branch source로 사용하지 않으며 저장된 offline snapshot UUID만 사용합니다.

## Branch와 KB

```powershell
.\target\release\winbranch.exe branch create `
  --base <base-id> `
  --kb KB5008212 `
  --name <branch-id> `
  --project <project>

.\target\release\winbranch.exe use <branch-id> --project <project>
.\target\release\winbranch.exe current --project <project>
.\target\release\winbranch.exe status --branch <branch-id> --project <project>
```

KB가 없는 branch는 control branch입니다. KB branch는 OS family/release/build/architecture/product/title을 기준으로 후보를 필터링하며 검색 첫 항목을 임의 선택하지 않습니다. Windows 10 2004 RTM의 KB5008212처럼 SSU prerequisite가 필요한 경우 KB5005260을 먼저 선택·검증합니다.

Agent의 `update.search`, `update.download`, `update.verify`는 guest-side timeout과 process-tree PID를 가집니다. 다운로드는 부분 파일 Range resume, size, Catalog SHA-1과 SHA-256을 검증하고 약 2초 간격으로 bytes/total/percent event를 전송합니다. 재부팅 후 hotfix/package/build/UBR을 다시 확인하며, 이미 설치된 KB는 `VERIFIED_REUSED`로 재사용합니다.

## Branch PowerShell

```powershell
.\target\release\winbranch.exe branch powershell `
  --script .\diagnostics\kb-verify.ps1 `
  --branch <branch-id> `
  --timeout-seconds 120 `
  --project <project>
```

이 기능은 base가 아니라 `READY`, `FAILED`, `NEEDS_USER_ACTION` branch에만 허용됩니다. 스크립트는 content-addressed path로 복사되고 SHA-256이 다시 검증되며 LocalSystem agent가 PowerShell AST를 검사합니다. shutdown/reboot, service/BCD/task 변경, nested shell, dynamic invocation, WinBranch/Guest Additions control resource 변경은 차단합니다.

실행 중 stdout/stderr 각 줄은 다음 형식으로 즉시 stderr에 출력됩니다.

```text
[agent:tcp-<request-id>:operation.started] powershell.branch.execute started
[agent:tcp-<request-id>:stdout] [script] first line
[agent:tcp-<request-id>:stdout] [script] second line
[agent:tcp-<request-id>:operation.completed] powershell.branch.execute completed
```

최종 JSON에는 동일 request의 exit code, 전체 stdout/stderr, 실행 계정, SID, guest path와 script hash가 포함됩니다.

## Agent TCP 채널

Guest Control request/result file polling은 bootstrap과 fallback으로 남아 있습니다. Branch가 준비된 뒤에는 TCP transport를 활성화하여 장기 작업의 black-box 대기를 제거할 수 있습니다.

```powershell
.\target\release\winbranch.exe agent tcp enable `
  --branch <branch-id> --host-port 24921 --guest-port 49821 --project <project>

.\target\release\winbranch.exe agent tcp status --branch <branch-id> --project <project>
.\target\release\winbranch.exe agent tcp active --branch <branch-id> --project <project>
.\target\release\winbranch.exe agent tcp cancel <tcp-request-id> --branch <branch-id> --project <project>
.\target\release\winbranch.exe agent tcp disable --branch <branch-id> --project <project>
```

설계 특성:

- host endpoint는 `127.0.0.1`에만 bind한 VirtualBox NAT redirect
- guest firewall은 NAT gateway `10.0.2.2`에서 오는 project-owned port만 허용
- rule 이름, port, branch/VM ownership과 token credential ID를 SQLite에 분리 저장
- token 원문은 Credential Manager에만 저장하고 guest는 SHA-256 verifier만 유지
- operation event와 최종 response가 한 TCP connection에서 양방향 교환
- listener는 별도 thread이므로 long operation 중에도 `health`, `status`, `active`, `cancel`, `shutdown`, `reboot` 제어 가능
- 하나의 non-priority long operation만 허용하며 중복 요청은 `AGENT_BUSY`
- active request는 request ID→fixed process PID로 조회, cancel은 해당 process tree만 종료
- `disable`은 guest firewall을 제거하고 정상 종료한 뒤 powered-off 상태에서 owned NAT rule만 제거하며, 원래 실행 중이던 branch를 다시 시작

현재 TCP payload encryption은 구현 전입니다. endpoint가 host loopback이고 token 인증·방화벽·NAT ownership이 강제되지만 평문 transport이므로 LAN/wildcard address로 재바인딩하면 안 됩니다. 장기 확장 항목은 mTLS 또는 Windows 인증 채널, persistent job journal, reconnect/replay와 back-pressure입니다.

## Classic kernel debugging

WinBranch의 유일한 debugger mode는 외부 classic debugger와 VirtualBox UART named pipe입니다.

```powershell
.\target\release\winbranch.exe debug enable --branch <branch-id> --project <project>
.\target\release\winbranch.exe debug status --branch <branch-id> --project <project>
.\target\release\winbranch.exe debug connection --branch <branch-id> --project <project>
.\target\release\winbranch.exe debug disable --branch <branch-id> --project <project>
```

`debug connection`은 named pipe, COM port, baud rate, 수동 host command, credential reference를 출력합니다. serial named-pipe mode에는 debugger TCP port나 debugger password가 없습니다. Guest administrator password가 필요할 때만 `--show-credential`을 명시하십시오.

현재 실제 branch의 수동 연결 예:

```powershell
windbg.exe -k com:pipe,port=\\.\pipe\winbranch-it-kb5008212-kd,resets=0,reconnect
```

이 명령은 관리자로 연 별도 터미널에서 사용자가 직접 실행해야 합니다. WinBranch의 실제 인수 테스트는 권한을 우회하거나 자동 연결하지 않았습니다. `debug start/stop` legacy 명령은 호환성을 위해 유지되지만 host debugger process를 변경하므로 의도를 확인한 뒤 사용하십시오.

Kernel debugger가 연결됐는지는 `debug status`의 UART/BCD만으로 판정하지 않습니다. host debugger log에서 실제 connection marker가 확인되어야 `CONNECTED`입니다.

## Driver와 artifact

```powershell
.\target\release\winbranch.exe driver inventory --branch <branch-id> --project <project>
.\target\release\winbranch.exe driver collect --service <service-name> --branch <branch-id> --project <project>
.\target\release\winbranch.exe collect --branch <branch-id> --project <project>
```

Inventory는 service/device/OEM INF/provider/class/version/signer/active SYS 상태를 구조화합니다. Collection은 Driver Store package와 active binary를 구분하고 Authenticode, file size/SHA-256, VM UUID, KB state와 recipe hash provenance를 기록합니다.

```text
artifacts/<branch-id>/
├── manifest.json
├── system/
├── drivers/
├── debug/
└── logs/
```

## 안전한 종료와 삭제

실행 중 branch의 primary framebuffer를 PNG로 확인할 수 있습니다. `--output`을 생략하면 `artifacts/<branch>/screenshots/` 아래에 timestamp 이름으로 저장합니다. 기존 파일은 덮어쓰지 않습니다.

```powershell
.\target\release\winbranch.exe branch screenshot `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

PoweredOff branch를 다시 시작하거나 이미 실행 중인 branch readiness를 멱등 검증하려면 다음 명령을 사용하십시오.

```powershell
.\target\release\winbranch.exe branch start `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

`branch start`는 Saved state를 암묵적으로 버리지 않으며 VM UUID/이름, 동시 실행 수, host memory, Guest Additions와 LocalSystem agent health를 모두 확인합니다. 이미 Running이면 새 launch를 만들지 않고 `already_running: true`를 반환합니다.

현재 branch를 정상 종료하려면 다음 제품 명령을 사용하십시오.

```powershell
.\target\release\winbranch.exe branch stop `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1
```

Agent `shutdown`이 우선이며, Guest Additions와 ACPI power button은 제한된 fallback입니다. 강제 power-off는 정상 종료 성공으로 취급하지 않습니다.

Guest가 boot/bugcheck 등으로 응답하지 않을 때만 `--force`를 명시할 수 있습니다. 이 경로는 VM UUID, clone name, project ownership marker를 모두 확인한 뒤 해당 branch만 즉시 power-off하며 Saved state는 암묵적으로 버리지 않습니다.

```powershell
.\target\release\winbranch.exe branch stop `
  --branch winbranch-it-kb5008212 `
  --project winbranch-integration-windbg-v1 `
  --force
```

삭제는 cold PoweredOff, project ownership marker와 UUID를 모두 확인하고 `--confirm`이 있어야 진행합니다.

```powershell
.\target\release\winbranch.exe destroy <branch-id> --confirm --project <project>
.\target\release\winbranch.exe base destroy <base-id> --confirm --project <project>
```

Base/snapshot/branch/ISO는 테스트 완료 후 자동 삭제하지 않습니다. snapshot은 backup이 아니므로 별도 full clone 또는 golden backup을 보관하십시오.

## 2026-08-03 실제 검증 fixture

다음 값은 hard-coded fixture가 아니라 실제 `detectIsoOS`, SQLite와 live VirtualBox 상태를 교차 확인한 결과입니다.

| 항목 | 실제 값 |
|---|---|
| ISO ID | `iso-7b038bd0-ac11-44f9-898a-78b40af0d920` |
| ISO size | `4,171,507,712` bytes |
| ISO SHA-256 | `2deea81eed9cf424d9993f2e2eb75befa9cf092d840ef95739f28c2d02875411` |
| Detected OS | `Windows10_64`, `10.0.19041.1`, Professional, en-US, image 1 |
| Base VM UUID | `0f51dd40-0af3-4912-947c-ab36499bda11` |
| Root medium UUID | `15766ba2-5b87-4a78-a01a-456917974902` |
| Cold snapshot UUID | `02fc89f0-1fad-4717-a204-5f9914c54d38` |
| Branch VM UUID | `a729842d-a56c-4c40-b499-b3f5cb6cc234` |
| Differencing medium UUID | `287d9672-7569-42cf-a7c8-a9d7907ac678` |
| Branch MAC | `080027D76866` |
| KB | `KB5008212`, `VERIFIED_REUSED`, build 19041 UBR 1415 |
| Debug pipe | `\\.\pipe\winbranch-it-kb5008212-kd` |
| Agent TCP | `127.0.0.1:24921` → guest `49821` |
| Latest agent hash | `1390d2c9ad4de69590e132f1dbf7820ee5f3cc5d66104dbd87e36d3a47cce08c` |

실제 상태:

- base: `SEALED`, PoweredOff, drift 없음
- branch: `READY`, Running, drift 없음
- BCD: `debug Yes`
- UART1: I/O `0x3F8`, IRQ 4, server named pipe enabled
- host classic debugger processes: `windbg.exe`, `windbgx.exe`, `kd.exe`, `cdb.exe` 합계 0
- agent: LocalSystem/SID `S-1-5-18`, TCP health/active/status와 live stdout smoke 성공
- Cargo: 전체 45 tests 통과, clippy warnings 0, release workspace build 성공 (`--jobs 1`)

제약과 미완료 실제 인수:

- 이 base는 정책 수정 전에 sealed되어 base snapshot 안의 `wuauserv` start mode가 과거 값일 수 있습니다. Branch resume가 실제로 `Manual/Stopped + NoAutoUpdate=1`로 수리했으며, 다음 versioned base 생성은 수정된 정책을 처음부터 적용합니다. Immutable base를 몰래 수정하지 않았습니다.
- 649.4MB KB는 이미 설치된 상태에서 최신 agent로 갱신됐으므로 phase/stdout streaming은 실VM 검증됐지만 전체 MSU의 bytes/percent streaming은 unit/contract 검증만 완료했습니다. 미설치 KB branch에서 추가 인수가 필요합니다.
- TCP cancel은 fixed PID-tree 구현과 unit/active 조회가 검증됐지만 실제 대용량 다운로드 도중 cancel 인수는 아직 수행하지 않았습니다.
- host classic debugger 연결은 관리자 권한이 필요하므로 자동 실행하지 않았고 실제 `CONNECTED` 판정은 사용자 수동 연결 후 확인해야 합니다.
- Windows Server 2016 Desktop Experience/Core의 실제 ISO 인수는 아직 수행하지 않았습니다.

더 상세한 구현 판정과 다음 단계는 `docs/IMPLEMENTATION.md`, `docs/IMPLEMENTATION_PLAN.md`를 참고하십시오.
