# WinBranch

WinBranch는 하나의 sealed Windows base guest VM과 cold snapshot에서 linked clone 분기를 만들고, 분기별 KB·classic kernel debugging·driver·artifact 작업을 재현하는 Windows 연구 환경 오케스트레이터입니다.

현재 커널 디버깅 전송은 **VirtualBox UART1 serial named pipe만 지원**합니다. KDNET, UDP relay, project-owned host-only NIC, Store/AppX WinDbg는 제품 코드와 CLI에서 제거했습니다. 네트워크 커널 디버깅은 향후 별도 transport backend로 설계할 수 있지만 현재 구현·명령·상태·리소스는 없습니다.

상태 해석, memory reserve, recipe 상대 경로, artifact 실패 복구의 현재 계약은 [UX 가이드라인](docs/UX_GUIDELINES.md)을 참고합니다. 전체 단계와 아직 구현하지 않은 경계는 [UX 리팩터링 계획](docs/UX_REFACTORING_PLAN.md)에 정리되어 있습니다.

## 현재 구성

```text
winbranch CLI
├── domain / recipe validation
├── orchestrator / resume / drift / resource ownership
├── SQLite state / task / artifact / credential
├── hypervisor-neutral HypervisorBackend DTO/trait
│   └── VirtualBox backend
│       └── winbranch-vbox safe façade
│           └── pinned vbox_raw + VirtualBox 7.2 C API
└── VirtualBox Guest Control
    └── LocalSystem winbranch-agent service
```

- Host: Windows x86_64
- VirtualBox: 7.2.x, API 7002
- Guest: Windows 10 x64, Windows Server 2016 x64
- ISO: 사용자가 제공한 로컬 ISO
- Debugger: host에 별도로 설치된 Windows SDK의 classic `kd.exe`/`windbg.exe`
- Guest transport: Guest Control과 선택적 mTLS agent TCP
- Kernel debug transport: UART1 named pipe, IRQ 4, I/O `0x3F8`, 115200 baud

제품 실행 경로에는 Python, uv, SSH, `virtualbox_rs`, `VBoxManage`, Store WinDbg가 없습니다. raw pointer, BSTR, SAFEARRAY, COM lifecycle과 `unsafe`는 `winbranch-vbox`에만 둡니다.

## 권한 경계

먼저 현재 터미널의 역할을 확인합니다.

```powershell
& .\target\release\winbranch.exe privilege status
```

일반 사용자 Medium-integrity PowerShell에서 실행해야 하는 명령:

- ISO 등록·검사
- base/branch 생성·재개·시작·정지·삭제
- Guest Control과 agent 작업
- NAT NIC1, UART, screenshot, driver, file, artifact
- `debug enable`, `debug disable`, `debug status`

관리자 High-integrity PowerShell에서만 실행하는 명령:

- `debug start`
- `debug stop`
- 사용자가 직접 실행하는 classic KD/WinDbg 연결 명령

WinBranch는 VirtualBox VM 제어를 관리자 터미널에서 거부합니다. 관리자와 일반 사용자 VBoxSVC session이 섞여 VM ownership/session이 꼬이는 것을 막기 위한 계약입니다. 반대로 host debugger process 제어는 관리자 터미널에서만 허용하며 이 코드 경로는 VirtualBox backend를 초기화하거나 VM을 시작하지 않습니다.

## 빌드와 검증

Rust/Cargo와 VirtualBox 7.2가 설치된 일반 PowerShell에서 실행합니다. 빌드와 테스트는 메모리 급증을 피하도록 한 job만 사용합니다.

```powershell
cargo fmt --all -- --check
cargo test --workspace --all-targets --offline --jobs 1
cargo clippy --workspace --all-targets --all-features --offline --jobs 1 -- -D warnings
cargo build --release --workspace --offline --jobs 1
```

`--offline`은 dependency가 이미 준비된 현재 workspace 기준입니다. 새 환경에서 crate download가 필요하면 해당 옵션을 제거합니다.

## 공통 옵션

CLI는 같은 실행 경로를 두 가지 방식으로 제공합니다. 기본값은 사람이 쓰기 위한 간편 모드이고, `--explicit`는 스크립트·CI·다른 프로그램이 쓰기 위한 결정적 호출 모드입니다. 두 모드 모두 같은 orchestrator와 infrastructure 메서드를 호출하며, VM·SQLite·Guest Control 동작은 달라지지 않습니다.

모든 global option은 **최상위 명령 앞이나 가장 안쪽 subcommand 뒤 어디에나** 놓을 수 있습니다. 따라서 아래 두 호출은 같습니다.

```powershell
& $wb --state-db state\winbranch.db status
& $wb status --state-db state\winbranch.db
```

```text
--workspace <PATH>       workspace 기준 경로, 기본값 .
--state-db <PATH>        SQLite 경로, 기본값 state/winbranch.db
--project <PROJECT_ID>   대상 project
--explicit               project 자동 선택을 금지하는 자동화 계약
--json                   JSON 출력
--safe <FREE_MIB>        recipe의 host 여유 메모리 값을 이번 실행에서 override
```

### 간편 모드

상태 DB에 project가 정확히 하나이면 `--project`를 생략합니다. branch 대상 명령에서 `--branch`까지 생략하면 그 project의 cursor를 사용합니다. project가 없거나 둘 이상이면 임의 선택하지 않고 가능한 project와 해결 방법을 오류로 출력합니다.

```powershell
$wb = ".\target\release\winbranch.exe"

& $wb status
& $wb current
& $wb branch start
& $wb debug status
& $wb branch screenshot --output .\screen.png
```

### 명시적 자동화 모드

`--explicit`를 사용한 project 범위 명령은 `--project`가 반드시 필요합니다. branch를 지정하지 않은 명령의 기존 cursor 의미는 유지되지만, 자동화에서는 재현성을 위해 `--branch`도 명시하는 것을 권장합니다. JSON을 소비하는 호출자는 `--json`을 함께 사용합니다.

```powershell
& $wb status `
  --explicit `
  --workspace . `
  --state-db state\winbranch.db `
  --project winbranch-integration `
  --branch control `
  --json
```

기본 실행도 recipe의 `resources.min_host_free_after_start_mb`를 사용해 VM 시작 전 여유 메모리를 검사합니다. recipe에서 생략하면 4096 MiB가 적용됩니다. `--safe 2048`은 검사를 켜는 옵션이 아니라 이번 실행에서 reserve를 2048 MiB로 바꾸는 override입니다. recipe의 VM 상한은 CPU 4, RAM 4096 MiB, disk 32 GiB이며 동시에 실행하는 branch는 1개입니다.

메모리 보호를 포함한 간편 모드 예시:

```powershell
& $wb branch start --safe 2048
```

## Credential

```powershell
& $wb credential set <credential-id> --username winbranch
& $wb credential show <credential-id>
```

Windows 설치용 관리자 비밀번호는 강하게 생성하거나 사용자가 입력합니다. 현재 선택된 정책에 따라 username과 secret은 SQLite `plaintext_credentials`에 저장되어 resume 멱등성을 유지하고, `credential show`로 사용자가 복구할 수 있습니다. DB와 backup을 credential material로 취급하고 ACL과 disk encryption으로 보호해야 합니다. 일반 로그와 artifact에는 비밀번호를 출력하지 않습니다.

## ISO

```powershell
& $wb iso scan
& $wb iso register .\windows.iso
& $wb iso list
& $wb iso inspect <iso-id>
```

등록 시 canonical path, size, SHA-256과 VirtualBox `IUnattended::detectIsoOS` 결과를 저장합니다. 같은 경로의 hash가 바뀌면 자동 교체하지 않고 drift로 처리합니다. ISO는 이동·수정·삭제하지 않습니다.

## Base guest VM

```powershell
& $wb base create --spec .\recipes\integration-windbg-v1-base.yaml
& $wb base resume <base-id> --spec .\recipes\integration-windbg-v1-base.yaml
& $wb base status <base-id>
& $wb base destroy <base-id> --confirm
```

`base create`의 정상 경로:

1. ISO fingerprint와 unattended metadata 검증
2. Normal dynamic VDI, SATA, DVD, NAT NIC1, CPU/RAM/firmware 구성
3. `IUnattended` Windows 설치와 Guest Additions 구성
4. 관리자 credential로 Guest Control 준비 확인
5. `winbranch-agent.exe`를 LocalSystem service로 설치
6. `whoami /groups`, `net session`, LocalSystem SID로 elevation 검증
7. recovery prompt 억제, Automatic Updates 정책 freeze, serial kernel debug boot 설정
8. ISO 분리, HDD-first 복구, 정상 종료
9. PoweredOff/non-Saved 확인 후 `frozen-base` cold snapshot 생성
10. VM/snapshot/medium UUID와 ownership marker를 저장하고 SEALED 처리

base medium은 `Normal`이며 current machine state에서 clone하지 않습니다. linked clone은 저장된 snapshot UUID의 `MachineState + Link`만 사용합니다.

## Branch guest VM

```powershell
& $wb branch create --base <base-id> --name control
& $wb branch create --base <base-id> --kb KB5008212 --name kb5008212
& $wb branch resume kb5008212
& $wb branch start --branch control
& $wb branch identity --branch control
& $wb branch stop --branch control
& $wb branch stop --branch control --force
& $wb branch screenshot --branch control --output .\screen.png
& $wb branch destroy control --confirm
```

`branch create`는 새 branch를 만드는 명령입니다. 같은 ID의 미완료 branch가 이미 있으면 VM 또는 guest 부수효과 전에 `BRANCH_RESUME_REQUIRED`로 멈추고 정확한 `branch resume <branch-id> --project <project>` 명령을 안내합니다. 이미 `READY`인 branch에 대한 멱등 검증 재실행만 기존 script 호환 경로로 유지되며, 결과의 `execution_mode=VERIFY_EXISTING_COMPATIBILITY`와 warning에 이 사실이 표시됩니다. 중단·실패·KB 선택 뒤에는 처음의 `branch create` 인자를 재구성하지 말고 저장된 recipe와 resource를 사용하는 `branch resume`을 실행하십시오.

`branch stop`은 agent를 통한 정상 종료를 우선합니다. `--force`는 project ownership, VM UUID와 machine state를 검사한 뒤에만 VirtualBox power-down을 사용합니다. Saved state를 정상 종료로 간주하지 않습니다.

현재 branch cursor:

```powershell
& $wb use control
& $wb current
& $wb status
& $wb status --branch control
```

`--branch`를 생략한 branch 대상 명령은 cursor를 사용합니다.

### Windows 버전 확인

```powershell
# 사람이 읽기 쉬운 요약
& $wb branch identity --branch <branch> --project <project>

# 원본 registry/CIM identity, VM UUID와 정규화 결과 전체
& $wb branch identity --branch <branch> --project <project> --json
```

실행 중인 branch는 Guest Additions와 LocalSystem `winbranch-agent`를 통해 현재 guest를 직접 조회합니다. 출력에는 Caption, Windows family, DisplayVersion, `build.UBR`, edition, architecture, installation type과 identity consistency가 서로 다른 줄로 표시됩니다. Windows 11에서도 registry의 `ProductName`이 `Windows 10`으로 남을 수 있으므로 family 판정은 `Win32_OperatingSystem.Caption`과 build를 우선하며, 이 호환성 값은 warning으로만 보고합니다.

이 명령은 VM을 암묵적으로 시작하지 않습니다. PoweredOff branch에서는 마지막 branch identity 또는 sealed base identity를 반환하고 `stored, not live` 경고를 명확히 표시합니다. 현재 값을 확인하려면 `branch start` 후 다시 실행하십시오. `--json` 출력의 `source`는 `live_agent`, `stored_branch`, `stored_sealed_base` 중 하나입니다.

### KB 후보 선택과 안전한 거부

KB 선택기는 카탈로그의 첫 항목을 선택하지 않습니다. guest identity를 Windows 10, Windows 11 또는 연도별 Windows Server family, release, build/UBR, x64/arm64/x86 profile로 정규화한 뒤 각 후보에 다음 gate를 모두 적용합니다.

- 요청 KB 번호와 package type(일반 update 또는 Servicing Stack Update)
- 정확한 OS family와 catalog `Products`
- Windows client의 정확한 `Version <release>` 일치
- guest와 candidate architecture의 정확한 일치
- preview, Dynamic Update, .NET 및 암묵적 enablement package 제외
- 유효하고 중복되지 않은 catalog GUID

후보가 정확히 하나일 때만 다운로드로 진행합니다. 0개 또는 여러 개이면 `NEEDS_USER_ACTION`으로 멈추며, catalog가 반환한 원본 후보를 버리지 않습니다. SQLite `kb_state.diagnostics.evaluations`에는 각 후보의 `eligible` 값과 `release mismatch`, `architecture mismatch`, family/product/GUID 문제 등의 탈락 사유가 저장됩니다. 따라서 “필터 결과 0개”만 남는 블랙박스 거부가 발생하지 않습니다.

### 제한된 branch PowerShell

```powershell
& $wb branch powershell --script .\diagnostics\inspect.ps1 `
  --branch control --project <project> --timeout-seconds 120
```

스크립트는 SHA-256 검증 후 LocalSystem agent가 실행하고 stdout/stderr event를 실시간 전달합니다. 상태를 망가뜨릴 수 있는 reboot/shutdown/service control, nested shell, dynamic invocation, `bcdedit`, WinBranch/Guest Additions control resource 변경은 차단합니다. 커널 디버깅 변경은 반드시 전용 `debug` 명령을 사용합니다.

## Classic serial kernel debugging

시리얼 파이프 기능은 다음의 평평한 명령 구조만 제공합니다.

```powershell
& $wb debug enable     --project <project> --branch <branch>
& $wb debug status     --project <project> --branch <branch>
& $wb debug connection --project <project> --branch <branch>
& $wb debug start      --project <project> --branch <branch>
& $wb debug stop       --project <project> --branch <branch>
& $wb debug disable    --project <project> --branch <branch>
```

### Base가 준비하는 것과 branch가 추가로 준비하는 것

Base sealing 직전에 LocalSystem agent가 guest에서 다음을 실행하고 `debug Yes`를 검증합니다.

```bat
bcdedit /debug on
bcdedit /dbgsettings serial debugport:1 baudrate:115200
```

그 상태로 Windows를 정상 종료하고 cold snapshot을 만들기 때문에 모든 linked clone은 guest BCD의 kernel-debug target 설정을 상속합니다. 하지만 base 생성 경로는 VirtualBox UART1이나 named pipe를 구성하지 않습니다. 같은 pipe를 base snapshot에 넣으면 모든 branch가 같은 이름을 상속해 충돌하기 때문입니다.

```text
base create
└─ guest BCD: debug on + serial COM1/115200

branch debug enable
├─ guest BCD를 다시 멱등 검증
├─ VirtualBox UART1 활성화
├─ branch 고유 named pipe 구성
└─ SQLite branch debug marker 저장

debug connection/start
└─ host debugger 연결 정보 또는 kd.exe process
```

따라서 문서에서 말하는 base의 `serial kernel debug boot 설정`은 **guest BCD target 준비**를 뜻합니다. Branch에서 host debugger를 실제로 연결할 수 있는 완성된 serial pipeline을 뜻하지 않습니다.

| 계층 | Base snapshot에 포함 | `debug enable` 성공 후 |
|---|---:|---:|
| Guest BCD `debug on` | 예 | 예, 재검증 |
| Guest serial dbgsettings | 예 | 예, 재검증 |
| VirtualBox UART1 | 아니요 | 예 |
| Branch 고유 named pipe | 아니요 | 예 |
| DB `guest_debug_enabled` marker | 아니요 | 예 |
| Host KD/WinDbg process | 아니요 | 별도 실행 필요 |
| 실제 debugger 연결 확인 | 아니요 | 현재 자동 확인하지 않음 |

새 branch의 DB는 `guest_debug_enabled=false`, `host_debugger_state=STOPPED`, `debug_pipe=null`, `windbg_pid=null`로 시작합니다. 따라서 새 branch에서는 live BCD가 `debug Yes`이면서 DB marker는 false이고 UART는 disabled인 상태가 가능합니다. 이 marker는 단순 BCD 값이 아니라 “WinBranch가 branch별 BCD+UART pipeline을 끝까지 검증했다”는 의미입니다.

### `debug enable`을 실행할 때 VM을 미리 꺼야 하는가

아닙니다. 사용자가 branch guest VM을 미리 종료할 필요가 없습니다. `debug enable`은 **Running과 cold PoweredOff를 모두 입력 상태로 지원**하고, 필요한 부팅·정상 종료·UART 변경·재부팅을 WinBranch가 직접 순서대로 수행합니다. 명령이 성공하면 branch guest VM은 최종적으로 **Running** 상태입니다.

| 명령 시작 시 VM 상태 | WinBranch 동작 | 성공 시 상태 |
|---|---|---|
| `Running` | 현재 agent로 BCD를 설정하고 정상 종료한 뒤 UART1을 구성하고 다시 부팅 | `Running` |
| `PoweredOff` | VM을 먼저 부팅해 Guest Additions와 agent를 준비한 뒤 BCD 설정 → 정상 종료 → UART1 구성 → 재부팅 | `Running` |
| `Saved` | saved state를 암묵적으로 버리지 않고 오류로 중단 | 변경하지 않음 |
| Paused, Stuck 등 Running/PoweredOff 이외 | 안전하게 자동 처리할 수 없으므로 오류로 중단 | 가능한 한 기존 상태 보존 |

여기서 VM power state와 WinBranch branch lifecycle state는 구분해야 합니다. 전원 측면에서는 Running/PoweredOff를 모두 지원하지만, update install·reboot·collect 같은 다른 operation이 실행 중일 때 `debug enable`을 동시에 실행해서는 안 됩니다. 일반적으로 KB 검증이 끝난 안정된 branch에서 실행합니다. `NEEDS_USER_ACTION` branch라면 먼저 해당 KB 후보·prerequisite 문제를 해결하십시오. `debug enable`은 KB 작업을 재개하거나 해결하는 명령이 아닙니다.

PoweredOff VM을 한 번 부팅하는 이유는 guest BCD를 offline disk 편집이나 보안 우회로 변경하지 않고, 인증된 Guest Control과 LocalSystem `winbranch-agent`의 allowlist `debug.enable` operation으로 적용하기 위해서입니다. VirtualBox UART hardware 설정은 반대로 write session이 가능한 **cold PoweredOff 구간에서만** 변경합니다.

실제 내부 순서는 다음과 같습니다.

1. project ownership, branch record와 VM UUID를 확인합니다.
2. VM이 PoweredOff이면 한 VM 제한과 해석된 recipe/`--safe` 메모리 정책을 확인한 뒤 시작합니다.
3. Guest Additions와 LocalSystem agent가 준비될 때까지 기다립니다.
4. 저장된 branch 관리자 credential로 agent operation을 인증합니다.
5. guest에서 `bcdedit /debug on`과 serial debugport 1, 115200 baud 정책을 적용합니다.
6. `debug.status`로 재부팅 전 BCD 상태를 읽습니다.
7. agent를 통해 Windows 정상 종료를 요청하고 cold `PoweredOff`를 기다립니다. Saved state는 성공으로 간주하지 않습니다.
8. VirtualBox UART1을 IRQ 4, I/O `0x3F8`, branch 전용 `\\.\pipe\<branch-id>-kd`, server mode로 구성합니다.
9. VM을 다시 시작하고 Guest Additions와 agent readiness를 재검증합니다.
10. guest BCD의 `debug Yes`를 다시 확인한 뒤에만 SQLite debug state를 성공으로 기록합니다.

base 생성 단계에서도 BCD kernel debugging을 켜므로 linked clone이 `debug Yes`를 상속할 수 있습니다. 그래도 branch별 고유 UART named pipe와 VirtualBox hardware 상태는 snapshot에서 자동으로 완성된 것으로 간주하지 않습니다. 각 branch에서 `debug enable`을 실행해 BCD와 UART를 함께 멱등 검증해야 합니다.

이 명령은 host의 `kd.exe`, `windbg.exe`를 실행하지 않으며 guest에도 debugger를 설치하지 않습니다. Host debugger process 제어와 수동 연결은 별도 단계입니다.

권장 실행 순서:

```powershell
# 일반 사용자, Medium-integrity PowerShell
& $wb debug enable --branch <branch> --safe 2048
& $wb debug status --branch <branch>
& $wb debug connection --branch <branch>

# 여기서부터 별도의 관리자 PowerShell에서 사용자가 classic KD/WinDbg를 연결
```

project가 하나면 `--project`는 생략할 수 있습니다. 여러 project가 있거나 자동화 호출이면 다음처럼 명시합니다.

```powershell
& $wb debug enable `
  --explicit `
  --project <project> `
  --branch <branch> `
  --state-db state\winbranch.db `
  --safe 2048 `
  --json
```

`--safe` 자체는 선택 사항이지만 메모리 검사는 항상 수행됩니다. 옵션을 생략하면 recipe 값 또는 기본 4096 MiB를 사용하고, 지정하면 PoweredOff VM을 시작할 때 guest RAM 외에 override한 host 여유 메모리가 남는지 검사합니다. `debug enable` 도중에는 VM을 VirtualBox GUI, 작업 관리자 또는 다른 WinBranch process로 동시에 종료·일시정지하지 마십시오. write session과 state checkpoint가 경쟁할 수 있습니다.

성공 후 VM을 계속 실행하고 싶지 않으면 debugger가 연결되지 않은 것을 확인한 다음 일반 PowerShell에서 다음 순서로 정상 종료합니다.

```powershell
& $wb debug status --branch <branch>
& $wb branch stop --branch <branch>
```

`debug enable`이 중간 실패하면 VM을 임의 삭제하거나 VDI를 지우지 않습니다. 먼저 `status --branch <branch> --json`과 `debug status --branch <branch> --json`으로 VM power state, BCD 확인 가능 여부, UART와 마지막 checkpoint를 확인합니다. VM이 정상적인 Running 또는 PoweredOff 상태라면 같은 `debug enable`을 다시 실행해 멱등 검증을 재개할 수 있습니다.

### `debug status`: 구성 상태 조회

```powershell
& $wb debug status --project <project> --branch <branch>
```

일반 Medium-integrity PowerShell에서 실행합니다. 다음 값을 서로 구분해 반환합니다.

- DB의 `guest_debug_enabled`와 `debug_pipe`
- VirtualBox UART enabled/path/server/I/O/IRQ
- VM power state
- DB의 host debugger state와 PID
- Running VM에서 agent로 읽은 live BCD

VM이 Running이면 agent가 `bcdedit /enum {current}`를 실행합니다. PoweredOff이면 상태 조회 때문에 VM을 부팅하지 않으므로 `bcd_state`는 생략되고 DB/UART/power state만 반환합니다.

이 명령은 구성 조회이지 실제 debugger 연결 검증이 아닙니다. 다음 작업은 하지 않습니다.

- 저장된 host debugger PID의 생존 재검사
- named pipe instance 또는 client 연결 확인
- `WAITING_FOR_TARGET`을 `CONNECTED`로 변경
- stored marker와 live BCD/UART drift의 자동 수정

Base 상속 직후에는 `stored_guest_enabled=false`, live BCD `debug Yes`, UART disabled가 함께 보일 수 있습니다. `debug enable` 성공 후에야 DB marker와 UART까지 일치합니다.

### `debug connection`: 수동 연결 정보 출력

```powershell
& $wb debug connection --project <project> --branch <branch>
```

DB에 저장된 pipe, COM port 1, I/O `0x3F8`, 115200 baud와 수동 host command를 반환합니다. VirtualBox를 초기화하거나 VM을 시작하지 않고 debugger도 실행하지 않습니다. Pipe가 아직 DB에 저장되지 않았다면 수동 command도 생성되지 않습니다.

출력 예시는 다음 형태입니다.

```powershell
windbg.exe -k "com:pipe,port=\\.\pipe\<branch-id>-kd,resets=0,reconnect"
```

실제 classic KD를 수동으로 사용할 수도 있습니다.

```powershell
& "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe" `
  -k "com:pipe,port=\\.\pipe\<branch-id>-kd,baud=115200,resets=0,reconnect"
```

수동 debugger 연결은 관리자 PowerShell에서 사용자가 명시적으로 실행합니다. `debug connection` 자체는 host executable 존재, VM Running, live UART, pipe instance 또는 연결 성공을 검사하지 않으므로 먼저 `debug status`를 확인합니다.

`--show-credential`은 guest 관리자 비밀번호를 추가 출력하지만 serial named-pipe 인증에는 비밀번호가 필요하지 않습니다. Guest Control 문제 해결을 위한 민감 정보이므로 터미널 로그, CI artifact나 redirect 파일에 남기지 마십시오.

### `debug start`: host `kd.exe` process 시작

```powershell
& $wb debug start --project <project> --branch <branch>
```

관리자 PowerShell에서만 허용됩니다. 이 명령은 VM이나 guest debugging을 활성화하는 명령이 아니라 host의 classic `kd.exe` process를 시작하는 명령입니다. Elevated 경로는 VirtualBox backend를 초기화하거나 VM을 시작·조회하지 않습니다.

사전조건은 DB의 `guest_debug_enabled=true`와 non-null `debug_pipe`입니다. 실행 파일은 다음 canonical path만 사용합니다.

```text
C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe
```

실제 process 의미는 다음과 같습니다.

```text
kd.exe
  -k com:pipe,port=<pipe>,resets=0,reconnect
  -c g
  -loga <artifacts/<branch>/debug/windbg.log>
```

- hidden process, null stdin/stdout/stderr로 실행합니다.
- 기존 DB PID의 `kd.exe`가 살아 있으면 재사용합니다.
- 다른 `kd.exe`가 하나라도 실행 중이면 소유하지 않은 process로 보고 거부합니다.
- 시작 2초 뒤 PID가 살아 있는지만 확인합니다.
- DB에는 `WAITING_FOR_TARGET`과 PID를 기록합니다.

PID 생존은 kernel debugger 연결 성공 증거가 아닙니다. VM 상태와 pipe 연결을 확인하지 않고 `CONNECTED`로 전환하는 monitor도 없습니다. Target이 없으면 hidden `kd.exe`가 장시간 `Waiting to reconnect` 상태로 남을 수 있습니다. 대화형 조작과 정확한 연결 진단이 필요하면 `debug connection`으로 명령만 받고 관리자가 직접 debugger를 실행하는 방식을 권장합니다.

### `debug stop`: WinBranch 기록 host `kd.exe` 종료

```powershell
& $wb debug stop --project <project> --branch <branch>
```

관리자 PowerShell에서만 허용되며 VirtualBox와 guest는 변경하지 않습니다. DB에 저장된 PID가 현재 `kd.exe` 목록에 있으면 PID 한정 `taskkill /PID <pid> /T /F`를 실행하고, DB를 `host_debugger_state=STOPPED`, `windbg_pid=null`로 정리합니다.

수동으로 실행한 `windbg.exe`, `cdb.exe` 또는 WinBranch가 기록하지 않은 `kd.exe`는 종료하지 않습니다. 저장 PID가 이미 사라졌다면 process 작업 없이 DB만 정리합니다. 현재 소유권 확인은 PID와 `kd.exe` image name 기준이며 process creation time이나 command line까지 검증하지 않는다는 제한이 있습니다.

### `debug disable`: guest BCD와 UART pipeline 해제

```powershell
& $wb debug disable --project <project> --branch <branch>
```

일반 Medium-integrity PowerShell에서 실행하며 `debug enable`과 같은 전원 순환을 수행합니다.

1. PoweredOff VM이면 agent operation을 위해 부팅합니다.
2. Guest에서 `bcdedit /debug off`를 실행합니다.
3. BCD 상태를 조회하고 Windows를 정상 종료합니다.
4. cold PoweredOff에서 VirtualBox UART1을 비활성화합니다.
5. VM을 다시 시작하고 live BCD의 `debug No`를 검증합니다.
6. DB를 `guest_debug_enabled=false`, `debug_pipe=null`로 갱신합니다.

성공 후 VM은 Running입니다. UART 설정은 `Enabled=false`가 되지만 과거 path/server/host-mode 값이 VirtualBox config에 비활성 residue로 남을 수 있습니다. 이 명령은 host debugger를 자동 종료하지 않으므로 다음 순서를 사용합니다.

```powershell
# 관리자 PowerShell: host debugger process만 정리
& $wb debug stop --project <project> --branch <branch>

# 일반 PowerShell: guest BCD/UART 해제 후 VM 정상 종료
& $wb debug disable --project <project> --branch <branch>
& $wb branch stop --project <project> --branch <branch>
```

### 권한과 변경 범위 요약

| 명령 | 실행 권한 | VM/Guest 변경 | Host debugger 변경 | 성공 시 VM |
|---|---|---:|---:|---|
| `debug enable` | 일반 Medium | BCD, 정상 종료/시작, UART/pipe | 없음 | Running |
| `debug status` | 일반 Medium | 없음, Running이면 BCD 조회 | 없음 | 기존 상태 유지 |
| `debug connection` | 일반/관리자 | 없음 | 없음, 문자열만 출력 | 조회하지 않음 |
| `debug start` | 관리자 | 없음, VM도 조회하지 않음 | hidden `kd.exe` 시작 | 조회하지 않음 |
| `debug stop` | 관리자 | 없음 | 기록된 `kd.exe` PID 종료 | 조회하지 않음 |
| `debug disable` | 일반 Medium | BCD, 정상 종료/시작, UART disable | 없음 | Running |

VM 화면이 recovery 또는 입력 대기 상태인지 확인하려면 `branch screenshot`을 사용합니다. Debugger가 `Waiting to reconnect`이면 VM Running, `debug status`의 BCD/UART, DB pipe 이름을 함께 점검합니다.

Classic debugger는 branch guest VM에 설치하지 않습니다. Serial target에는 guest-side WinDbg가 필요하지 않으며, host 또는 별도 debugger 환경의 Windows SDK classic debugging tools가 named-pipe client 역할을 합니다.

### 현재 구현상 주의할 상태 모델

- `debug enable/disable`은 이미 원하는 상태여도 항상 guest 확인, 정상 종료, UART write session과 재부팅을 수행합니다. 빠른 no-op 경로는 없습니다.
- `NEEDS_USER_ACTION`인 KB branch에서 debug 설정을 완료하면 KB 세부 상태는 남지만 상위 branch lifecycle이 `AGENT_READY`로 바뀔 수 있습니다. KB 문제를 먼저 해결한 안정된 branch에서 실행합니다.
- `debug status`의 host state/PID는 DB 값이며 live process/connection monitor가 아닙니다.
- `debug start`는 이름과 달리 branch VM을 시작하지 않습니다. VM 시작은 일반 PowerShell의 `branch start`로 별도 수행합니다.
- `debug disable`은 host debugger를 멈추지 않습니다. `debug stop`을 먼저 실행합니다.

최종적으로 각 단계의 책임은 다음과 같습니다.

```text
base create
= guest BCD serial kernel-debug target을 frozen snapshot에 준비

debug enable
= branch별 BCD + VirtualBox UART + named-pipe pipeline 완성

debug status
= 저장 설정, live UART/power와 가능한 경우 guest BCD 조회

debug connection
= 사용자가 실행할 수동 연결 정보 출력

debug start / stop
= host kd.exe process 관리; VM이나 guest는 제어하지 않음

debug disable
= guest BCD debug off + VirtualBox UART 비활성화
```

KDNET/UDP command는 존재하지 않습니다. 다음 명령군은 의도적으로 거부됩니다.

```text
winbranch debug kdnet ...
winbranch host-network ...
```

## Agent control channel

agent TCP는 kernel debugging transport가 아닙니다. Guest Control의 긴 작업 진행률·cancel·journal 병목을 줄이기 위한 optional mTLS control channel이며, 기존 NAT NIC1에 project-owned TCP redirect를 추가합니다.

```powershell
& $wb agent tcp enable --branch <branch> --project <project>
& $wb agent tcp status --branch <branch> --project <project>
& $wb agent tcp active --branch <branch> --project <project>
& $wb agent tcp journal <request-id> --branch <branch> --project <project>
& $wb agent tcp cancel <request-id> --branch <branch> --project <project>
& $wb agent tcp disable --branch <branch> --project <project>
& $wb agent diagnostics --branch <branch> --project <project>
```

disable은 project-owned firewall/NAT rule과 agent listener만 정리합니다. orchestration NIC1 자체를 제거하거나 교체하지 않습니다.

## 안전한 파일 교환

```powershell
& $wb file root --branch <branch> --project <project>
& $wb file put .\fixture.bin fixtures\fixture.bin `
  --branch <branch> --project <project> --create-dirs
& $wb file get results\output.bin .\downloads\output.bin `
  --branch <branch> --project <project> --create-dirs
```

guest 경로는 `C:\ProgramData\WinBranch\exchange` 아래의 상대 경로만 허용합니다. absolute path, `..`, device name, reparse point, WinBranch control directory 탈출을 거부합니다. 기존 파일 교체는 `--overwrite`, 새 parent 생성은 `--create-dirs`를 명시해야 합니다. Windows system, Driver Store, service directory에 임의 폴더를 만들지 않습니다.

## Driver와 artifact

```powershell
& $wb driver inventory --branch <branch> --project <project>
& $wb driver collect --service <service-name> --branch <branch> --project <project>
& $wb collect --branch <branch> --project <project>
```

driver collect는 service/device/OEM INF, Driver Store export, active SYS, Authenticode와 SHA-256 provenance를 수집합니다. artifact는 기본적으로 다음 구조를 사용합니다.

```text
artifacts/<branch-instance-id>/
└── materializations/<materialization-id>/
    └── operations/<operation-id>/
        ├── manifest.json
        ├── system/
        ├── drivers/
        └── screenshots/
```

각 operation namespace는 immutable이며 같은 relative path라도 다른 materialization이나 operation의 결과를 덮어쓰지 않습니다. manifest에는 branch instance, snapshot(해당되는 경우), materialization과 provenance namespace가 함께 기록됩니다. 장시간 실행되는 classic debugger log는 runtime 호환 경로인 `artifacts/<branch-id>/debug/windbg.log`를 계속 사용하며 완료된 수집 artifact DB row와는 구분됩니다.

## Branch snapshot tree, clone, test, backup

첫 release의 branch snapshot은 `PoweredOff`, non-Saved cold point만 지원합니다. 저장된 상태만 빠르게 조회하거나 `--live`로 VirtualBox UUID/parent/current pointer와 attachment chain을 대조할 수 있습니다.

```powershell
& $wb snapshot list --branch <branch> --project <project>
& $wb snapshot tree --branch <branch> --project <project> --live
& $wb snapshot current --branch <branch> --project <project> --live
& $wb snapshot show <name-or-uuid> --branch <branch> --project <project> --live

& $wb snapshot create <name> --branch <branch> --project <project> --stop
& $wb snapshot checkout <ref> --branch <branch> --project <project> `
  --preserve-current-as <name>
& $wb snapshot verify --branch <branch> --project <project> --start-and-return
& $wb snapshot reconcile --branch <branch> --project <project>
```

checkout은 변경된 working state를 자동 폐기하지 않습니다. `--preserve-current-as`로 보존하거나 dry-run에서 얻은 fingerprint-bound plan을 확인한 뒤 `--discard-working-state --confirm-plan <hash>`를 함께 지정해야 합니다. checkout/clone 직후 materialization은 `PENDING`이며, `snapshot verify`가 cold 구조와 선택적으로 guest identity·정상 종료를 검증하기 전에는 start, KB, debug, agent, file, collect와 추가 snapshot mutation이 공통 gate에서 차단됩니다.

과거 snapshot에서 새 branch를 만들 때는 source UUID가 고정됩니다. linked clone은 source dependency와 medium-chain depth를 기록하고, full clone은 source medium UUID/path 독립성을 확인합니다.

```powershell
& $wb branch clone --source-branch <branch> --source-snapshot <ref> `
  --name <target> --mode linked --stop --project <project>

& $wb snapshot delete <ref> --branch <branch> --project <project> --dry-run
& $wb snapshot delete <ref> --branch <branch> --project <project> `
  --confirm-plan <hash>
& $wb snapshot protect <ref> --branch <branch> --project <project>
```

자동 test는 source VM이 아니라 snapshot-derived ephemeral linked clone에서만 실행됩니다. 결과는 revert 전에 외부 root에서 temp → hash → flush/sync → atomic rename 순서로 확정되고, 성공과 test 실패 모두 target return point를 검증한 뒤 disposable VM을 삭제합니다. 중단 후 운영자가 target을 검증·삭제했다면 `test-recover`는 durable instance가 실제 `DESTROYED`인 경우에만 quarantined run을 terminal failure로 닫습니다.

```powershell
& $wb snapshot test <ref> --branch <branch> --profile .\profile.ps1 `
  --results D:\winbranch-results --project <project>
& $wb snapshot test-recover <test-run-id> --project <project>
```

backup destination은 사용자가 선택한 경로를 논리 failure domain으로 사용합니다. 매니페스트는 source/destination volume ID와 `physical_volume_separation`도 함께 기록하므로 같은 장치의 경로를 선택한 경우 경로 격리만 주장하고 장치 장애 격리는 주장하지 않습니다. 중요 snapshot 보호에 연결하려면 payload hash 검증과 isolated restore drill을 모두 완료해야 합니다.

```powershell
& $wb snapshot backup create <ref> --branch <branch> `
  --destination D:\winbranch-backups --project <project>
& $wb snapshot backup verify <backup-id> --restore-drill --project <project>
& $wb snapshot protect <ref> --branch <branch> `
  --require-backup <backup-id> --project <project>
```

## 삭제와 정리

```powershell
& $wb branch stop --branch <branch-id>
& $wb branch destroy <branch-id> --confirm
& $wb base destroy <base-id> --project <project> --confirm
```

`branch destroy`가 branch 삭제의 표준 명령입니다. 이전 버전의 `winbranch destroy <branch-id> --confirm`도 스크립트 호환성을 위한 alias로 계속 동작하지만 새 문서와 자동화에서는 `branch destroy`를 사용합니다.

삭제는 현재 cursor를 암묵적으로 사용하지 않습니다. 실수로 다른 branch를 지우지 않도록 `<branch-id>` 위치 인자를 반드시 지정해야 하며, `--confirm`이 없으면 VirtualBox나 파일을 변경하기 전에 거부합니다. project가 하나면 `--project`를 생략할 수 있고, 여러 project 또는 자동화 환경에서는 다음처럼 완전히 명시합니다.

```powershell
& $wb branch destroy <branch-id> `
  --confirm `
  --explicit `
  --project <project> `
  --state-db state\winbranch.db `
  --json
```

정상 삭제의 사전조건:

1. branch VM은 cold `PoweredOff`이거나 실패한 `Aborted` 상태여야 합니다. Running/Saved VM은 삭제하지 않습니다.
2. project-owned host classic debugger 상태가 `STOPPED`이고 기록된 debugger PID가 없어야 합니다.
3. DB의 VM UUID, clone 이름, VirtualBox group과 `WinBranch/Ownership` marker가 모두 일치해야 합니다.
4. branch resource directory가 해당 workspace의 `state/vms/<project>/branches/<branch-id>` 아래인지 canonical path로 검증돼야 합니다.

Running branch의 권장 삭제 순서:

```powershell
# 일반 Medium-integrity PowerShell
& $wb branch stop --branch <branch-id>
& $wb status --branch <branch-id>
& $wb branch destroy <branch-id> --confirm
```

host debugger가 실행 중이라고 보고되면 관리자 PowerShell에서 먼저 `debug stop`을 실행하고, 일반 PowerShell로 돌아와 branch를 삭제합니다. `branch destroy` 자체는 VirtualBox 제어 명령이므로 관리자 PowerShell에서 실행하면 안 됩니다.

검증을 통과하면 project-owned VM 등록과 differencing media를 VirtualBox progress/result code까지 확인하며 삭제하고 branch VM directory와 active branch/cursor만 정리합니다. durable branch instance, managed snapshot tombstone, materialization, clone edge, artifact provenance, journal과 receipt는 감사를 위해 보존합니다. 이미 host로 수집된 instance/materialization별 immutable artifact와 runtime 호환 경로의 파일도 암묵적으로 지우지 않습니다.

삭제는 project marker, UUID, snapshot/branch 관계와 power state를 검사합니다. VM이나 media를 암묵적으로 재생성하지 않으며 실패한 VDI도 ownership 검증 후 제품 명령으로 회수합니다. unrelated VM과 기본 VirtualBox host-only adapter는 WinBranch 정리 대상이 아닙니다.

base를 삭제하려면 먼저 그 base의 모든 branch를 삭제해야 합니다. 실제 VM·VDI를 성공적으로 제거한 후에만 workspace의 해당 state directory와 SQLite record를 제거합니다.

## 현재 검증 범위와 향후 확장

unit/contract 검증은 recipe/state transition, SQLite migration, Guest Control, agent policy, file exchange, classic serial CLI/privilege boundary, raw VirtualBox façade를 포함합니다. 실제 VM 인수는 별도로 ISO fingerprint → unattended base → sealed snapshot → linked clone → branch reboot → serial enable/status/connection → driver/artifact 순서로 수행합니다.

### Windows 11 / KB5073455 실제 fixture

`recipes/integration-windows11-kb5073455.yaml`은 workspace에서 실제 감지된 `10.0.22621.1` Windows 11 Pro ISO를 사용하는 인수 recipe입니다. 제공된 [UUP Dump 선택 페이지](https://uupdump.net/selectedition.php?id=8e35062d-100e-4662-872e-a60e9e778aa2&pack=en-us)는 23H2 `22631.5413`을 가리키지만, 현재 로컬 ISO와 설치된 guest는 registry/CIM/package 증거상 Windows 11 22H2 `22621.1`입니다. 즉 URL의 원본 선택 정보와 workspace에 놓인 실제 ISO가 동일하다고 가정해서는 안 됩니다.

과거 실행의 후보 0개 결과에는 Windows 11 family를 인식하지 못한 선택기 결함도 포함되어 있었습니다. 현재 선택기는 이 결함을 수정했으며, 동일한 22H2 guest와 KB5073455의 23H2 후보를 평가하면 `release mismatch: guest is 22H2, candidate is 23h2`를 후보별 diagnostics에 남기고 `NEEDS_USER_ACTION`으로 중단합니다. x64 package를 억지로 설치하지 않으며, KB 설치 완료 인수를 위해서는 Windows 11 23H2 base ISO 또는 명시적으로 설계·검증된 23H2 enablement prerequisite가 필요합니다.

현재 보존된 fixture는 다음처럼 조회합니다.

```powershell
& $wb status
& $wb base status winbranch-w11-22621-base
& $wb status --branch winbranch-w11-kb5073455
& $wb branch identity --branch kb5073455 --project winbranch-integration-w11-kb5073455
```

현재 인수 시점의 실제 branch는 Running이며 `branch identity`가 live agent를 통해 Windows 11 Pro 22H2, build `22621.1`, Professional/x64를 반환했습니다. VM UUID는 `0021912f-bf3a-4568-b603-385fbf20d170`입니다. 이 조회는 VM을 재부팅하거나 전원 상태를 바꾸지 않았고 base cold snapshot과 linked-clone ancestry도 변경하지 않았습니다.

향후 다른 kernel debugging transport를 추가할 경우 `HypervisorBackend` 바깥의 독립 transport capability로 추가해야 합니다. 현재 serial DTO/상태/명령을 변경하거나 NIC1 orchestration을 재사용해 UDP relay를 암묵적으로 활성화해서는 안 됩니다.
