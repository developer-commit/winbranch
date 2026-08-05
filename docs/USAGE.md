# WinBranch 상세 사용 가이드

기준: 2026-08-06 현재 구현

이 문서는 WinBranch의 사용자용 단일 가이드다. 아키텍처와 내부 안전 불변식은 [IMPLEMENTATION.md](IMPLEMENTATION.md), 검증 방법과 최신 결과는 [TESTING.md](TESTING.md)를 참고한다.

## 1. 지원 환경과 준비

- Host: Windows x86_64
- Hypervisor: VirtualBox 7.2.x, API 7002
- Guest: Windows 10 x64 또는 Windows Server 2016 x64 이상 계열
- Toolchain: Rust/Cargo
- 입력 ISO: 사용자가 제공한 로컬 Windows ISO
- 선택 도구: Windows SDK classic `kd.exe` 또는 `windbg.exe`

제품 실행 경로에는 Python, SSH, `VBoxManage`, Store/AppX WinDbg가 필요하지 않다. 빌드는 일반 PowerShell에서 수행한다.

```powershell
cargo build --release --workspace --jobs 1
$wb = ".\target\release\winbranch.exe"
```

처음에는 host와 state를 읽기 전용으로 점검한다.

```powershell
& $wb doctor
& $wb privilege status
& $wb project list
```

`doctor`는 workspace, state DB, VirtualBox API, Guest Additions ISO, 선택적 debugger path, capacity policy와 active lock을 조회하지만 수정하지 않는다.

## 2. 권한 경계

다음 작업은 VirtualBox를 소유하는 일반 사용자 Medium-integrity PowerShell에서 실행한다.

- ISO 등록과 검사
- base/branch 생성·재개·전원 제어·삭제
- Guest Control, agent, file, driver, artifact
- snapshot create/checkout/verify/clone/delete/test/backup
- `debug guest enable|disable|status`

WinBranch는 VirtualBox 제어 명령을 관리자 터미널에서 거부한다. 일반 사용자와 관리자 VBoxSVC session이 섞여 ownership과 session lock이 꼬이는 것을 방지하기 위한 계약이다.

Host KD/WinDbg 설치·실행·연결 확인·종료는 사용자 책임이다. WinBranch는 실행 파일을 시작하거나 PID를 기록·검사·종료하지 않는다. 관리 권한이 필요하다면 사용자가 `debug connection`이 출력한 명령을 적절한 host 터미널에서 직접 실행한다.

## 3. 공통 옵션과 대상 선택

Global option은 root 명령 앞이나 가장 안쪽 subcommand 뒤에 둘 수 있다.

```text
--workspace <PATH>       workspace root, 기본값 .
--state-db <PATH>        SQLite state, 기본값 state/winbranch.db
--project <PROJECT_ID>   대상 project
--explicit               project/branch cursor fallback을 금지
--safe <FREE_MIB>        이번 실행의 host memory reserve override
--json                   complete machine-readable JSON
--verbose                concise human output 뒤 complete payload
--events jsonl           progress는 stderr JSONL, final은 stdout
--locale <en|ko>         human message locale
```

사람용 간편 모드는 `--project`가 없을 때 workspace project cursor, 그다음 유일한 project를 사용한다. Branch도 같은 방식으로 branch cursor를 사용할 수 있다.

```powershell
& $wb project current
& $wb project use <project-id>
& $wb current
& $wb use <branch-id>
& $wb status
```

자동화에서는 대상을 모두 명시한다. `--explicit` 상태에서 branch-scoped 명령은 state DB를 열기 전에 `--project`와 `--branch`를 요구한다.

```powershell
& $wb status --explicit --workspace . --state-db state\winbranch.db `
  --project <project-id> --branch <branch-id> --json
```

모든 성공 응답은 다음 read semantics 중 하나를 표시한다.

| 값 | 의미 |
|---|---|
| `pure-state-read` | 저장 상태나 결정적 안내만 읽음 |
| `live-probe-no-persist` | live backend를 읽지만 DB를 갱신하지 않음 |
| `refresh-and-persist` | 관찰 결과를 append/persist |
| `mutation` | VM, guest, DB 또는 파일 상태 변경 |

## 4. Credential과 ISO

Guest 관리자 credential을 먼저 저장한다.

```powershell
& $wb credential set <credential-id> --username winbranch
& $wb credential status <credential-id>
& $wb credential reveal <credential-id>
```

Secret은 일반 로그와 artifact에 포함되지 않는다. `credential reveal` 또는 `debug connection --show-credential`을 redirect할 때는 보호된 대상을 사용한다는 추가 승인 `--allow-redirect`가 필요하다. State DB와 backup은 credential material로 취급하고 ACL과 disk encryption으로 보호한다.

ISO는 등록 시 canonical path, size, SHA-256과 VirtualBox unattended 감지 결과를 저장한다.

```powershell
& $wb iso scan
& $wb iso register .\windows.iso
& $wb iso list
& $wb iso inspect <iso-id>
```

같은 경로의 내용이 바뀌면 자동 교체하지 않고 drift로 처리한다. WinBranch는 ISO 파일을 이동·수정·삭제하지 않는다.

## 5. Base와 branch

### 5.1 Base 생성

```powershell
& $wb base create --spec .\recipes\integration-windbg-v1-base.yaml
& $wb base resume <base-id> --spec .\recipes\integration-windbg-v1-base.yaml
& $wb base status <base-id>
```

정상 생성 흐름은 ISO fingerprint 검증, unattended 설치, Guest Additions, LocalSystem agent, recovery/update 정책, guest BCD serial target, 정상 종료, `frozen-base` cold snapshot, UUID/ownership 저장 순서다. 중단된 생성은 원래 인자를 다시 조립하지 않고 저장된 resource를 사용하는 `base resume`으로 재개한다.

### 5.2 Branch 생성과 전원

```powershell
& $wb branch create --base <base-id> --name control
& $wb branch create --base <base-id> --kb KB5008212 --name kb5008212
& $wb branch resume kb5008212
& $wb branch start --branch control
& $wb branch stop --branch control
& $wb branch identity --branch control
& $wb branch screenshot --branch control --output .\screen.png
```

Branch는 저장된 base snapshot UUID에서 `MachineState + Link`로 생성한다. 같은 ID의 미완료 branch가 있으면 부수효과 전에 `BRANCH_RESUME_REQUIRED`로 중단하고 `branch resume`을 안내한다.

`branch stop`은 agent 정상 종료를 우선한다. 강제 종료는 side-effect-free plan과 fresh confirmation이 모두 필요하다.

```powershell
& $wb branch stop --branch <branch> --force --dry-run --project <project>
& $wb branch stop --branch <branch> --force --confirm-plan <hash> --project <project>
```

미완료 branch를 보존하며 포기할 때도 명시적 정책과 plan을 사용한다.

```powershell
& $wb branch abandon <branch> --policy keep --reason "<reason>" --dry-run --project <project>
& $wb branch abandon <branch> --policy keep --reason "<reason>" --confirm-plan <hash> --project <project>
```

`archive`는 cold PoweredOff를 요구하며 VM/media와 evidence를 보존한다. `delete` 정책은 branch destroy plan으로 연결된다.

### 5.3 Windows identity와 KB 선택

```powershell
& $wb branch identity --branch <branch> --project <project>
& $wb branch identity --branch <branch> --project <project> --json
```

Running branch는 agent에서 live registry/CIM identity를 읽는다. PoweredOff branch는 VM을 시작하지 않고 stored branch/base identity를 반환하며 `source=stored_branch|stored_sealed_base`를 표시한다.

KB 후보는 OS family, release, build/UBR, architecture, package type, catalog product와 GUID를 모두 통과한 항목이 하나일 때만 자동 선택한다. 모호하면 원본 후보와 탈락 사유를 보존하고 `NEEDS_USER_ACTION`으로 멈춘다.

```powershell
& $wb kb candidates --branch <branch> --project <project>
& $wb kb status --branch <branch> --project <project>
& $wb kb select --branch <branch> --guid <catalog-guid> --project <project>
& $wb kb reject --branch <branch> --guid <catalog-guid> --reason "<reason>" --project <project>
& $wb branch resume <branch> --project <project>
```

Select/reject는 package를 다운로드하거나 설치하지 않는다. Recipe, guest identity 또는 candidate set이 변하면 과거 결정 fingerprint를 재사용하지 않는다.

### 5.4 제한된 PowerShell

```powershell
& $wb branch powershell --script .\diagnostics\inspect.ps1 `
  --branch <branch> --project <project> --timeout-seconds 120
```

스크립트는 SHA-256 검증 후 LocalSystem agent가 실행한다. Reboot/shutdown/service control, nested shell, dynamic invocation, 임의 `bcdedit`, WinBranch/Guest Additions control resource 변경은 차단한다.

## 6. Classic serial kernel debugging

### 6.1 책임 경계

WinBranch 책임:

- guest BCD serial target 설정과 검증
- branch별 VirtualBox UART1과 named pipe 구성
- stored/live guest·UART 상태 조회
- 복사 가능한 KD/WinDbg 명령과 readiness/next action 제공

사용자 책임:

- Host debugger 설치와 업데이트
- debugger 프로세스 실행·연결·break-in 확인·종료
- 외부 debugger가 pipe를 사용 중인지 판단

공개 명령은 다음뿐이다.

```powershell
& $wb debug prepare --project <project> --branch <branch>
& $wb debug guest enable --project <project> --branch <branch>
& $wb debug guest status --project <project> --branch <branch>
& $wb debug connection --project <project> --branch <branch>
& $wb debug guest disable --project <project> --branch <branch>
```

과거 `debug start|stop`과 `debug host ...` 입력은 호환 파싱 후 `HOST_DEBUGGER_EXTERNAL`로 거부되며 operation, VM, DB와 host process를 변경하지 않는다.

### 6.2 Guest/UART 준비

Base는 cold snapshot 전에 guest BCD의 `debug on`, COM1/115200 target을 준비하지만 branch별 UART와 pipe는 만들지 않는다. Branch에서 다음 명령으로 pipeline을 완성한다.

```powershell
& $wb debug guest enable --project <project> --branch <branch>
```

Running과 PoweredOff 입력을 모두 지원한다. 필요한 경우 VM 시작, agent BCD 설정, 정상 종료, cold UART write, 재시작과 BCD/UART 검증을 수행하며 성공 시 VM은 Running이다. Saved state는 암묵적으로 폐기하지 않는다. Materialization이 `VERIFIED`가 아니면 먼저 snapshot verify를 수행해야 한다.

상태 조회는 저장 marker, VirtualBox UART, VM power와 가능한 경우 live BCD를 구분한다.

```powershell
& $wb debug guest status --project <project> --branch <branch> --json
```

PoweredOff VM은 조회를 위해 부팅하지 않는다. Host debugger PID나 실제 pipe client 연결 상태는 보고하지 않는다.

### 6.3 외부 debugger 연결

```powershell
& $wb debug connection --project <project> --branch <branch>
```

이 명령은 VirtualBox를 초기화하거나 VM을 시작하지 않는 `pure-state-read`다. Guest/UART가 아직 준비되지 않아도 branch ID에서 예정 pipe를 결정해 exact preview를 제공한다.

```powershell
windbg.exe -k "com:pipe,port=\\.\pipe\<branch-id>-kd,baud=115200,resets=0,reconnect"
kd.exe -k "com:pipe,port=\\.\pipe\<branch-id>-kd,baud=115200,resets=0,reconnect"
```

- `ready_to_connect=false`: command는 preview이며 출력된 `debug guest enable`을 먼저 실행한다.
- `ready_to_connect=true`: stored guest/UART 구성 완료를 뜻할 뿐 실제 연결 성공은 아니다.
- 실제 named-pipe 연결과 target break-in은 사용자가 KD/WinDbg에서 확인한다.

외부 debugger를 사용한 뒤 사용자가 먼저 종료하고 guest/UART를 해제한다.

```powershell
& $wb debug guest disable --project <project> --branch <branch>
& $wb branch stop --project <project> --branch <branch>
```

## 7. Agent, file, driver와 artifact

### 7.1 선택적 mTLS agent TCP

Agent TCP는 kernel-debug transport가 아니라 긴 guest 작업의 progress/cancel/journal을 위한 optional control channel이다.

```powershell
& $wb agent tcp enable --branch <branch> --project <project>
& $wb agent tcp status --branch <branch> --project <project>
& $wb agent tcp active --branch <branch> --project <project>
& $wb agent tcp journal <request-id> --branch <branch> --project <project>
& $wb agent tcp cancel <request-id> --branch <branch> --project <project>
& $wb agent tcp disable --branch <branch> --project <project>
& $wb agent diagnostics --branch <branch> --project <project>
```

Disable은 project-owned firewall/NAT redirect와 listener만 제거한다. NIC1을 삭제하거나 kernel debugging network로 바꾸지 않는다.

### 7.2 안전한 파일 교환

```powershell
& $wb file root --branch <branch> --project <project>
& $wb file put .\fixture.bin fixtures\fixture.bin --create-dirs `
  --branch <branch> --project <project>
& $wb file get results\output.bin .\downloads\output.bin --create-dirs `
  --branch <branch> --project <project>
```

Guest 경로는 `C:\ProgramData\WinBranch\exchange` 아래 상대 경로만 허용한다. Absolute path, `..`, reserved device name, reparse point와 control root 탈출은 거부한다.

기존 파일 교체는 host/guest content evidence를 묶은 plan이 필요하다. Dry-run은 VM을 시작하거나 agent를 upgrade하지 않으므로 VM이 이미 Running이어야 한다.

```powershell
& $wb file put .\fixture.bin fixtures\fixture.bin --overwrite --dry-run `
  --branch <branch> --project <project>
& $wb file put .\fixture.bin fixtures\fixture.bin --overwrite --confirm-plan <hash> `
  --branch <branch> --project <project>
```

### 7.3 Driver와 immutable artifact

```powershell
& $wb driver inventory --branch <branch> --project <project>
& $wb driver collect --service <service-name> --branch <branch> --project <project>
& $wb collect --branch <branch> --project <project>
& $wb artifact list --branch <branch> --project <project>
& $wb artifact verify <artifact-id> --project <project>
& $wb artifact export <artifact-id> --destination C:\WinBranchExports --project <project>
& $wb branch history <branch> --project <project>
```

새 artifact는 immutable branch instance, materialization, optional snapshot과 operation namespace에 기록된다. Checkout, snapshot delete와 branch destroy는 host artifact를 되감거나 삭제하지 않는다.

오래된 partial 정리는 indexed artifact를 삭제하지 않고 1시간 이상 지난 unindexed `.partial` regular file만 plan에 포함한다.

```powershell
& $wb artifact prune --branch <branch> --project <project> --dry-run
& $wb artifact prune --branch <branch> --project <project> --confirm-plan <hash>
```

## 8. Snapshot tree

### 8.1 Stored, live와 reconcile

```powershell
& $wb snapshot list --branch <branch> --project <project>
& $wb snapshot tree --branch <branch> --project <project> --live
& $wb snapshot current --branch <branch> --project <project> --live
& $wb snapshot show <name-or-uuid> --branch <branch> --project <project> --live
& $wb snapshot reconcile --branch <branch> --project <project>
```

- 기본 조회는 SQLite stored state만 읽는다.
- `--live`는 VirtualBox tree/current/modified/session/attachment를 읽지만 DB를 쓰지 않는다.
- `reconcile`만 append-only observation을 저장한다.
- Foreign 또는 marker가 손상된 snapshot을 자동 adopt/delete/rename하지 않는다.
- Tree가 200개를 넘으면 자동 truncate하지 않고 명시적으로 거부한다.

### 8.2 Create, checkout과 verify

```powershell
& $wb snapshot create <name> --branch <branch> --project <project> --stop
& $wb snapshot checkout <ref> --branch <branch> --project <project> `
  --preserve-current-as <name>
& $wb snapshot verify --branch <branch> --project <project>
& $wb snapshot verify --branch <branch> --project <project> --start-and-return
```

Snapshot mutation은 cold PoweredOff/non-Saved에서만 수행한다. Checkout은 modified working state를 자동 폐기하지 않는다. 보존하지 않을 때는 fingerprint-bound discard plan을 확인한다.

```powershell
& $wb snapshot checkout <ref> --branch <branch> --project <project> `
  --discard-working-state --dry-run
& $wb snapshot checkout <ref> --branch <branch> --project <project> `
  --discard-working-state --confirm-plan <hash>
```

Checkout/clone 직후 materialization은 `PENDING`이며 start, KB, debug, agent, file, collect와 추가 topology mutation이 차단된다. `snapshot verify`는 cold 구조를, `--start-and-return`은 guest identity·KB·debug·Additions·agent·transport와 정상 종료까지 검증한다. Clone target은 `--start-and-return`이 필수다.

### 8.3 Branch clone

```powershell
& $wb branch clone --source-branch <source> --source-snapshot <ref> `
  --name <target> --mode linked --stop --project <project>
& $wb snapshot verify --branch <target> --start-and-return --project <project>
```

Linked clone은 source dependency와 medium chain depth를 기록하고 target destroy 전 source delete를 차단한다. Full clone은 source medium UUID/path 비참조를 검증한다. Linked depth 8을 초과하면 암묵적으로 full clone으로 전환하지 않고 거부한다.

### 8.4 Protect와 delete

```powershell
& $wb snapshot protect <ref> --branch <branch> --project <project>
& $wb snapshot protections <ref> --branch <branch> --project <project>
& $wb snapshot unprotect <ref> --branch <branch> --project <project> --dry-run
& $wb snapshot unprotect <ref> --branch <branch> --project <project> `
  --confirm-plan <hash>
& $wb snapshot delete <ref> --branch <branch> --project <project> --dry-run
& $wb snapshot delete <ref> --branch <branch> --project <project> `
  --confirm-plan <hash>
```

Delete는 available, non-current managed leaf만 허용한다. Child, current/ancestor, protection 또는 active clone edge가 있으면 원인별 stable error로 거부한다. Unprotect는 unscoped `USER` reason만 제거하며 `ROLE`, `CLONE_DEPENDENCY`, `BACKUP_REQUIRED`를 우회하지 않는다.

### 8.5 Disposable test

```powershell
& $wb snapshot test <ref> --branch <branch> --profile .\profile.ps1 `
  --results C:\winbranch-results --project <project>
& $wb snapshot test-recover <test-run-id> --project <project>
```

Test는 source VM이 아니라 snapshot-derived ephemeral clone에서 실행한다. 결과는 외부 absolute root에 temp → hash → flush/sync → atomic rename으로 확정하고 return point 복원·검증 후 disposable VM을 삭제한다. 중단 시 durable run/instance 상태를 제품 recovery 명령으로 처리하며 DB row나 VM directory를 직접 지우지 않는다.

### 8.6 사용자 지정 경로 backup

```powershell
& $wb snapshot backup create <ref> --branch <branch> `
  --destination C:\WinBranchBackupRoot --project <project>
& $wb snapshot backup verify <backup-id> --restore-drill --project <project>
& $wb snapshot protect <ref> --branch <branch> `
  --require-backup <backup-id> --project <project>
```

`--destination`은 사용자가 선택한 absolute path다. Source/destination volume ID와 `physical_volume_separation`을 별도 기록한다. C: 하나뿐인 환경에서도 다른 사용자 경로를 논리 failure domain으로 사용할 수 있지만, 이때는 path-level 격리만 주장하며 장치 장애 격리는 주장하지 않는다.

Backup create 직후에는 unverified다. 독립 re-hash와 isolated restore drill이 모두 완료된 backup만 `BACKUP_REQUIRED` protection에 연결할 수 있다.

## 9. Operation 취소와 복구

```powershell
& $wb operation list --project <project>
& $wb operation show <operation-id>
& $wb operation watch <operation-id> --timeout-seconds 300
& $wb operation cancel <operation-id>
& $wb operation recover <operation-id> --stale-after-seconds 30
& $wb operation resume <operation-id>
```

복구 원칙:

1. `operation show`, `status --json`과 필요한 live snapshot view를 먼저 확인한다.
2. Owner가 살아 있으면 cancel 또는 Ctrl+C 1회로 협조 취소를 요청하고 watch한다.
3. Owner가 죽고 heartbeat가 충분히 stale일 때만 같은 SID에서 recover한다.
4. Live PID/creation time이 일치하거나 process 조회가 불가능하면 lock을 회수하지 않는다.
5. Resume은 새 operation/lock을 만들고 journal과 live evidence를 재검증한다.
6. 근거가 부족한 side effect는 반복하지 않고 quarantine과 manual next action을 남긴다.

## 10. 삭제와 정리

표준 삭제는 항상 dry-run plan과 fresh confirmation을 사용한다.

```powershell
& $wb branch stop --branch <branch-id> --project <project>
& $wb branch destroy <branch-id> --dry-run --project <project>
& $wb branch destroy <branch-id> --confirm-plan <hash> --project <project>
& $wb base destroy <base-id> --dry-run --project <project>
& $wb base destroy <base-id> --confirm-plan <hash> --project <project>
```

Branch destroy는 cold PoweredOff 또는 실패한 Aborted, 정확한 VM UUID/name/group/ownership, workspace 아래 canonical resource path와 dependency를 재검증한다. Running/Saved VM, foreign resource 또는 stale plan은 삭제하지 않는다.

외부 debugger가 pipe를 사용 중이면 사용자가 먼저 종료한다. WinBranch는 PID blocker를 만들거나 외부 debugger를 강제 종료하지 않는다.

VM/media 제거가 성공한 후 active resource와 cursor를 정리한다. Durable branch instance, snapshot tombstone, materialization, clone edge history, artifact provenance, journal과 receipt는 감사 목적으로 보존한다. Unrelated VM, 기본 VirtualBox adapter, 사용자 ISO와 backup은 정리 대상이 아니다.

## 11. Recipe와 자원 정책

- `schema_version: 2`
- base snapshot name: `frozen-base`
- `iso.id`와 `iso.path` 중 정확히 하나
- relative ISO/agent path는 recipe 파일 directory 기준
- CPU 1~4, memory 2048~4096 MiB, disk 32 GiB
- `resources.max_running_branches: 1`
- host memory reserve 기본 4096 MiB, 최소 override 1024 MiB

VM 시작 허용 조건은 다음과 같다.

```text
available_memory_mb >= vm.memory_mb + resolved_reserve_mb
```

`--safe`는 검사를 활성화하는 flag가 아니라 reserve override이며 0으로 끌 수 없다. Base/branch, debug reboot, agent reboot, snapshot verify/test/restore drill의 모든 start 경로에 동일하게 적용한다.

## 12. 오류와 문제 해결

JSON 오류는 stable code/category/exit, retryable, safe state, operation ID, target, details와 exact next action을 가진다.

| exit | category | 운영 의미 |
|---:|---|---|
| 2 | `usage` | 인자·explicit target 오류, 부수효과 전 |
| 3 | `precondition` | 현재 상태가 선행조건을 충족하지 않음 |
| 4 | `busy` | 다른 owner가 resource lock 보유 |
| 5 | `user-action` | 보존 evidence에 따른 사용자 조치 필요 |
| 6 | `transient` | backend/guest/environment 일시 실패 |
| 70 | `invariant` | 상태를 보존하고 조사해야 하는 불변식 위반 |

문제가 생기면 DB나 VirtualBox XML/VDI를 직접 편집하지 말고 다음 순서로 증거를 확인한다.

```powershell
& $wb doctor --json
& $wb status --project <project> --branch <branch> --json
& $wb operation list --project <project> --json
& $wb snapshot current --branch <branch> --project <project> --live --json
```

현재 의도적 비범위는 GUI/TUI, online/Saved-state snapshot, foreign snapshot adopt, recursive/range delete, host artifact rewind, KDNET, host debugger process 관리다. 이 기능을 현재 명령처럼 가정하거나 ownership/plan/materialization gate를 우회해서는 안 된다.
