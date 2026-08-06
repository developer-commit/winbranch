# WinBranch

WinBranch는 하나의 sealed Windows base VM과 cold snapshot에서 격리된 branch를 만들고, branch별 Windows Update·커널 디버깅·드라이버·artifact 실험을 재현하는 Windows 연구 환경 오케스트레이터입니다.

Rust CLI, SQLite durable state, VirtualBox 7.2 backend, VirtualBox Guest Control과 LocalSystem guest agent로 구성됩니다. VM·snapshot·medium의 실제 UUID와 소유권을 검증하고, 중단 가능한 작업은 operation journal과 resource lock으로 복구합니다.

현재 snapshot은 `PoweredOff`, non-Saved cold point만 지원합니다. Kernel debugging transport는 VirtualBox UART1 serial named pipe이며, KDNET·UDP relay·host-only kernel-debug network는 지원하지 않습니다.

Guest BCD와 UART/named pipe 구성, 상태 조회, 복사 가능한 KD/WinDbg 접속 명령 제공은 WinBranch의 책임입니다. Host KD/WinDbg 설치·실행·연결 확인·종료는 사용자 책임이며 WinBranch는 해당 프로세스를 열거하거나 제어하지 않습니다.

## 문서

- [상세 사용 가이드](docs/USAGE.md): 설치 전제, 권한, 전체 CLI 흐름, snapshot·debug·복구·정리 절차
- [구현 문서](docs/IMPLEMENTATION.md): 아키텍처, 상태 모델, 안전 불변식, 구현 완료 범위와 의도적 비범위
- [테스트 문서](docs/TESTING.md): 자동·실환경 검증 절차, release gate, fixture와 최신 판정

현재 branch snapshot 구현 계획은 75/75 완료됐으며, 장기 CLI/UX, 호스트 디버거 책임 경계와 clean snapshot payload 실행까지 구현·검증된 상태입니다. 최신 수치와 실제 환경 증거는 테스트 문서를 단일 기준으로 사용합니다.
