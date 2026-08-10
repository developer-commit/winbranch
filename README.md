# WinBranch

WinBranch는 sealed Windows base VM과 cold snapshot에서 격리된 branch를 만드는 개인용 Windows 연구 환경 오케스트레이터입니다. 제품 기능은 loopback 전용 HTTP API로만 제공되며 배포 진입점은 두 개입니다.

- `winbranch-api.exe`: API listener, durable operation runtime, 단일 VirtualBox control worker
- `winbranchctl.exe`: daemon 설치·기동·상태·진단·종료 전용 도구

기존 기능 CLI와 target cursor는 제품 계약에서 제거되었습니다. 모든 API 요청은 project와 branch를 명시하며, mutation은 `Idempotency-Key`와 durable operation handle을 사용합니다.

문서:

- [API 사용](docs/USAGE.md)
- [구현 구조](docs/IMPLEMENTATION.md)
- [검증 절차](docs/TESTING.md)
- [OpenAPI 계약](schemas/openapi-v1.json)
