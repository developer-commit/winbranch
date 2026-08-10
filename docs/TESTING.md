# 검증

정적 release gate:

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
git diff --check
```

자동 검증은 다음 경계를 포함합니다.

- API adapter와 admin CLI dependency architecture
- OpenAPI endpoint inventory와 generic command endpoint 부재
- idempotency replay 및 같은 key/다른 hash conflict
- atomic operation/resource lock/idempotency admission
- terminal event/receipt commit 순서와 event sequence paging
- queue capacity, drain admission, worker readiness 상태
- bearer token, `Origin` 거절, `Cache-Control: no-store`
- workspace 배포 binary가 `winbranch-api`와 `winbranchctl`뿐인지 검사

실제 VirtualBox 검증은 project-owned 전용 fixture VM과 scratch/backup root에서만 수행합니다. 자동 test는 기존 사용자 VM, snapshot, media, backup 또는 VirtualBox 설치 상태를 변경하거나 정리하지 않습니다.

수동 daemon smoke test는 medium-integrity 사용자 session에서 `winbranchctl config check`, `start`, `health`, `status`, `stop` 순서로 수행합니다. 테스트 token, request body, response body와 access log에는 secret canary가 남지 않아야 합니다.
