# API-primary 구현 구조

```text
winbranchctl
  └─ loopback /admin/v1 client

winbranch-api
  ├─ loopback listener, bearer token, Origin rejection, request bounds
  ├─ winbranch-api adapter
  │   └─ winbranch-application
  └─ serialized control runtime
      └─ dedicated OS thread
          └─ orchestrator → HypervisorBackend → vbox-backend → winbranch-vbox
```

`crates/api`는 production dependency로 `winbranch-application`만 사용합니다. `crates/admin-cli`은 application, state, orchestrator, hypervisor와 VirtualBox crate를 의존하지 않습니다. concrete VirtualBox adapter 조립은 `crates/server`에만 있습니다.

State schema v21은 operation idempotency mapping, daemon/worker epoch lease와 API plan issuance를 추가합니다. operation row, global idempotency key, request hash와 resource lock은 같은 SQLite transaction에서 확정됩니다. destructive plan은 대상 scope와 5분 expiry를 함께 저장하고 action admission 전에 확인합니다. terminal state, 마지막 sequenced event, resource lock release와 receipt도 한 transaction으로 commit됩니다.

`ControlPlane`은 bounded MPSC queue와 한 OS worker thread를 소유합니다. pure SQLite query만 worker를 우회하며 live probe, refresh와 mutation은 같은 queue를 통과합니다. 기본 6시간 operation deadline은 cooperative cancellation을 요청하며 서버 flag로 축소할 수 있습니다. drain은 admission 차단 후 queue와 active operation이 비워진 경우 worker를 종료합니다. worker panic은 readiness와 admission을 내립니다.

서버는 per-user named mutex와 DB lease를 함께 사용합니다. stale DB lease는 새 daemon epoch로 교체할 수 있지만 살아 있는 두 번째 daemon은 named mutex에서 거절됩니다. token file은 동일 SID ACL로 제한되며 listener 주소는 설정 가능한 host 문자열 없이 loopback으로 고정됩니다.

OpenAPI에는 generic command tunnel이 없습니다. HTTP DTO는 endpoint별 타입이며 내부 `Command`는 wire schema가 아닙니다.
