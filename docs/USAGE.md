# WinBranch API 사용

## 실행 경계

`winbranch-api`는 현재 Windows 사용자의 medium-integrity logon context에서만 실행합니다. listener는 `127.0.0.1`에만 bind하며 모든 `/v1` 및 `/admin/v1` endpoint는 local principal bearer token을 요구합니다. `Origin` header가 있는 브라우저 요청은 거절됩니다.

운영 도구가 제공하는 명령은 다음뿐입니다.

```text
winbranchctl install
winbranchctl uninstall
winbranchctl start
winbranchctl stop [--drain-timeout SECONDS]
winbranchctl restart
winbranchctl status
winbranchctl health
winbranchctl version
winbranchctl config check
winbranchctl logs [--follow]
```

`install`은 LocalSystem service가 아니라 현재 사용자의 `ONLOGON`/limited task를 등록합니다. 기본 listener는 `127.0.0.1:49130`, state DB는 workspace의 `state/winbranch.db`, principal token은 `%LOCALAPPDATA%\WinBranch\principal.token`입니다.

## 제품 API

정확한 request/response 계약은 [OpenAPI snapshot](../schemas/openapi-v1.json)을 기준으로 합니다.

- state read는 `200 OK`를 반환합니다.
- mutation은 `Idempotency-Key` header가 필수이며 durable row와 resource lock이 commit된 뒤 `202 Accepted`와 `operation_id`를 반환합니다.
- 같은 key와 같은 normalized request는 기존 handle을 반환합니다.
- 같은 key와 다른 request는 `409 IDEMPOTENCY_CONFLICT`입니다.
- destructive action은 먼저 `destroy-plan`, `delete-plan` 또는 대응 plan endpoint에서 `plan_authorization.plan_hash`와 `expires_at`을 얻고 5분 안에 action body로 hash를 확인합니다.
- 진행 상태는 `/v1/operations/{id}`, `/events?after=N`, `/stream?after=N`으로 조회합니다.
- API error는 `code`, `category`, `message`, `retryable`, `safe_state`, `operation_id`, `details`, `next_actions`를 갖습니다.

대형 ISO, backup, payload와 export는 HTTP body upload 대신 endpoint별 server-local typed path를 사용합니다. 상대경로 기준과 overwrite/plan 정책은 endpoint contract를 따릅니다.

Credential reveal은 기본 API에 없습니다. credential set request와 response에는 `Cache-Control: no-store`가 적용되고 평문 password는 normalized request, operation journal, event와 receipt에 저장되지 않습니다.
