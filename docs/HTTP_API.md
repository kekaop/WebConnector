# HTTP API

[Home](../README.md) · [OpenAPI 3.0](openapi.yml) · [Русский](ru/API.md)

All endpoints require the configured authentication header. Responses include `server_id` and a generated `request_id`, also returned in `X-Request-ID`. Payloads are never logged by WebConnector.

## Execute an action

```http
POST /api/grant-pass
X-Shared-Secret: <private API key>
Content-Type: application/json
Idempotency-Key: order-10452
Prefer: respond-async

{"player":"Steve","pass":"premium"}
```

`Prefer: respond-async` is optional. Actions configured with `async: true` behave the same way. Empty bodies mean `{}` for compatibility; non-empty bodies require `application/json`. Duplicate JSON fields, malformed JSON, excessive nesting, extra payload fields and oversized bodies are rejected. Requests with a query string or encoded path segments are not action endpoints.

Synchronous completion:

```json
{"status":"success","server_id":"survival-01","request_id":"...","operation_id":"...","operation_request_id":"...","replayed":false,"result":{"successful":true,"code":"success","message":"Completed","confirmation":"command_dispatch"}}
```

Pending work returns `202`:

```json
{"status":"accepted","server_id":"survival-01","request_id":"...","operation_id":"...","operation_request_id":"...","replayed":false,"state":"WAITING_FIRST_JOIN"}
```

The `Location` header points to `/api/operations/<id>`. An operation waiting for a player returns `202` after it is saved, even for an action configured for a synchronous response. A completed replay may return `200` after an asynchronous request. If the synchronous wait expires while work is pending, the server returns `202` when the connection is still open. Set the client HTTP timeout above the configured request timeout and retain the same key after a disconnect.

## Poll an operation

```http
GET /api/operations/4d229d42-b471-4816-acbb-e3f374e7e53b
X-Shared-Secret: <the same named API key>
```

```json
{
  "status":"completed",
  "server_id":"survival-01",
  "request_id":"...",
  "operation": {
    "id":"4d229d42-b471-4816-acbb-e3f374e7e53b",
    "action":"grant-pass",
    "created_at":"2026-09-19T10:20:00Z",
    "updated_at":"2026-09-19T10:20:01Z",
    "completed_at":"2026-09-19T10:20:01Z",
    "expires_at":null,
    "server_id":"survival-01",
    "state":"COMPLETED",
    "result":{"successful":true,"code":"success","message":"Completed"},
    "initiator":"key:shop",
    "request_id":"..."
  }
}
```

| State | Meaning |
| --- | --- |
| `WAITING_FIRST_JOIN` | Local join history is unconfirmed. `waiting_reason` is `player_never_joined`. |
| `WAITING_PLAYER` | The player is unavailable. `waiting_reason` is `player_offline`. |
| `QUEUED` | Ready for or awaiting active dispatch. |
| `RUNNING` | The handler has started. |
| `COMPLETED` | The handler reported success. |
| `FAILED` | Execution was rejected, failed, or produced an uncertain outcome. Read `result.code`. |
| `CANCELLED` | Cancelled before execution through the cancellation endpoint, or stopped during shutdown for a legacy action. |
| `EXPIRED` | The saved waiting deadline elapsed. |

`expires_at` is `null` for indefinite waits. `result` and `completed_at` appear in terminal states. A valid lookup returns `200` for every state. Only the original key identity, still authorized for the action, can read its operation. Other callers receive `404`.

`result.confirmation` can be `command_dispatch` or `verified_handler`. The first reports that Bukkit accepted the commands. A Java handler can confirm an observed game or business outcome with `ActionResult.verified()`. Existing custom handlers can return results without confirmation.

## Cancel an operation

```http
POST /api/operations/4d229d42-b471-4816-acbb-e3f374e7e53b/cancel
X-Shared-Secret: <the same named API key>
```

The original authorized caller can cancel an operation before the handler begins. The response is the same status envelope as polling, with `state: CANCELLED`. Repeating a cancellation returns the same cancelled operation. Started or terminal operations return `409 operation_not_cancellable`. A cancellation preserves the original idempotency reservation.

## Identify the server

```http
GET /api/server
X-Shared-Secret: <private API key>
```

```json
{
  "status":"ready",
  "request_id":"...",
  "server_id":"survival-01",
  "server_name":"Survival",
  "plugin_version":"2.1.0",
  "api_version":"2",
  "capabilities":{"deferred_actions":true,"idempotency":true,"operation_cancellation":true}
}
```

A starting or unavailable instance returns `503` with the corresponding status. The route returns identity and capabilities to any valid key. During asynchronous journal recovery, submitting, polling, and cancelling an operation return `503 starting`. Wait for `200 ready` and reuse the original idempotency key.

## Idempotency

An `Idempotency-Key` is 1–128 characters from `[A-Za-z0-9._:-]`. Its scope is the named caller across all actions in one WebConnector instance and its journal. The same key with the same action and validated payload returns the original operation. A changed action or payload returns `409`. Keep key names stable across secret rotation. Sending one key to two independent servers can execute two operations. Store the target `server_id` with the order and send retries to that server.

The journal reserves operations before dispatch. Waiting and eligible queued player-aware operations survive restart. A crash after a durable execution claim produces `FAILED` with `interrupted`. A process crash, timeout, disk failure, command failure or downstream plugin failure can leave partial effects. Reconcile the external order and game state before deliberately creating a new key. Back up the journal to retain duplicate protection.

`request_id` identifies the current HTTP request. `operation_request_id` identifies the original request that created the operation. Retries have a new request ID and the original operation ID. There is no public arbitrary-command, filesystem, action-registration or operation-list endpoint.

## Response codes

| Code | Meaning | Client behavior |
| --- | --- | --- |
| 200 | Completed action or retrieved operation | Read result/state |
| 202 | Accepted, pending operation | Poll `Location` with the same key |
| 400 | Invalid JSON/schema/header/body/key | Fix the request |
| 401 | Missing, invalid, disabled or expired key | Check credentials |
| 403 | IP/action/permission/dangerous policy denied | Check scopes and server policy |
| 404 | Unknown/private action or inaccessible operation | Check path and caller identity |
| 405 | Method not enabled | Read `Allow` |
| 409 | Idempotency, player, cancellation or dangerous-action conflict | Preserve the key and inspect `code` |
| 429 | Rate limit, queue or journal full | Read `Retry-After` in seconds and `retry_after` in the body. `journal_full` requires maintenance. |
| 500 | Handler/storage/internal failure | Inspect operation before retrying |
| 503 | Server or local player directory initializing, or server capability endpoint unavailable | Retry readiness checks |

Rejected requests use `{"status":"error","request_id":"...","code":"...","message":"..."}`. A handler failure also includes `operation_id` and `result`; its details are safe public messages. Raw exception messages and secrets are not returned.

Player policy conflicts include `player_offline`, `player_never_joined`, and `player_identity_mismatch`. Queue caps return `deferred_queue_full` or `player_pending_limit`. An expired operation records `operation_expired`. A pending operation whose definition or access changed records `action_definition_changed` or `action_unavailable`. Requests rejected by HTTP rate limits never reserve an idempotency key.
