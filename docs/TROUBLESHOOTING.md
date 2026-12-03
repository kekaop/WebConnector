# Troubleshooting and maintenance

[Home](../README.md) · [Русский](ru/GUIDE.md)

| Symptom | Check |
| --- | --- |
| Plugin disabled at startup | Configuration version 2, a valid enabled secret, unique keys, free listener port, valid YAML/action schemas, writable journal |
| Explicit version 2 migration message | Follow [migration](MIGRATION.md); the old file is unchanged |
| Connection refused from a remote host | Default bind is localhost; check host port allocation, firewall and reverse proxy |
| 401 | Header name/value, key enabled flag and expiry |
| 403 | Global and per-key IP lists, trusted proxy hops, action scope, action permission, and dangerous flag |
| 400 on a previously accepted payload | Unknown fields, alias conflict, typed validation, missing JSON content type, required idempotency key |
| 409 | Idempotency conflict, player state conflict, an operation past its cancellation boundary, or a dangerous handler still executing |
| 429 | Read `code` to distinguish rate, active queue, deferred queue, and journal limits |
| 500 / failed operation | Inspect the operation ID, downstream plugin state and storage; do not blindly issue a new key |
| `503 starting` | The journal is recovering in the background. Poll `GET /api/server` for `200 ready`. |
| `503 unavailable` after startup | Check the journal lock, file permissions, and startup log before submitting more actions. |
| Folia reports a thread-ownership error | Check the action's scheduler and whether the command provider supports Folia. Use `playerThread()` for the target entity and `runInRegion()` for chunk state. |
| Webhooks not received | Enabled route, matching type/filter, endpoint, signing secret and `/webconnector events` counters |
| Reload rejected | Invalid candidate, Java action name conflict, unavailable event class or restart-only setting changed |
| Operation waiting for a player | Check its `waiting_reason`, saved UUID, and expiry with `/webconnector deferred info <id>`. A confirmed UUID remains bound if the name changes. |
| `action_definition_changed` or `action_unavailable` | Compare the current action and key scopes with the version that accepted the order. Reconcile the external order before replacing it. |
| Completed operation has `command_dispatch` | Bukkit accepted the commands. Check game state for the actual effect or use a verified Java handler. |

`/webconnector diagnostics` reports the server ID, Java/Bukkit version, service health, journal size, HTTP and webhook counters, and the maximum observed indexed join lookup time. Use the ID from the relevant instance when correlating requests and operations in a network.

## Journal maintenance

Idempotent operations are retained without automatic expiry. Set `operations.max-records` for the expected workload. Before reaching the limit, increase capacity and restart, or archive old records according to the external application's retention policy.

For archiving, stop the server, take a consistent backup of the entire `operations/` directory, and coordinate a cutoff with clients. Only remove terminal records whose business identifiers can never be retried. Removing a record allows that idempotency key to execute again. Do not delete a journal just to clear a failure. A corrupt JSON record or locked/unwritable store prevents startup; restore from a consistent backup and reconcile externally before reopening the API. `.tmp` files left by an interrupted write are not accepted as reservations; the committed `.json` is authoritative.

## Timeout and shutdown recovery

An expired or cancelled operation stays terminal. A running action can have partial effects and may finish after its public timeout. Dangerous-action exclusion stays held until the handler returns. Graceful shutdown preserves waiting and safely queued player-aware operations. Legacy unfinished work is cancelled on graceful shutdown. A crash after an execution claim records `FAILED` with `interrupted` on the next startup. Retry the original key to read the result, and reconcile game state and the external order before issuing a new key.

## Rollback

Stop the server and back up the current journal before restoring the previous plugin and configuration. Older builds can reject journal records containing the new waiting states. Resolve or export active orders before restoring an older journal. Coordinate the idempotency cutoff with external clients to avoid repeating work. Keep the game world intact.
