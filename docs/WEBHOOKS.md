# Webhooks

[Home](../README.md) · [Receiver example](../examples/webhook_receiver.py) · [Русский](ru/API.md)

Enable `event-dispatch`, set a private `signing-secret`, and configure event routes. Each route can override `endpoint`, `signing-secret` and `headers`. Delivery uses POST, no redirects, a bounded in-memory queue, and a configured timeout. Events are snapshots; network I/O never runs on the Minecraft event thread.

```yaml
event-dispatch:
  enabled: true
  base-url: "https://integration.example.com/minecraft"
  signing-secret: "<private random secret of at least 32 characters>"
  max-attempts: 5
  backoff-millis: 1000
  timeout-seconds: 5
  queue-capacity: 512
event-routes:
  PlayerJoinEvent:
    enabled: true
    type: player.join
    priority: MONITOR
    ignore-cancelled: true
    endpoint: "https://integration.example.com/join"
    filters:
      world: lobby
    payload:
      player: "{event.player.name}"
      uuid: "{event.player.uniqueId}"
      world: "{event.player.world.name}"
```

`filters` require exact string equality against the mapped payload. Routes match their exact `type`. The default mappings translate `PlayerJoinEvent`, `PlayerQuitEvent` and `PlayerFirstJoinEvent` to `player.join`, `player.quit` and `player.first_join`. `PlayerFirstJoinEvent` remains available in `com.eldryn.webconnector` for compatibility.

For another Bukkit event, use a simple route name and `event-class: fully.qualified.EventClass`. Event payload templates traverse public `getX`/`isX` getters, up to eight levels; `getClass`, methods with arguments and arbitrary methods are not available. Snapshot data suitable for that event's thread. Prefer low-volume events; publishing every movement/block event can fill the queue.

On Folia, a template can read entity and block or chunk fields only from their owning region. Common safe fields include `{event.player.name}`, `{event.player.uniqueId}` and `{event.player.world.name}` in `PlayerJoinEvent`. An async or foreign-region event yields an empty value for unavailable fields. World traversal is limited to identity and environment. For data that requires another region or an unsupported object traversal, collect the fields on the owner and send a scalar payload through `publishEvent`.

```json
{
  "id":"557a1b07-2066-4c73-bad2-e777ac8bfa66",
  "type":"player.join",
  "timestamp":"2026-09-19T10:20:00Z",
  "server":"lobby-01",
  "server_id":"lobby-01",
  "data":{"player":"Steve","uuid":"...","world":"lobby"}
}
```

For older NodeDashboard receivers, set `legacy-payload: true`. Fields then remain at the top level, with `event` (or `event-dispatch.event-name-field`), `id` and `timestamp`. Existing custom headers can be retained. Signatures are added in both formats.

## Receive operation changes

Use a route with `type: operation.completed` and omit `event-class`. Set up additional routes for `operation.deferred`, `operation.ready`, `operation.failed`, `operation.cancelled`, or `operation.expired` as needed.

```yaml
event-routes:
  reward-completed:
    type: operation.completed
    filters:
      action: grant-reward
    endpoint: "https://integration.example.com/minecraft/rewards"
```

The signed envelope includes `server_id`. The `data` object contains `operation_id`, the original `request_id`, `action`, `state`, the player name and UUID when available, and `result` in a terminal state. `confirmation` is `command_dispatch` or `verified_handler` when reported by the handler. Request payloads and authorization headers stay out of these events.

WebConnector publishes these events after saving the transition. A dropped or failed webhook does not repeat the underlying action. Use `GET /api/operations/{operation_id}` as the source for the current state. Deferred dispatch continues when webhooks are disabled.

## Verify signatures

Each request carries:

- `X-WebConnector-Id`: event UUID.
- `X-WebConnector-Timestamp`: ISO-8601 event timestamp.
- `X-WebConnector-Signature`: `sha256=<lowercase HMAC-SHA256 hex>`.

The HMAC input is UTF-8 `timestamp + "." + raw_request_body`. Verify the original bytes before parsing JSON, compare in constant time, reject stale timestamps using a window longer than your configured retry horizon, and deduplicate by event ID. The sample receiver uses a ten-minute window. A receiver should durably reserve the event ID before non-repeatable work and return a 2xx response only after it has safely accepted the event.

## Delivery behavior

Responses 2xx succeed. Network errors, timeouts, 408, 429 and 5xx retry; other HTTP responses, including redirects, fail without retry. Attempts use delays `backoff-millis × 2^(attempt−1)`, capped at 60 seconds. The event ID, timestamp, body and signature remain unchanged across retries. Ordering is not guaranteed.

The queue includes queued, in-flight and retrying deliveries. A full queue or payload over 64 KiB increments `dropped`; exhausted/permanent failures increment `failed`. Inspect `/webconnector events`. Events are not persisted across shutdowns, and WebConnector is not a guaranteed-delivery payment ledger. Route changes discard queued deliveries belonging to the previous route definition; requests already sent can still finish.
