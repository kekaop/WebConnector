# Configuration

[Home](../README.md) · [Русский](ru/GUIDE.md)

The bundled [config.yml](../src/main/resources/config.yml) is the complete starting configuration. Configuration version is `2`. A new installation generates a random 64-character secret; an existing empty or placeholder secret does not enable a production listener.

## Listener and authentication

`server.host`, `server.port` and `server.path` select the listener. The path consists of simple non-empty segments such as `/api` or `/minecraft/api`. Only `POST`, `PUT` and `PATCH` may be enabled for actions; operation polling uses `GET` independently. Defaults are localhost, port 25575, path `/api`, and `POST` only.

`security.shared-secret-header` defaults to `X-Shared-Secret`. The compatibility key uses `shared-secret`, `shared-secret-actions`, `shared-secret-permissions`, and `shared-secret-allow-dangerous` under `security`. Its stable identity is `key:shared`. Remove the secret by setting it to an empty string when using named keys exclusively.

```yaml
security:
  require-authentication: true
  shared-secret: ""
  ip-allowlist: ["127.0.0.1/32", "10.20.0.0/16", "::1/128"]
  api-keys:
    shop:
      enabled: true
      secret: "<generate a private random secret of at least 32 characters>"
      expires-at: "2027-01-01T00:00:00Z"
      actions: [grant-pass]
      permissions: []
      allow-dangerous: false
```

Generate secrets with a password manager or `openssl rand -hex 32`. Omit `expires-at` for a key without expiry. An empty action list grants nothing; `['*']` grants every HTTP-exposed action. Permissions are exact names or `*`, independently of action scopes. Disabled and expired keys cannot authenticate. Key names and active secret values must be unique. Keep the key **name** stable when rotating its secret so previous operations and idempotency reservations remain accessible.

The legacy `security.ip-allowlist` accepts any direct TCP peer when empty. Set `security.ip-whitelist` to enable the new global policy. This section takes precedence over the legacy list. With `enabled: true`, an empty `addresses` list rejects all incoming requests. Set `enabled: false` to turn off the global check. Individual keys may still restrict sources.

```yaml
security:
  ip-whitelist:
    enabled: true
    addresses: ["203.0.113.0/24", "2001:db8:20::/64"]
    trusted-proxies: ["127.0.0.1", "10.20.0.0/24"]
  api-keys:
    shop:
      secret: "<private random secret of at least 32 characters>"
      actions: [grant-reward]
      ip-allowlist: ["203.0.113.10", "2001:db8:20::15"]
```

Without trusted proxies, WebConnector uses the direct peer and ignores forwarded headers. When the peer is trusted, it reads `X-Forwarded-For` from right to left until it reaches the first untrusted address. It uses `X-Real-IP` if `X-Forwarded-For` is absent, and the peer if neither header exists. Configure the proxy to overwrite or append validated forwarding information. Avoid including client ranges in `trusted-proxies`. A per-key `ip-allowlist` checks the same address. Omit it for no additional restriction, or use `[]` to reject all sources for that key. The compatibility key uses `security.shared-secret-ip-allowlist`.

Set `server.id` to a unique, stable value such as `survival-01` in multi-server deployments. Explicit IDs support 1–64 ASCII letters, digits, dots, underscores or hyphens and must start with a letter or digit. Existing configurations without `server.id` use `server.name` as the ID. Set an explicit ID before changing the display name.

For isolated development, explicitly set `development-mode: true`, `allow-unauthenticated-localhost: true` and a loopback bind address. This permits missing authentication only from loopback, without dangerous-action rights or custom permissions. Production should retain the defaults.

## Actions

```yaml
actions:
  grant-pass:
    enabled: true
    description: "Grant a configured LuckPerms group"
    expose-http: true
    permission: "shop.grant"
    dangerous: false
    require-idempotency: true
    async: true
    timeout-seconds: 10
    validation:
      player: {type: player_name, max-length: 16}
      pass: {type: enum, allowed: [vip, premium]}
    commands:
      - "lp user {player} parent add {pass}"
```

The key must list `grant-pass` in `actions` and `shop.grant` in `permissions`. Install LuckPerms for this example. Action names are case-sensitive, at most 64 characters, using letters, digits, `_`, `-` and, in Java registrations, `.`. Use simple names without dots in YAML because Bukkit treats dots as section separators. `operations` is reserved.

YAML actions expose HTTP by default; set `expose-http: false` to restrict an action to Java/administrative invocation. Java actions default to private. A disabled action is absent from the registry. Unknown payload fields are rejected. `required` defaults to true on each validation rule.

| Type | Rules |
| --- | --- |
| `string` | JSON string; `max-length` defaults to 256; control characters forbidden |
| `integer` | JSON number with an exact signed 64-bit integer value. Use `min` and `max` or their aliases `minimum` and `maximum`. |
| `boolean` | JSON `true` or `false`, not a quoted string |
| `uuid` | Full hyphenated UUID string |
| `player_name` | 1–16 ASCII letters, digits or underscores |
| `enum` | Exact string from a non-empty `allowed` list |
| `regex` | Full match against `pattern`, with `max-length` applied first |

Only administrators should define regex patterns. Keep them simple and bounded; enum rules are preferable for finite choices. `max-length` may be 1–8192, but substituted command tokens have a stricter 256-character limit.

Every `{parameter}` used in a command needs a validation rule. `{action}` is supplied by the service. Values substituted into commands must match `[A-Za-z0-9_.:-]{1,256}`: spaces, selectors, braces, newlines and extra arguments cannot enter through placeholders. Write fixed command arguments in YAML. All commands and file targets are checked before the first side effect; a false command dispatch result stops the action. Earlier completed commands cannot be rolled back.

Player aliases default to `player_name`, `player`, `name`; UUID aliases to `player_uuid`, `uuid`. They apply only when the action defines canonical `player` or `uuid` validation. Supplying an alias together with its canonical parameter is an error. Idempotency fingerprints use canonical validated parameters.

YAML commands run through the server's console context. On Folia this is the global scheduler, and a command that accesses an entity or a chunk needs a Folia-compatible implementation. For a Java action that needs the target player, select `playerThread()` and an online policy. [Java thread ownership](JAVA_API.md#choose-an-execution-context)

## Wait for a player

Enable this configuration to give diamonds immediately when the player is online, or after their next login. Set `on-unknown-player: reject` if the integration should accept only known players. Keep the `execution` section absent for commands that can run independently of player presence, such as a permissions plugin command that accepts offline targets.

```yaml
actions:
  grant-reward:
    enabled: true
    expose-http: true
    require-idempotency: true
    timeout-seconds: 10
    validation:
      player: {type: player_name}
      amount: {type: integer, minimum: 1, maximum: 64}
    execution:
      player-parameter: player
      require-online: true
      require-played-before: true
      on-offline: defer
      on-unknown-player: defer
      defer-expiration-seconds: 0
      join-delay-ticks: 20
    commands:
      - "give {player} minecraft:diamond {amount}"
```

Each requirement defaults to false. An enabled requirement defaults to `reject`. Set its policy to `execute`, `reject`, or `defer`. For an unknown player, the history requirement is evaluated first. The target parameter must be a required `player_name` or `uuid`, and the command label must be fixed. `defer-expiration-seconds: 0` allows indefinite waiting. `join-delay-ticks` is measured in Minecraft ticks after login. The action timeout applies once the action enters active dispatch.

WebConnector matches names case-insensitively and preserves the submitted spelling in the journal. It binds a confirmed local UUID as soon as possible. On startup, local player saves confirm UUID history, and the server's `usercache.json` supplies names when available. Players who lack a usable cached name can be submitted by UUID or matched the next time they join. A nickname awaiting its first confirmed login is subject to name changes or reuse before that login. Prefer a UUID from the target server, especially when authentication mode or proxy forwarding differs between servers.

## Dangerous actions and files

`shutdown: true` schedules server shutdown after `shutdown-delay-ticks` (default 20). `delete-files` lists static paths, relative to the server directory. These features automatically mark an action dangerous. Mark other sensitive command actions explicitly with `dangerous: true`.

File deletion additionally requires `files.enabled: true` and a matching entry in `files.allowed-roots`. Roots must be dedicated subdirectories of the server directory and cannot overlap WebConnector's JAR or data folder. Only individual regular files are deleted. Directory trees, the allowed root itself, symlinks, junctions, traversal outside the roots, and WebConnector files are rejected. Missing files are harmless. No payload substitution is performed in file paths.

For HTTP, both the action permission and `allow-dangerous: true` are required. Administrative players need `webconnector.execute`, the action-specific permission and the separate `webconnector.dangerous` permission. Console execution is allowed. One dangerous operation runs at a time, including a timed-out handler that is still finishing.

## Limits and storage

`limits` controls maximum body size, HTTP deadline, thread counts, queue capacity, and fixed one-minute rate windows. `rate-limit-per-minute` is the fallback for `ip-per-minute`, `key-per-minute` and `action-per-minute`. IP limiting includes failed authentication; key limits include operation polling. Action limits are shared across callers. Java calls use the same key/action limits and action queue.

Add `limits.http` to replace the legacy HTTP counters with independent token buckets. Legacy key and action settings continue to apply to direct Java submissions. `enabled: false` disables limit enforcement for HTTP when this section is present.

```yaml
limits:
  http:
    enabled: true
    global: {requests-per-minute: 600, burst: 50}
    per-ip: {requests-per-minute: 120, burst: 20}
    per-api-key: {requests-per-minute: 60, burst: 10}
    per-action: {requests-per-minute: 60, burst: 10}
    authentication-failures: {requests-per-minute: 10}
    max-concurrent-requests: 32
```

`requests-per-minute` is the refill rate and `burst` is the number of immediately available tokens. If omitted, the authentication-failure burst equals its refill rate. The IP and authentication-failure limits both use the resolved client address. Failed credentials consume that IP's authentication allowance. When the allowance runs out, further requests from that address receive `429` before credential checking. `max-concurrent-requests` applies to active exchanges and `limits.http-threads` bounds the regular HTTP worker pool.

```yaml
deferred-actions:
  enabled: true
  max-pending-global: 10000
  max-pending-per-player: 100
  expiration-check-interval-seconds: 60
  max-dispatch-per-tick: 5
```

The pending limits cover player-aware operations still waiting, ready, or executing. The journal must also have room for these operations and retained history. When deferred actions are disabled, a new submission that requires waiting is rejected. An existing order that still needs to wait is recorded as failed when reconciled under that setting.

`operations.max-records` bounds the journal. Completed operations without idempotency keys can be evicted. Idempotency records are never automatically evicted; when they fill the journal, new work receives `429 journal_full`. See [maintenance](TROUBLESHOOTING.md). Runtime operations use bounded workers and must finish within their action deadline. A timeout cannot forcibly undo or terminate a third-party command.

## Commands and permissions

| Command | Permission | Behavior |
| --- | --- | --- |
| `/webconnector status` | `webconnector.status` | Listener and service health |
| `/webconnector reload` | `webconnector.reload` | Validate and replace actions, keys and routes |
| `/webconnector actions` | `webconnector.status` | List actions |
| `/webconnector action <name>` | `webconnector.status` | Action metadata |
| `/webconnector operations [id]` | `webconnector.status` | Latest ten operations or a specific operation |
| `/webconnector test <action> [JSON] [--key=<id>]` | `webconnector.execute` | Execute a real action; this is not a dry run |
| `/webconnector events` | `webconnector.status` | Active routes and delivery counters |
| `/webconnector diagnostics` | `webconnector.diagnostics` | Server ID, journal health, and HTTP, webhook and join-lookup counters |
| `/webconnector deferred` | `webconnector.deferred.view` | Pending count and waiting states |
| `/webconnector deferred list [player\|uuid] [--page=N]` | `webconnector.deferred.view` | Ten pending operations per page |
| `/webconnector deferred info <id>` | `webconnector.deferred.view` | State, target, timestamps and result code |
| `/webconnector deferred cancel <id>` | `webconnector.deferred.cancel` | Cancel before the handler begins |
| `/webconnector deferred reconcile <id>` | `webconnector.deferred.reconcile` | Recheck a waiting operation against current policy |

Alias: `/wc`. `webconnector.admin` includes the standard management permissions and defaults to operators. It does **not** include dangerous-action permission. `webconnector.dangerous` and `webconnector.shutdown` default to false.

Reload validates actions, keys, IP rules, `limits.http`, and webhook routes before applying them. Bind, path, authentication header, action methods, legacy limits, worker settings, journal capacity, deferred queue settings, server identity and global webhook delivery tuning require a restart. Pending player-aware operations recheck their original caller and action fingerprint before effects. A changed definition, removed action or revoked access fails the operation. Handlers already running continue with their captured definition. Disabling a webhook route discards its pending retries. A delivery already in flight can finish.
