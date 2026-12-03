# WebConnector 2.1.0

[Home](../README.md) · [Русский](ru/RELEASE_NOTES.md) · [Changelog](../CHANGELOG.md)

WebConnector 2.1 lets a shop submit a reward while the player is offline. The server saves the order, waits for the required login, and reports what happened through HTTP and signed webhooks. One plugin JAR runs on Spigot, Paper, and Folia.

## What changed

- Actions can wait for a first login or a returning player. Set a waiting deadline per action and cancel a pending operation with the same authorized key that created it.
- The server recovers its journal in the background. The game loop can run while `GET /api/server` returns `503 starting`. An authenticated `200 ready` signals that the API can accept, look up, and cancel operations.
- Folia routes console commands to the global scheduler, Java player handlers to the player's entity scheduler, and chunk callbacks to their owning region. The caller chooses the execution context for custom Java actions.
- A stable `server_id` identifies an instance in responses, saved operations, and signed webhooks. Keep it with the order and send retries to the same instance.
- Administrators can configure IP ranges per key, opt in to trusted reverse proxies, and set separate limits for requests per IP, key, and action.

## Before upgrading from 2.0

1. Stop the server and back up `plugins/WebConnector/config.yml` and the entire `plugins/WebConnector/operations/` directory. The configuration remains version `2`.
2. Replace the server JAR and start Minecraft. Check `GET /api/server` with an authorized key before resuming the integration. Preserve existing order keys and server IDs.
3. Use `submitAsync()` when calling actions from a game thread. Register actions during `onEnable` and compose `ready()` before reading recovered data.
4. On Folia, move Java handlers that use a live player to `playerThread()` and use `runInRegion()` for chunk work. For a YAML command, confirm that its provider supports Folia and routes player or chunk work to the correct scheduler.

[Full migration guide](MIGRATION.md) · [Java execution contexts](JAVA_API.md#choose-an-execution-context)

## Try a deferred reward

1. On a test server, enable `actions.grant-reward` from the bundled configuration and allow it for your test key.
2. Send `POST /api/grant-reward` with `{"player":"Steve","amount":3}`, the key, and a stable `Idempotency-Key`. If the player is offline, expect `202` and save the `Location` response header.
3. Let the player join and poll that location. A successful YAML command reports `COMPLETED` with `command_dispatch`. Check the game state for confirmation or use a Java handler that explicitly reports `verified_handler`.
4. Repeat the original request with the same key and payload. The response gives the same operation ID with `replayed: true`.

[Action setup](CONFIGURATION.md#wait-for-a-player) · [HTTP request and status examples](HTTP_API.md)

## Compatibility and files

The supported Minecraft range is 1.20.1–26.2. Minecraft 26.3 remains experimental. The Folia player workflow was exercised on 1.20.1, 1.21.11, and 26.1.2. On Folia 26.2 and 26.3 the live checks cover startup, HTTP, and Java API registration. Use the Java runtime required by your server. [Compatibility matrix](COMPATIBILITY.md) · [Recorded checks](TESTING.md#recorded-21-runs)

Install the main `WebConnector` JAR in `plugins/`. Use the `-api.jar` as a compile-only dependency in plugins that call the Java API. The docs ZIP contains the bilingual guides, OpenAPI definition, sample configuration, and integration examples.
