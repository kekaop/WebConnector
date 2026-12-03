# Testing

[Home](../README.md)

Run `./gradlew build` (Windows: `gradlew.bat build`) with Java 17 or 21. The build compiles the public API consumer and runs unit/integration tests. Tests cover authentication, expiry, scopes, CIDRs, validation, command interpolation, rate limits, queue capacity, durable idempotency, concurrent retries, operation transitions, crash recovery, timeouts, dangerous-action exclusion, filesystem traversal/links/junctions, configuration migration rejection, real HTTP requests, webhook signatures/retries/filtering and live key/route replacement.

## API/runtime matrix

```powershell
./scripts/test-matrix.ps1 -Java17 'C:\Java\jdk-17' -Java21 'C:\Java\jdk-21' -Java25 'C:\Java\jdk-25'
```

Or run one target on any platform:

```sh
./gradlew test -PtestApi=26.2-R0.1-SNAPSHOT -PtestJavaHome=/path/to/jdk-25
```

Production classes always compile against 1.20.1 with release 17. The selected API and Java runtime apply to tests. Reports are in `build/reports/tests/test`; the PowerShell matrix copies each target's JUnit XML to `build/compatibility/`.

## Server smoke test

The testbed contains WebConnector, a separate Java consumer plugin, an HTTP client/mock integration, and an optional signed webhook receiver. Use a fresh directory and a Paper, Folia, or Spigot server JAR. Pass any of these JARs through `--paper`. The script requires explicit EULA acceptance before launch.

```sh
./gradlew build
python examples/testbed/run_smoke.py \
  --paper /path/to/paper.jar --java /path/to/java \
  --plugin build/libs/WebConnector-2.1.0.jar --example build/libs/WebConnectorExample-2.1.0.jar \
  --directory /path/to/new-empty-test-directory --accept-eula
```

Read the [Minecraft EULA](https://aka.ms/MinecraftEULA) before passing that flag. The script binds Minecraft and the API to loopback, generates disposable credentials, checks plugin/API registration, global-thread handling, HTTP validation, idempotency, polling and reload, then stops the server. It writes `smoke-result.json` with artifact hashes and `server.log` with the test secret redacted. Do not install `WebConnectorExample` on a production server.

Use `--example /path/to/older/WebConnectorExample.jar` to test an existing Java plugin binary against the current WebConnector JAR. `--eula-from /path/to/accepted/eula.txt` reuses a saved EULA file. If Paperclip already has a local vanilla JAR for that build, pass it with `--cached-vanilla` to avoid another download.

The [mock webhook receiver](../examples/webhook_receiver.py) listens on loopback, verifies signatures and event timestamps, and deduplicates event IDs. Set `WEBCONNECTOR_WEBHOOK_SECRET`, run it, and point a test route to its `/webhook` endpoint. Real HTTP retry scenarios are also exercised automatically in JUnit using a temporary receiver.

For Skript, install one matching addon at a time and load the corresponding [example](../examples/skript/). Review the addon version constraints and known limitations in [Skript integration](SKRIPT.md). A source-checked syntax example is not evidence that a particular Skript/addon/server combination has booted successfully.

## Deferred actions with real players

The deferred testbed starts a fresh, loopback-only Paper server in offline mode. It submits a reward before a player's first login, restarts Paper, verifies the player's actual diamond inventory, and repeats the flow for a returning player. It also checks cancellation, replay of the same key, and server identity. Use an existing accepted `eula.txt` for the isolated process.

```sh
npm --prefix build/probes install --ignore-scripts minecraft-protocol@1.68.0
python examples/testbed/run_deferred_smoke.py \
  --paper /path/to/paper-1.21.11.jar --java /path/to/jdk-21/bin/java \
  --plugin build/libs/WebConnector-2.1.0.jar --version 1.21.11 \
  --node-modules build/probes/node_modules --directory build/probes/deferred-run \
  --eula-from /path/to/accepted/eula.txt --load-count 10000
```

Omit `--load-count` for the player workflow alone. The load test reserves up to 10,000 waiting operations over loopback HTTP and joins up to 16 clients. On Folia, each client can receive up to eight rewards. The test verifies each delivery and the final inventories. The report includes JAR hashes, reservation throughput, completed deliveries, process working set, maximum indexed name/UUID lookup time, and Paper's MSPT output before and after the join burst. Working set includes server and Minecraft state.

JUnit tests separately exercise state transitions, UUID binding, queue caps and FIFO, crash recovery, exact integer replay, journal failures, concurrent cancellation, issuer revocation, whitelists, proxy chains, token buckets and local idempotency between two listeners. The offline-mode Paper test does not exercise authentication or forwarding by a live Minecraft proxy.

## Folia integration matrix

Run the same deferred test with the Folia server JAR and pass `--folia --example build/libs/WebConnectorExample-2.1.0.jar`. The Folia branch starts two region threads, verifies global console dispatch and entity-owned inventory work, teleports a client to another region, and runs an extension on the destination chunk. Players reconnect in separate regions while the journal resolves orders submitted via concurrent requests. The report includes the server, plugin, and example JAR hashes.

The manual [Minecraft integration workflow](../.github/workflows/minecraft-integration.yml) runs after accepting the Minecraft EULA for the isolated servers. It checks deferred delivery with real probe clients on Paper 1.21.11 and Folia 1.20.1, 1.21.11, and 26.1.2. Folia 26.2 and 26.3 run startup, service registration, and HTTP/Java smoke checks while the pinned client has no support for those protocols. World state and credentials stay local to the test job. The reports contain hashes and redacted console output.

The JVM suite also checks startup readiness, Java registration before journal recovery, entity retirement and a timeout across asynchronous handler stages. An HTTP `503 starting` during journal recovery is expected. The game loop can run while saved actions remain gated. See [HTTP readiness](HTTP_API.md#identify-the-server).

## Recorded 2.1 runs

The development JAR with SHA-256 `ebe4e3f830796e72218f25b7116e55d1bbdc6f5af64c95afc810f78cf6d48e6b` passed the Folia player workflow on 1.20.1, 1.21.11, and 26.1.2. The bulk scenario queued 320–500 operations and confirmed 128 deliveries in the inventories of 16 probe clients on each server.

The same JAR passed the HTTP and Java smoke test with the 2.0 example binary on Spigot 1.20.1 and Paper 1.21.11 build 132. On Folia 1.21.11 build 14, the 2.0 example passed after adding `folia-supported: true` to its metadata. Its Java bytecode was identical to the Spigot and Paper fixture.

A separate Folia 1.21.11 run opened a journal with 10,005 existing records. The server was ready 34 seconds after launch and processed a console command while the API still returned `503 starting`. The API became ready at 203 seconds. A request using an existing idempotency key returned the original operation, and the player's inventory confirmed the recovered delivery. These are elapsed times on the Windows test machine.

## Earlier Paper load run

On Windows and Paper 1.21.11, the JAR with SHA-256 `16aa1612c89df2b33885ff565e61eb825bca94d8525f87e8aa5c67f236a1b650` durably accepted 10,000 waiting operations over loopback HTTP in 555.18 seconds. Once the queue was full, 16 simultaneous probe logins received their rewards in 4.59 seconds. The maximum measured indexed player lookup was 0.087 ms.

Paper's five-second average rose from 2.5 ms/tick before submissions to 12.1 ms/tick during the join burst. The corresponding peak rose from 18.1 ms to 169.5 ms. The server process working set measured 936 MiB before submissions, 975 MiB after the queue filled, and 1,004 MiB after the joins. These measurements include Paper's world and player processing.
