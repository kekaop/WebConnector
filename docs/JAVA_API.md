# Java API

[Home](../README.md) · [Example plugin](../examples/java/) · [Русский](ru/API.md)

Use the API JAR that matches your server plugin.

```groovy
dependencies {
    compileOnly files('libs/WebConnector-2.1.0-api.jar')
    compileOnly 'org.spigotmc:spigot-api:1.20.1-R0.1-SNAPSHOT'
}
```

Declare `depend: [WebConnector]` in your `plugin.yml`. Do not shade the API into your plugin; Bukkit must share the service interface's class identity. The API consists of Java 17 classes in `com.eldryn.webconnector.api` and has no NMS dependency.

```java
var registration = Bukkit.getServicesManager().getRegistration(WebConnectorAPI.class);
if (registration == null) throw new IllegalStateException("WebConnector unavailable");
WebConnectorAPI api = registration.getProvider();

api.registerAction(ActionDefinition.builder("shop.grant")
    .description("Grant a configured pass")
    .parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
    .parameter("pass", Parameter.enumeration("vip", "premium"))
    .permission("shop.grant")
    .requireIdempotency(true)
    .exposeHttp(true)
    .handler(context -> {
        context.checkDeadline();
        // Perform your plugin's server-thread operation here.
        return ActionResult.success();
    }).build());
```

`registerAction` rejects duplicate names. `unregisterAction` removes programmatic actions. Configured actions are managed through configuration. Unregister your actions in `onDisable`, and coordinate shutdown for handlers that are still running.

Choose `timeout(Duration)` up to five minutes and check the context deadline between side effects. Java actions are private unless `exposeHttp(true)` is set.

## Choose an execution context

| Builder or API method | Folia owner | Use |
| --- | --- | --- |
| `mainThread(true)` or the default | Global region | Console commands and global scheduler-safe APIs |
| `playerThread()` | Target player's entity scheduler | Inventory, player state, and other calls that need this player |
| `mainThread(false)` | Bounded worker | Pure Java work and blocking I/O |
| `api.runInRegion(world, chunkX, chunkZ, task)` | Owner of the given chunk | Chunk-local operations |

On Spigot and Paper, global, player, and chunk work all use the main game thread. `playerThread()` requires an online-player policy with `onOffline` set to `DEFER` or `REJECT`. `ActionContext.onlinePlayer()` supplies the live player for the scheduled callback. It is valid in that callback. The entity scheduler follows transfers between regions and handles disconnects before invocation. `ActionContext.player()` is an immutable player snapshot.

Existing default handlers keep their signatures and global execution. On Folia, the plugin that registers the handler must also declare Folia support in its own metadata. Check each Bukkit call and choose its owner. Migrate handlers that read or modify the target player to `playerThread()`. Use `runInRegion()` for chunk state and capture world and chunk coordinates before crossing threads. Use platform-supported async operations such as `teleportAsync` for transfers. `api.isRegionThreaded()` reports Folia. Third-party APIs must support the same threading contract.

An `asyncHandler` returns a `CompletionStage<ActionResult>` and contributes to the same operation deadline. Compose futures from it and move disk or network work to an executor. Avoid `join()`, `get()`, and blocking I/O on global and region threads. Completion callbacks may run on another thread, so schedule each Bukkit access on its owner.

## Calling actions

```java
Caller caller = Caller.plugin(getName());
api.submitAsync("shop.grant", Map.of("player", "Steve", "pass", "premium"), caller, "order-10452")
    .thenCompose(Submission::completion)
    .thenAccept(result -> getLogger().info(result.code()));
```

`Caller.plugin(name)` is a trusted local caller with all action and permission scopes but **without** dangerous-action rights. Construct an explicit `Caller` to allow a dangerous internal call. Java plugins run inside the trusted server process; these caller claims cannot isolate malicious plugins. Only the HTTP adapter derives caller claims from external keys.

Convenience methods `executeAsync(action, payload)` and `submit(action, payload)` use the shared `plugin:java` identity. Use the explicit caller and key for business transactions. Synchronous `execute` and `submit` are available off game threads. Synchronous submission writes to the journal. Both methods reject calls from game threads. Use `submitAsync` from game callbacks.

The service is available for Java registration during plugin enable. `ready()` completes after configuration, journal recovery, and player history are available. `submitAsync` and `executeAsync` can queue behind it and fail if startup fails. Configuration-defined actions and saved records can appear after `onEnable` returns. Compose `ready()` for code that needs those records.

`getAction`, `hasAction`, `getActions`, `getOperation` and `getOperations` return immutable definitions/snapshots. `ActionException` provides a safe `code()` and HTTP-equivalent `httpStatus()` for policy or validation rejections. Execution failure is an `ActionResult` rather than a raw throwable. Cancelling a returned completion future does not cancel or re-execute the underlying operation.

`publishEvent("shop.granted", Map.of(...))` enqueues data for matching webhook routes. Define a route with `type: shop.granted` and omit `event-class` for a pure Java event. Payloads must be JSON-serializable values; snapshot Bukkit objects into scalar fields on the appropriate server thread before publishing.

## Register an action that waits for a player

Give player-aware handlers an explicit semantic revision. Bump it when the handler changes an accepted operation's effects. Schema, permission, and policy changes are detected automatically. Register Java actions during plugin enable so journal recovery can find them.

```java
var waitForLogin = new ExecutionPolicy("player", true, true,
    ExecutionPolicy.OnUnavailable.DEFER, ExecutionPolicy.OnUnavailable.DEFER,
    86_400, 20);

api.registerAction(ActionDefinition.builder("shop.reward")
    .parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
    .execution(waitForLogin, "diamond-v1")
    .playerThread()
    .requireIdempotency(true)
    .exposeHttp(true)
    .handler(context -> {
        context.checkDeadline();
        var recipient = context.onlinePlayer();
        var leftovers = recipient.getInventory().addItem(new ItemStack(Material.DIAMOND));
        return leftovers.isEmpty() ? ActionResult.verified()
            : ActionResult.failure("inventory_full", "Inventory has no room for the reward");
    }).build());
```

The example uses Bukkit's `Material` and `org.bukkit.inventory.ItemStack`. `ActionContext.player()` returns the resolved local player snapshot for a player-aware action. For `player_name`, the handler payload uses the current name of the bound UUID when available. The submitted spelling remains in the journal. Prefer `context.player().uuid()` for authorization or user identity.

Use `submitAsync` from server-thread code to obtain a durable `Submission` without waiting on the journal. Its `completion()` future resolves at a terminal result. Use `executeAsync` when you only need that result. A synchronous `execute` call made off the server thread can return `code() == "deferred"` and an `operationId()` before a deferrable action finishes. Poll that ID or listen for state changes. A future owned by a stopped plugin instance ends with `plugin_stopped`. The same operation ID remains usable after restart.

```java
Caller caller = Caller.plugin(getName());
api.submitAsync("shop.reward", Map.of("player", "Steve"), caller, "order-10452")
    .thenAccept(submission -> {
        getLogger().info("Accepted " + submission.operationId());
        submission.completion().thenAccept(result -> getLogger().info(result.code()));
    });
```

Use `getPlayerState(String)` or `getPlayerState(UUID)` to query local player state. `getPendingOperations(caller)` lists scoped pending operations and `cancelOperation(id, caller)` cancels one before the handler starts. `onOperationChanged(listener)` registers a callback and returns a `Runnable` that unregisters it. Callbacks run asynchronously and can arrive out of order. Poll `getOperation` for the latest durable state, and reschedule Bukkit work on the server thread.
