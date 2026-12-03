package example;

import com.eldryn.webconnector.api.*;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.plugin.java.JavaPlugin;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

/** Compile-only API consumer for the isolated integration server. */
public final class ExamplePlugin extends JavaPlugin {
    private WebConnectorAPI api;
    private final AtomicInteger calls = new AtomicInteger();
    @Override public void onEnable() {
        var registration = Bukkit.getServicesManager().getRegistration(WebConnectorAPI.class);
        if (registration == null) throw new IllegalStateException("WebConnector service is unavailable");
        api = registration.getProvider();
        api.registerAction(ActionDefinition.builder("example.echo")
                .description("Return a player name and invocation counter")
                .parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
                .requireIdempotency(true).exposeHttp(true)
                .handler(context -> {
                    if (!Bukkit.isPrimaryThread()) throw new IllegalStateException("Expected server thread");
                    if (api.isRegionThreaded() && !(boolean) Bukkit.class.getMethod("isGlobalTickThread").invoke(null)) {
                        throw new IllegalStateException("Expected global region");
                    }
                    api.publishEvent("example.echo", Map.of("player", context.payload().get("player")));
                    return new ActionResult(true, "success", "Echo " + context.payload().get("player") + " (#" + calls.incrementAndGet() + ")");
                }).build());
        api.registerAction(ActionDefinition.builder("example.private").handler(c -> ActionResult.success()).build());
        api.registerAction(ActionDefinition.builder("example.reward")
                .parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
                .parameter("amount", new Parameter(Parameter.Type.INTEGER, false, 16, 1L, 64L, Set.of(), null))
                .execution(new ExecutionPolicy("player", true, true, ExecutionPolicy.OnUnavailable.DEFER,
                        ExecutionPolicy.OnUnavailable.DEFER, 86_400, 20), "diamond-v2")
                .playerThread()
                .requireIdempotency(true).exposeHttp(true)
                .handler(context -> {
                    context.checkDeadline();
                    Player recipient = ownedPlayer(context);
                    int amount = ((Number) context.payload().getOrDefault("amount", 1)).intValue();
                    var leftovers = recipient.getInventory().addItem(new ItemStack(Material.DIAMOND, amount));
                    return leftovers.isEmpty() ? ActionResult.verified()
                            : ActionResult.failure("inventory_full", "Inventory has no room for the reward");
                }).build());
        api.registerAction(onlineAction("example.inventory").handler(context -> {
            int amount = 0;
            for (ItemStack item : ownedPlayer(context).getInventory().getContents()) {
                if (item != null && item.getType() == Material.DIAMOND) amount += item.getAmount();
            }
            return new ActionResult(true, "success", Integer.toString(amount));
        }).build());
        api.registerAction(onlineAction("example.move")
                .parameter("x", new Parameter(Parameter.Type.INTEGER, true, 16, -8192L, 8192L, Set.of(), null))
                .asyncHandler(context -> {
                    Player player = ownedPlayer(context);
                    var world = player.getWorld();
                    int x = ((Number) context.payload().get("x")).intValue();
                    var destination = new Location(world, x + 0.5D, player.getLocation().getY(), 0.5D);
                    @SuppressWarnings("unchecked")
                    var teleport = (CompletableFuture<Boolean>) Entity.class.getMethod("teleportAsync", Location.class).invoke(player, destination);
                    var ownsChunk = api.isRegionThreaded()
                            ? Bukkit.class.getMethod("isOwnedByCurrentRegion", World.class, int.class, int.class) : null;
                    return teleport.thenCompose(moved -> moved
                            ? api.runInRegion(world, x >> 4, 0, () -> {
                                try {
                                    if (ownsChunk != null && !(boolean) ownsChunk.invoke(null, world, x >> 4, 0)) {
                                        throw new IllegalStateException("Expected the chunk's owning region");
                                    }
                                } catch (ReflectiveOperationException e) { throw new IllegalStateException("Could not check region ownership", e); }
                                if (!world.isChunkLoaded(x >> 4, 0)) throw new IllegalStateException("Destination chunk unavailable");
                            }).thenApply(ignored -> ActionResult.verified())
                            : CompletableFuture.completedFuture(ActionResult.failure("teleport_failed", "Player could not move")));
                }).build());
        api.executeAsync("example.private", Map.of()).thenAccept(result -> {
            if (result.successful()) getLogger().info("WebConnector Java API smoke test passed");
        });
    }
    private static ActionDefinition.Builder onlineAction(String name) {
        return ActionDefinition.builder(name).parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
                .execution(new ExecutionPolicy("player", true, false, ExecutionPolicy.OnUnavailable.REJECT,
                        ExecutionPolicy.OnUnavailable.EXECUTE, 0, 0), "probe-v1").playerThread().exposeHttp(true);
    }
    private Player ownedPlayer(ActionContext context) throws ReflectiveOperationException {
        Player player = context.onlinePlayer();
        if (player == null || !Bukkit.isPrimaryThread() || (api.isRegionThreaded()
                && !(boolean) Bukkit.class.getMethod("isOwnedByCurrentRegion", Entity.class).invoke(null, player))) {
            throw new IllegalStateException("Expected the player's owning region");
        }
        return player;
    }
    @Override public void onDisable() {
        if (api != null) for (String name : Set.of("example.echo", "example.private", "example.reward", "example.inventory", "example.move")) api.unregisterAction(name);
    }
}
