package com.eldryn.webconnector;

import com.eldryn.webconnector.api.*;
import com.eldryn.webconnector.core.ActionService;
import org.bukkit.Bukkit;
import org.bukkit.World;
import org.bukkit.command.BlockCommandSender;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Set;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/** Uses the public Paper scheduler interfaces when present and links against Bukkit 1.20.1. */
final class PlatformScheduler implements ActionService.Scheduler {
    private static final String REGIONIZED_SERVER = "io.papermc.paper.threadedregions.RegionizedServer";
    private final Plugin plugin;
    private final boolean folia;
    private final RegionApi regionApi;
    private final ConcurrentHashMap<UUID, Session> players = new ConcurrentHashMap<>();

    private record Session(Player player, String name, ActionService actions) { }

    PlatformScheduler(Plugin plugin) {
        this.plugin = plugin;
        folia = isFolia();
        RegionApi detected = null;
        try { detected = new RegionApi(); }
        catch (ReflectiveOperationException e) {
            if (folia) throw new IllegalStateException("Required Folia scheduler API is unavailable", e);
        }
        regionApi = detected;
    }

    private static boolean isFolia() {
        try { Class.forName(REGIONIZED_SERVER, false, Bukkit.getServer().getClass().getClassLoader()); return true; }
        catch (ClassNotFoundException absent) { return false; }
    }

    @Override public boolean isRegionThreaded() { return folia; }
    @Override public boolean isMainThread() { return Bukkit.isPrimaryThread(); }

    @Override public void onMainThread(Runnable task) {
        if (regionApi == null) Bukkit.getScheduler().runTask(plugin, task);
        else invoke(regionApi.globalExecute, regionApi.global, plugin, task);
    }

    void afterGlobalTicks(long delay, Runnable task) {
        if (regionApi == null) Bukkit.getScheduler().runTaskLater(plugin, task, delay);
        else invoke(regionApi.globalLater, regionApi.global, plugin, (Consumer<Object>) ignored -> task.run(), delay);
    }

    void everyGlobalTick(Runnable task) {
        if (regionApi == null) Bukkit.getScheduler().runTaskTimer(plugin, task, 1, 1);
        else invoke(regionApi.globalRepeat, regionApi.global, plugin, (Consumer<Object>) ignored -> task.run(), 1L, 1L);
    }

    @Override public void onRegionThread(World world, int chunkX, int chunkZ, Runnable task) {
        if (regionApi == null) onMainThread(task);
        else invoke(regionApi.regionExecute, regionApi.region, plugin, world, chunkX, chunkZ, task);
    }

    boolean owns(Entity entity) { return !folia || (boolean) invoke(regionApi.ownsEntity, null, entity); }
    boolean owns(World world, int chunkX, int chunkZ) {
        return !folia || (boolean) invoke(regionApi.ownsChunk, null, world, chunkX, chunkZ);
    }

    void joined(Player player, ActionService actions) {
        UUID id = player.getUniqueId();
        String name = player.getName();
        synchronized (players) {
            Session previous = players.get(id);
            if (previous == null || previous.player != player) {
                players.put(id, new Session(player, name, actions));
                actions.playerJoined(id, name);
            }
        }
    }

    void observe(Player player, ActionService actions) {
        Runnable task = () -> { if (player.isOnline()) joined(player, actions); };
        if (regionApi == null) task.run();
        else executeEntity(player, task, () -> {});
    }

    List<String> onlineNames() { return players.values().stream().map(Session::name).sorted().toList(); }

    void quit(Player player, ActionService actions) {
        UUID id = player.getUniqueId();
        synchronized (players) {
            Session current = players.get(id);
            if (current != null && current.player == player) {
                players.remove(id);
                actions.playerQuit(id, current.name);
            }
        }
    }

    @Override public void onPlayerThread(UUID id, Consumer<Player> task, Runnable unavailable) {
        Session session = players.get(id);
        if (session == null) { unavailable.run(); return; }
        Runnable retired = () -> {
            synchronized (players) {
                if (players.remove(id, session)) session.actions.playerQuit(id, session.name);
            }
            unavailable.run();
        };
        Runnable run = () -> {
            if (players.get(id) != session || !session.player.isOnline()) retired.run();
            else task.accept(session.player);
        };
        if (regionApi == null) onMainThread(run);
        else executeEntity(session.player, run, retired);
    }

    private void executeEntity(Player player, Runnable task, Runnable retired) {
        Object scheduler = invoke(regionApi.entityGetter, player);
        if (!(boolean) invoke(regionApi.entityExecute, scheduler, plugin, task, retired, 1L)) retired.run();
    }

    Consumer<Runnable> replyTo(CommandSender sender) {
        if (sender instanceof Player player) {
            UUID id = player.getUniqueId();
            return task -> onPlayerThread(id, current -> { if (current == player) task.run(); }, () -> {});
        }
        if (sender instanceof BlockCommandSender block) {
            var source = block.getBlock();
            World world = source.getWorld();
            int x = source.getX() >> 4, z = source.getZ() >> 4;
            return task -> onRegionThread(world, x, z, task);
        }
        return this::onMainThread;
    }

    @Override public CompletableFuture<Caller> revalidateLocalCaller(Caller caller, ActionDefinition definition) {
        if (!caller.name().startsWith("command:") || caller.name().equals("command:CONSOLE")) return CompletableFuture.completedFuture(caller);
        UUID id;
        try { id = UUID.fromString(caller.name().substring("command:".length())); }
        catch (IllegalArgumentException invalid) { return CompletableFuture.completedFuture(null); }
        CompletableFuture<Caller> result = new CompletableFuture<>();
        onPlayerThread(id, player -> {
            if (!player.hasPermission("webconnector.execute") && !player.hasPermission("webconnector.admin")) { result.complete(null); return; }
            Set<String> permissions = !definition.permission().isEmpty() && player.hasPermission(definition.permission()) ? Set.of(definition.permission()) : Set.of();
            result.complete(new Caller(caller.name(), caller.actions(), permissions, player.hasPermission("webconnector.dangerous"), false));
        }, () -> result.complete(null));
        return result;
    }

    private static Object invoke(Method method, Object target, Object... args) {
        try { return method.invoke(target, args); }
        catch (InvocationTargetException e) {
            if (e.getCause() instanceof RuntimeException runtime) throw runtime;
            if (e.getCause() instanceof Error error) throw error;
            throw new IllegalStateException("Scheduler invocation failed", e.getCause());
        } catch (IllegalAccessException e) { throw new IllegalStateException("Scheduler API is inaccessible", e); }
    }

    private static final class RegionApi {
        private final Object global, region;
        private final Method globalExecute, globalLater, globalRepeat, regionExecute, entityGetter, entityExecute, ownsEntity, ownsChunk;

        private RegionApi() throws ReflectiveOperationException {
            Method globalGetter = Bukkit.class.getMethod("getGlobalRegionScheduler");
            Method regionGetter = Bukkit.class.getMethod("getRegionScheduler");
            Class<?> globalType = globalGetter.getReturnType();
            globalExecute = globalType.getMethod("execute", Plugin.class, Runnable.class);
            globalLater = globalType.getMethod("runDelayed", Plugin.class, Consumer.class, long.class);
            globalRepeat = globalType.getMethod("runAtFixedRate", Plugin.class, Consumer.class, long.class, long.class);
            regionExecute = regionGetter.getReturnType().getMethod("execute", Plugin.class, World.class, int.class, int.class, Runnable.class);
            entityGetter = Entity.class.getMethod("getScheduler");
            entityExecute = entityGetter.getReturnType().getMethod("execute", Plugin.class, Runnable.class, Runnable.class, long.class);
            ownsEntity = Bukkit.class.getMethod("isOwnedByCurrentRegion", Entity.class);
            ownsChunk = Bukkit.class.getMethod("isOwnedByCurrentRegion", World.class, int.class, int.class);
            global = globalGetter.invoke(null);
            region = regionGetter.invoke(null);
        }
    }
}
